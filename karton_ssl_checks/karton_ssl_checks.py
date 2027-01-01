#!/usr/bin/env python3
import datetime
import subprocess
import urllib.parse
from difflib import SequenceMatcher
from typing import Any, Dict, List

import hstspreload
from artemis import http_requests, load_risk_class
from artemis.binds import TaskStatus, TaskType
from artemis.config import Config
from artemis.domains import is_subdomain
from artemis.module_base import ArtemisBase
from artemis.utils import throttle_request
from cryptography import x509
from karton.core import Task
from sslyze import RobotScanResultEnum, ServerNetworkLocation
from sslyze.plugins.certificate_info._certificate_utils import get_common_names
from sslyze.plugins.scan_commands import ScanCommand
from sslyze.scanner.scanner import Scanner, ServerScanRequest, ServerScanResult

from extra_modules_config import ExtraModulesConfig


@load_risk_class.load_risk_class(load_risk_class.LoadRiskClass.LOW)
class SSLChecks(ArtemisBase):  # type: ignore
    """
    Runs SSL checks
    """

    identity = "ssl_checks"
    filters = [
        {"type": TaskType.DOMAIN.value},
    ]

    def _matches_hostname(self, hostname: str, names: List[str]) -> bool:
        for name in names:
            if name.startswith("*."):
                name = name[2:]
                if is_subdomain(hostname, name):
                    return True
            if hostname == name:
                return True
        return False

    def _cert_authority_invalid_message(self, messages: list[str], result: Dict[str, Any], domain: Any) -> None:
        messages.append(f"{domain}: certificate authority invalid")
        result["certificate_authority_invalid"] = True

    def _log_missing_result(self, domain: str, scan_command: str, attempt: Any) -> None:
        self.log.error(
            "No %s result for %s: status=%s, error_reason=%s",
            scan_command,
            domain,
            attempt.status,
            attempt.error_reason,
        )

    def run(self, current_task: Task) -> None:
        domain = current_task.payload["domain"]

        domain_parts = [part for part in domain.split(".") if part]
        if domain_parts[0] in ExtraModulesConfig.SUBDOMAINS_TO_SKIP_SSL_CHECKS:
            self.save_task_result(task=current_task, status=TaskStatus.OK)
            return

        try:
            response = http_requests.get(f"https://{domain}")
            parent_domain = ".".join(domain_parts[1:])
            parent_response = http_requests.get(f"https://{parent_domain}")
            if SequenceMatcher(None, response.content, parent_response.content).quick_ratio() >= 0.8:
                # Do not report misconfigurations if a domain has identical content to a parent domain - e.g.
                # if we have mail.domain.com with identical content to domain.com, we assume that it's domain.com
                # which is actually used, and therefore don't report subdomains.
                self.save_task_result(
                    task=current_task,
                    status=TaskStatus.OK,
                    status_reason=f"Detected that {domain} has similar content to {parent_domain}, not scanning to avoid duplicate reports",
                )
                return
        except Exception:
            self.log.exception(
                f"Unable to check whether domain {domain} has similar content to parent domain. Artemis SSL check "
                "module tries to reduce the number of false positives by skipping scanning domains when domain has "
                "similar content to parent domain, as there are cases where e.g. mail.example.com serves the same "
                "content as example.com.",
            )

        messages = []
        result: Dict[str, Any] = {}

        # We do not use sslyze verified_certificate_chain because it returns multiple false positives -
        # certificates with incomplete chains are marked as broken although they work in major browsers (e.g.
        # Chrome or Firefox). This is a misconfiguration, albeit not a serious one. Let's use then the perspective
        # of users and report only certificates that would be marked by Chrome as having bad certificate authority.
        stderr = None
        try:
            process_result = subprocess.run(
                [
                    "chromium-browser",
                    "--disable-software-rasterizer",
                    "--disable-dev-shm-usage",
                    "--headless",
                    # This one makes Chromium be up the full REQUEST_TIMEOUT_SECONDS and fully load the page,
                    # without that the error will not get captured.
                    "--remote-debugging-port=9222",
                    "--no-sandbox",
                    "--enable-logging",
                    "--v=1",
                    f"https://{domain}",
                ],
                capture_output=True,
                timeout=max(15, Config.Limits.REQUEST_TIMEOUT_SECONDS),  # give more time for Chromium to start
            )
            stderr = process_result.stderr.decode("ascii", errors="ignore")
        except subprocess.TimeoutExpired as e:
            if e.stderr:
                stderr = e.stderr.decode("ascii", errors="ignore")
        except Exception as e:
            result["certificate_authority_check_error"] = repr(e)

        err_cert_authority_invalid = False
        if stderr:
            if "SSL error code 1, net_error -202" in stderr:  # -202 is ERR_CERT_AUTHORITY_INVALID
                err_cert_authority_invalid = True

        try:
            original_url = f"http://{domain}"
            response = http_requests.get(original_url)
            result["response_status_code"] = response.status_code
            result["response_content_prefix"] = response.content_bytes.decode("utf-8", errors="ignore")

            redirect_url = response.url
            if redirect_url:
                redirect_url_parsed = urllib.parse.urlparse(redirect_url)
                result["redirect_url"] = redirect_url

                if (
                    redirect_url_parsed.scheme != "https"
                    and not hstspreload.in_hsts_preload(redirect_url_parsed.hostname)
                    and "Strict-Transport-Security" not in response.headers
                ):
                    messages.append(
                        f"No https redirect from {original_url} to https detected, final url: {redirect_url}"
                    )
                    result["bad_redirect"] = True
            else:
                messages.append(f"No redirect from {original_url} to https detected")
                result["no_redirect"] = True
        except Exception as e:
            self.log.info("Unable to check redirect: %s", repr(e))
            result["redirect_check_exception"] = repr(e)

        server_location = ServerNetworkLocation(hostname=domain, port=443)

        def scan() -> List[ServerScanResult]:
            server_scan_req = ServerScanRequest(
                server_location=server_location,
                scan_commands={ScanCommand.CERTIFICATE_INFO, ScanCommand.HEARTBLEED, ScanCommand.ROBOT},
            )
            scanner = Scanner(concurrent_server_scans_limit=1)
            scanner.queue_scans([server_scan_req])

            return list(scanner.get_results())

        try:
            results: list[ServerScanResult] = throttle_request(scan)
        except Exception:
            self.log.exception(f"Unable to complete scan for {domain}")
            results = []

        for server_scan_result in results:
            if not server_scan_result.scan_result:
                self.log.error(f"Unable to complete scan for {domain}. Full result: {server_scan_result}")
                continue

            certinfo_result = server_scan_result.scan_result.certificate_info.result
            if certinfo_result is None:
                self._log_missing_result(domain, "certificate_info", server_scan_result.scan_result.certificate_info)
            else:
                for cert_deployment in certinfo_result.certificate_deployments:
                    names = get_common_names(cert_deployment.received_certificate_chain[0].subject)

                    for extension in cert_deployment.received_certificate_chain[0].extensions:
                        if extension.oid.dotted_string == "2.5.29.17":  # subjectAltName
                            names.extend(extension.value.get_values_for_type(x509.DNSName))

                    if not self._matches_hostname(domain, names):
                        messages.append(f"{domain}: certificate CN doesn't match hostname, CN: {names}")
                        result["cn_different_from_hostname"] = True
                        result["names"] = names
                        result["hostname"] = domain

                if err_cert_authority_invalid:
                    common_names = get_common_names(cert_deployment.received_certificate_chain[0].issuer)
                    if not common_names or common_names[0] not in ExtraModulesConfig.SSL_CHECKS_CA_ISSUER_WHITELIST:
                        self._cert_authority_invalid_message(messages, result, domain)

                days_left = (
                    cert_deployment.received_certificate_chain[0].not_valid_after - datetime.datetime.now()
                ).days
                if days_left <= 0:
                    messages.append(
                        f"{domain} : Certificate expired. "
                        f"Validity date: {cert_deployment.received_certificate_chain[0].not_valid_after}"
                    )
                    result["expired"] = True
                    result["expiry_date"] = str(cert_deployment.received_certificate_chain[0].not_valid_after)

                if days_left <= 5 and days_left > 0:
                    messages.append(
                        f"{domain} : Certificate almost expired. "
                        f"Validity date: {cert_deployment.received_certificate_chain[0].not_valid_after}"
                    )
                    result["almost_expired"] = True
                    result["expiry_date"] = str(cert_deployment.received_certificate_chain[0].not_valid_after)

            heartbleed_result = server_scan_result.scan_result.heartbleed.result
            if heartbleed_result is None:
                self._log_missing_result(domain, "heartbleed", server_scan_result.scan_result.heartbleed)
            elif heartbleed_result.is_vulnerable_to_heartbleed:
                messages.append(f"{domain} : Heartbleed vulnerable")
                result["heartbleed"] = True

            robot_result = server_scan_result.scan_result.robot.result
            if robot_result is None:
                self._log_missing_result(domain, "robot", server_scan_result.scan_result.robot)
            elif robot_result.robot_result in [
                RobotScanResultEnum.VULNERABLE_WEAK_ORACLE,
                RobotScanResultEnum.VULNERABLE_STRONG_ORACLE,
            ]:
                messages.append(f"{domain}: ROBOT vulnerable")
                result["robot"] = True

        if messages:
            status = TaskStatus.INTERESTING
            status_reason = ", ".join(messages)
        else:
            status = TaskStatus.OK
            status_reason = None

        self.save_task_result(task=current_task, status=status, status_reason=status_reason, data=result)


if __name__ == "__main__":
    SSLChecks.parallel_loop()
