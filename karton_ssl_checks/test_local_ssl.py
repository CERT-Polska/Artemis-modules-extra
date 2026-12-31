import os
import subprocess
import warnings
from contextlib import nullcontext
from pathlib import Path
from tempfile import NamedTemporaryFile, TemporaryDirectory
from test.base import ArtemisModuleTestCase
from typing import Any
from unittest.mock import Mock, patch

from artemis.binds import TaskStatus, TaskType
from artemis.modules.karton_ssl_checks import ExtraModulesConfig, SSLChecks
from cryptography.exceptions import InvalidSignature
from cryptography.utils import CryptographyDeprecationWarning
from karton.core import Task
from sslyze import RobotScanResultEnum
from sslyze.plugins.certificate_info._certificate_utils import get_common_names
from test_ssl_checks import capture_scans
from urllib3.exceptions import InsecureRequestWarning

REQUESTS = Path("/fixture/requests.log")


class LocalSSLTest(ArtemisModuleTestCase):
    karton_class = SSLChecks

    def setUp(self) -> None:
        super().setUp()
        self.enterContext(warnings.catch_warnings())
        warnings.filterwarnings(
            "ignore",
            message=r"Unverified HTTPS request is being made to host '(?:[\w-]+\.)*tls\.example\.com'",
            category=InsecureRequestWarning,
        )
        warnings.filterwarnings(
            "ignore",
            message="Parsed a serial number which wasn't positive",
            category=CryptographyDeprecationWarning,
            module=r"sslyze\.plugins\.certificate_info\.trust_stores\.trust_store$",
        )
        # OutputRedirector reads the file after leaving its context, so close it at test cleanup.
        files = self.enterContext(patch("artemis.output_redirector.tempfile"))
        files.NamedTemporaryFile.side_effect = lambda: self.enterContext(NamedTemporaryFile())

    def scan(self, host: str, *, allow: str = "", failure: Exception | None = None) -> dict[str, Any]:
        self.mock_db.reset_mock()
        offset = REQUESTS.stat().st_size
        domain = f"{host}.tls.example.com"
        # A fresh NSS database prevents another case's intermediate from satisfying this scan.
        with TemporaryDirectory() as home, patch.dict(os.environ, HOME=home):
            database = Path(home) / ".pki/nssdb"
            database.mkdir(parents=True)
            certutil = ["certutil", "-d", f"sql:{database}"]
            subprocess.run([*certutil, "-N", "--empty-password"], check=True)
            subprocess.run([*certutil, "-A", "-a", "-n", "Trusted", "-t", "C,,", "-i", "/fixture/root.pem"], check=True)
            with (
                capture_scans() as results,
                patch.object(ExtraModulesConfig, "SSL_CHECKS_CA_ISSUER_WHITELIST", [allow] if allow else []),
                patch.object(subprocess, "run", side_effect=failure) if failure else nullcontext(),
            ):
                self.run_task(Task({"type": TaskType.DOMAIN.value}, payload={"domain": domain}))

        (result,) = results
        self.assertIsNotNone(result.scan_result)
        self.deployments = result.scan_result.certificate_info.result.certificate_deployments
        self.assertTrue(self.deployments)
        self.requests = REQUESTS.read_bytes()[offset:].decode()
        (call,) = self.mock_db.save_task_result.call_args_list
        data: dict[str, Any] = call.kwargs["data"]
        if not isinstance(failure, OSError):
            self.assertNotIn("certificate_authority_check_error", data)
        return data

    def test_local_certificates(self) -> None:
        for host, flags in [
            ("valid", set()),
            ("cross", set()),
            ("unrelated", set()),
            ("wrongkey", {"certificate_authority_invalid"}),
            ("self", {"certificate_authority_invalid"}),
            ("included", {"certificate_authority_invalid"}),
            ("omitted", {"certificate_authority_invalid"}),
            ("nocn", {"certificate_authority_invalid"}),
            ("expired", {"expired"}),
            ("combined", {"expired", "certificate_authority_invalid"}),
            ("wrong", {"cn_different_from_hostname"}),
        ]:
            with self.subTest(host=host):
                data = self.scan(host)
                self.assertEqual({key for key, value in data.items() if value is True}, flags)
                if "expired" in flags:
                    self.assertEqual(data["expiry_date"], "2021-01-01 00:00:00")
                if host in ("valid", "cross", "unrelated"):
                    self.assertRegex(self.requests, rf"{host}\.tls\.example\.com / 200 .*Chrome/")
                chain = self.deployments[0].received_certificate_chain
                if host == "unrelated":
                    self.assertEqual([get_common_names(c.subject) for c in chain[1:]], [["Intermediate"], ["Private"]])
                if host == "wrongkey":
                    leaf, intermediate = chain
                    self.assertEqual(leaf.issuer, intermediate.subject)
                    with self.assertRaises(InvalidSignature):
                        leaf.verify_directly_issued_by(intermediate)
                if host in ("included", "omitted", "cross"):
                    self.assertEqual(
                        len(chain),
                        {"included": 2, "omitted": 1, "cross": 3}[host],
                    )

    def test_allowlisted_issuer(self) -> None:
        self.assertNotIn("certificate_authority_invalid", self.scan("included", allow="Private"))

    def test_failed_certificate_scan_preserves_both_findings(self) -> None:
        domain = "valid.tls.example.com"
        scan = Mock()
        scan.certificate_info.result = None
        scan.certificate_info.error_reason = "CONNECTIVITY_ISSUE"
        scan.heartbleed.result.is_vulnerable_to_heartbleed = True
        scan.robot.result.robot_result = RobotScanResultEnum.VULNERABLE_STRONG_ORACLE
        with patch("artemis.modules.karton_ssl_checks.Scanner") as scanner:
            scanner.return_value.get_results.return_value = [Mock(scan_result=scan)]
            self.run_task(Task({"type": TaskType.DOMAIN.value}, payload={"domain": domain}))

        (call,) = self.mock_db.save_task_result.call_args_list
        self.assertEqual(call.kwargs["status"], TaskStatus.INTERESTING)
        self.assertEqual(call.kwargs["status_reason"], f"{domain} : Heartbleed vulnerable, {domain}: ROBOT vulnerable")
        self.assertEqual({k for k, v in call.kwargs["data"].items() if v is True}, {"heartbleed", "robot"})

    def test_missing_intermediate(self) -> None:
        for host, path, status in [("recover", "issuer.der", 200), ("missing", "unavailable.der", 404)]:
            with self.subTest(host=host):
                data = self.scan(host)
                self.assertEqual(len(self.deployments[0].received_certificate_chain), 1)
                self.assertIn(f"{host}.tls.example.com /{path} {status} ", self.requests)
                self.assertEqual("certificate_authority_invalid" in data, host == "missing")
                if host == "recover":
                    self.assertRegex(self.requests, r"recover\.tls\.example\.com / 200 .*Chrome/")

    def test_invalid_secondary_request_is_attributed_to_original_host(self) -> None:
        for host, status in [("redirect", 302), ("resource", 200)]:
            with self.subTest(host=host):
                data = self.scan(host)
                self.assertRegex(self.requests, rf"{host}\.tls\.example\.com / {status} .*Chrome/")
                self.assertIs(data["certificate_authority_invalid"], True)

    def test_last_deployment_controls_allowlist(self) -> None:
        data = self.scan("dual", allow="Private")
        issuers = [get_common_names(d.received_certificate_chain[0].issuer) for d in self.deployments]
        self.assertCountEqual(issuers, [["Private"], []])
        self.assertEqual("certificate_authority_invalid" in data, issuers[-1] != ["Private"])

    def test_chromium_failures(self) -> None:
        for stderr in [None, b"SSL error code 1, net_error -201", b"SSL error code 1, net_error -202"]:
            with self.subTest(stderr=stderr):
                data = self.scan("valid", failure=subprocess.TimeoutExpired("chromium-browser", 15, stderr=stderr))
                self.assertEqual("certificate_authority_invalid" in data, stderr == b"SSL error code 1, net_error -202")

        failure = FileNotFoundError("chromium-browser")
        data = self.scan("valid", failure=failure)
        self.assertEqual(data["certificate_authority_check_error"], repr(failure))
        self.assertNotIn("certificate_authority_invalid", data)
