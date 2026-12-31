import os
from contextlib import contextmanager
from tempfile import TemporaryDirectory
from test.base import ArtemisModuleTestCase
from typing import Iterator
from unittest.mock import Mock, patch

from artemis.binds import TaskStatus, TaskType
from artemis.modules.karton_ssl_checks import ExtraModulesConfig, SSLChecks
from karton.core import Task
from sslyze import RobotScanResultEnum
from sslyze.scanner.scanner import Scanner, ServerScanResult


@contextmanager
def capture_scans() -> Iterator[list[ServerScanResult]]:
    # Inspect the actual SSLyze output so a skipped scan cannot pass a negative test.
    results: list[ServerScanResult] = []
    get_results = Scanner.get_results

    def capture(scanner: Scanner) -> list[ServerScanResult]:
        results.extend(get_results(scanner))
        return results

    with patch.object(Scanner, "get_results", capture):
        yield results


class SSLChecksTestCase(ArtemisModuleTestCase):
    karton_class = SSLChecks

    def test_failed_robot_preserves_heartbleed(self) -> None:
        scan = Mock()
        scan.robot.result = None
        scan.heartbleed.result.is_vulnerable_to_heartbleed = True
        messages: list[str] = []
        result = {"expired": True}

        self.karton._check_heartbleed_and_robot("example.org", scan, messages, result)

        self.assertEqual(messages, ["example.org : Heartbleed vulnerable"])
        self.assertEqual(result, {"expired": True, "heartbleed": True})

    def test_failed_heartbleed_preserves_robot(self) -> None:
        scan = Mock()
        scan.heartbleed.result = None
        scan.robot.result.robot_result = RobotScanResultEnum.VULNERABLE_STRONG_ORACLE
        messages: list[str] = []
        result = {"expired": True}

        self.karton._check_heartbleed_and_robot("example.org", scan, messages, result)

        self.assertEqual(messages, ["example.org: ROBOT vulnerable"])
        self.assertEqual(result, {"expired": True, "robot": True})

    def test_incomplete_chain(self) -> None:
        self.check_public_chain("incomplete-chain.badssl.com", incomplete=True)

    def test_publicly_trusted_chain(self) -> None:
        self.check_public_chain("badssl.com", incomplete=False)

    def check_public_chain(self, domain: str, *, incomplete: bool) -> None:
        task = Task({"type": TaskType.DOMAIN.value}, payload={"domain": domain})
        with TemporaryDirectory() as home, patch.dict(os.environ, HOME=home), capture_scans() as results:
            self.run_task(task)

        (result,) = results
        self.assertIsNotNone(result.scan_result)
        deployments = result.scan_result.certificate_info.result.certificate_deployments
        self.assertTrue(deployments)
        for deployment in deployments:
            if incomplete:
                self.assertEqual(len(deployment.received_certificate_chain), 1)
                self.assertIsNone(deployment.verified_certificate_chain)
            else:
                self.assertIsNotNone(deployment.verified_certificate_chain)

        (call,) = self.mock_db.save_task_result.call_args_list
        self.assertNotIn("certificate_authority_check_error", call.kwargs["data"])
        self.assertNotIn("certificate_authority_invalid", call.kwargs["data"])

    def test_self_signed(self) -> None:
        task = Task(
            {"type": TaskType.DOMAIN.value},
            payload={"domain": "self-signed.badssl.com"},
        )
        self.run_task(task)
        (call,) = self.mock_db.save_task_result.call_args_list
        self.assertEqual(call.kwargs["status"], TaskStatus.INTERESTING)
        self.assertEqual(call.kwargs["status_reason"], "self-signed.badssl.com: certificate authority invalid")

    def test_untrusted_root(self) -> None:
        task = Task(
            {"type": TaskType.DOMAIN.value},
            payload={"domain": "untrusted-root.badssl.com"},
        )
        self.run_task(task)
        (call,) = self.mock_db.save_task_result.call_args_list
        self.assertEqual(call.kwargs["status"], TaskStatus.INTERESTING)
        self.assertEqual(call.kwargs["status_reason"], "untrusted-root.badssl.com: certificate authority invalid")

    def test_untrusted_root_whitelisted(self) -> None:
        task = Task(
            {"type": TaskType.DOMAIN.value},
            payload={"domain": "untrusted-root.badssl.com"},
        )
        with patch.object(
            ExtraModulesConfig, "SSL_CHECKS_CA_ISSUER_WHITELIST", ["BadSSL Untrusted Root Certificate Authority"]
        ):
            self.run_task(task)
        (call,) = self.mock_db.save_task_result.call_args_list
        self.assertEqual(call.kwargs["status"], TaskStatus.OK)

    def test_expired(self) -> None:
        task = Task(
            {"type": TaskType.DOMAIN.value},
            payload={"domain": "expired.badssl.com"},
        )
        self.run_task(task)
        (call,) = self.mock_db.save_task_result.call_args_list
        self.assertEqual(call.kwargs["status"], TaskStatus.INTERESTING)
        self.assertIn(
            "expired.badssl.com : Certificate expired.",
            call.kwargs["status_reason"],
        )
        self.assertNotIn("certificate_authority_invalid", call.kwargs["data"])

    def test_wrong_host(self) -> None:
        task = Task(
            {"type": TaskType.DOMAIN.value},
            payload={"domain": "wrong-host.badssl.com"},
        )
        self.run_task(task)
        (call,) = self.mock_db.save_task_result.call_args_list
        self.assertEqual(call.kwargs["status"], TaskStatus.INTERESTING)
        self.assertIn(
            "wrong-host.badssl.com: certificate CN doesn't match hostname",
            call.kwargs["status_reason"],
        )
        self.assertNotIn("certificate_authority_invalid", call.kwargs["data"])

    def test_no_http_redirect(self) -> None:
        task = Task(
            {"type": TaskType.DOMAIN.value},
            payload={"domain": "http.badssl.com"},
        )
        self.run_task(task)
        (call,) = self.mock_db.save_task_result.call_args_list
        self.assertEqual(call.kwargs["status"], TaskStatus.INTERESTING)
        self.assertIn(
            "No https redirect from http://http.badssl.com to https detected, final url: http://http.badssl.com/",
            call.kwargs["status_reason"],
        )

    def test_heartbleed(self) -> None:
        task = Task(
            {"type": TaskType.DOMAIN.value},
            payload={"domain": "test-service-with-heartbleed"},
        )
        self.run_task(task)
        (call,) = self.mock_db.save_task_result.call_args_list
        self.assertEqual(call.kwargs["status"], TaskStatus.INTERESTING)
        self.assertEqual(call.kwargs["data"]["heartbleed"], True)
        self.assertIn(
            "test-service-with-heartbleed : Heartbleed vulnerable",
            call.kwargs["status_reason"],
        )
