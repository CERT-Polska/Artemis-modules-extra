import io
import unittest
import zipfile
from test.base import ArtemisModuleTestCase
from typing import Dict
from unittest.mock import patch

from artemis.binds import Service, TaskStatus, TaskType
from artemis.modules.leak_scanner import LeakScanner, _unpack_zip
from karton.core import Task

from extra_modules_config import ExtraModulesConfig


class LeakScannerTest(ArtemisModuleTestCase):
    # The reason for ignoring mypy error is https://github.com/CERT-Polska/karton/issues/201
    karton_class = LeakScanner

    def test_bad_redaction_detected(self) -> None:
        task = Task(
            {"type": TaskType.SERVICE, "service": Service.HTTP},
            payload={
                "host": "test-leak-scanner-service",
                "port": 80,
                "ssl": False,
            },
        )
        self.run_task(task)
        (call,) = self.mock_db.save_task_result.call_args_list
        self.assertEqual(call.kwargs["status"], TaskStatus.INTERESTING)
        self.assertIn("leaked sensitive data", call.kwargs["status_reason"].lower())

        data = call.kwargs["data"]
        self.assertEqual(data["documents_checked"], 3)
        self.assertEqual(len(data["documents_with_findings"]), 2)

        doc_result = data["documents_with_findings"][0]
        self.assertIn("bad_redaction.pdf", doc_result["url"])

        self.assertIn("bad_redaction", doc_result["findings"])
        leaked_items = doc_result["findings"]["bad_redaction"]
        self.assertEqual(len(leaked_items), 1)
        self.assertEqual(leaked_items[0]["text"], "SECRET: John Doe SSN 123-45-6789")

        # The same document inside a ZIP archive is found as well, and the finding
        # says which file in the archive it comes from.
        archive_result = data["documents_with_findings"][1]
        self.assertIn("documents.zip", archive_result["url"])
        archive_items = archive_result["findings"]["bad_redaction"]
        self.assertEqual(len(archive_items), 1)
        self.assertEqual(archive_items[0]["text"], "SECRET: John Doe SSN 123-45-6789")
        self.assertEqual(archive_items[0]["archive_member"], "reports/bad_redaction.pdf")


def make_zip(files: Dict[str, bytes]) -> bytes:
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return output.getvalue()


class UnpackZipTest(unittest.TestCase):
    def test_returns_only_files_a_check_applies_to(self) -> None:
        archive = make_zip(
            {
                "reports/a.pdf": b"%PDF-a",
                "B.PDF": b"%PDF-b",
                "notes.txt": b"text",
                "nested.zip": make_zip({"c.pdf": b"%PDF-c"}),
            }
        )
        self.assertEqual(_unpack_zip(archive), [("reports/a.pdf", b"%PDF-a"), ("B.PDF", b"%PDF-b")])

    def test_skips_files_larger_than_the_document_size_limit(self) -> None:
        # Highly compressible content: a few kilobytes in the archive, 1 MB when unpacked.
        archive = make_zip({"bomb.pdf": b"\x00" * 1024 * 1024, "small.pdf": b"%PDF-small"})
        with patch.object(ExtraModulesConfig, "LEAK_SCANNER_MAX_DOCUMENT_SIZE_BYTES", 1024):
            self.assertEqual(_unpack_zip(archive), [("small.pdf", b"%PDF-small")])

    def test_stops_at_the_total_unpacked_size_limit(self) -> None:
        archive = make_zip({"a.pdf": b"a" * 600, "b.pdf": b"b" * 600, "c.pdf": b"c" * 300})
        with patch.object(ExtraModulesConfig, "LEAK_SCANNER_MAX_ARCHIVE_UNPACKED_SIZE_BYTES", 1000):
            self.assertEqual([name for name, _ in _unpack_zip(archive)], ["a.pdf", "c.pdf"])

    def test_stops_at_the_file_count_limit(self) -> None:
        archive = make_zip({f"{i}.pdf": b"%PDF" for i in range(10)})
        with patch.object(ExtraModulesConfig, "LEAK_SCANNER_MAX_FILES_IN_ARCHIVE", 3):
            self.assertEqual([name for name, _ in _unpack_zip(archive)], ["0.pdf", "1.pdf", "2.pdf"])

    def test_skips_encrypted_files(self) -> None:
        archive = bytearray(make_zip({"encrypted.pdf": b"%PDF-encrypted", "plain.pdf": b"%PDF-plain"}))
        # zipfile can't write encrypted archives, so set the "encrypted" flag of the first file by hand,
        # in its local file header and in its central directory entry.
        archive[archive.index(b"PK\x03\x04") + 6] |= 0x1
        archive[archive.index(b"PK\x01\x02") + 8] |= 0x1
        self.assertEqual(_unpack_zip(bytes(archive)), [("plain.pdf", b"%PDF-plain")])

    def test_invalid_archive_raises_bad_zip_file(self) -> None:
        with self.assertRaises(zipfile.BadZipFile):
            _unpack_zip(b"this is not a zip archive")
