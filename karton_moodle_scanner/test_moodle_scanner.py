import sys
from unittest.mock import patch

from test.base import ArtemisModuleTestCase

from artemis.binds import TaskStatus, TaskType, WebApplication
from artemis.modules.moodle_scanner import MoodleScanner
from karton.core import Task


class MoodleScannerTestCase(ArtemisModuleTestCase):
    karton_class = MoodleScanner

    def test_moodle_obsolete_version(self) -> None:
        task = Task(
            {"type": TaskType.WEBAPP.value, "webapp": WebApplication.MOODLE.value},
            payload={"url": "http://test-service-with-obsolete-moodle:80"},
        )
        with patch.object(self.karton, "run", wraps=self.karton.run) as scanner_run:
            self.run_task(task)
        results = self.mock_db.save_task_result.call_args_list
        print(
            f"Moodle CI task={task.uid} scanner_run_calls={scanner_run.call_count} saved_results={len(results)}",
            file=sys.stderr,
        )
        for result in results:
            print(
                f"Moodle CI status={result.kwargs.get('status')!r} "
                f"reason={result.kwargs.get('status_reason')!r} data={result.kwargs.get('data')!r}",
                file=sys.stderr,
            )
        (call,) = results
        self.assertEqual(
            call.kwargs["status"],
            TaskStatus.INTERESTING,
            msg=f"Saved reason={call.kwargs.get('status_reason')!r}, data={call.kwargs.get('data')!r}",
        )
        self.assertEqual(
            call.kwargs["status_reason"],
            "Moodle version: 4.5 is obsolete (reason: Found ## 4.5\n in /UPGRADING.md).",
        )
