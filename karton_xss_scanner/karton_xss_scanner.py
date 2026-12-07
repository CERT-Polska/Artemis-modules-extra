import logging
import math
import os
import string
import subprocess
from urllib.parse import parse_qs, quote, urlencode, urlparse, urlunparse

import requests
from artemis import http_requests, load_risk_class, utils
from artemis.binds import Service, TaskStatus, TaskType
from artemis.config import Config
from artemis.crawling import get_injectable_parameters
from artemis.module_base import ArtemisBase
from artemis.task_utils import get_target_url
from karton.core import Task
from karton.core.task import TaskPriority

logger = utils.build_logger(__name__)

XSS_PLACEHOLDER = "{xss}"


def prepare_crawling_result(output_str: str) -> list[str]:
    # Prepare set of vectors based on output from XSStrike library.
    lines = output_str.splitlines()
    vectors = set()

    for line in lines:
        # Match the XSStrike markers case-insensitively, but keep the original case of the URL and
        # parameter names, as paths and parameter names are case-sensitive.
        line = line.replace(" ", "")
        lowercase_line = line.lower()

        if "vulnerablewebpage:" in lowercase_line:
            webpage = ""
            webpage = line[lowercase_line.index("vulnerablewebpage:") + len("vulnerablewebpage:") :]
            if webpage.count("http") == 2:
                webpage = webpage[: webpage[webpage.index("http") + 4 :].index("http") + 4]

            elif webpage.count("http") > 2:
                continue

            webpage = webpage[:-1] if webpage[-1] == "/" else webpage

        elif "vectorfor" in lowercase_line:
            parameter = line[lowercase_line.index("vectorfor") + len("vectorfor") :].split(":")[0]
            vector = "?" + parameter + "=" + XSS_PLACEHOLDER
            if webpage:
                vectors.add(webpage + vector)

    return list(vectors)


def add_params(priority: TaskPriority, log: logging.Logger, url: str) -> str:
    injectable_params = get_injectable_parameters(priority, url)
    log.info("Obtained parameters: %s for url %s", injectable_params, url)

    xss_params_file = os.path.join("/opt/xss_params.txt")
    with open(xss_params_file, "r") as file:
        common_params = file.read().splitlines()
        common_params = [param.strip() for param in common_params if param.strip() and not param.startswith("#")]

    parsed_url = urlparse(url)

    query_params = parse_qs(parsed_url.query)

    for param in injectable_params + common_params:
        if param not in query_params:
            query_params[param] = ["testvalue"]

    new_query = urlencode(query_params, doseq=True)

    return urlunparse(parsed_url._replace(query=new_query))


@load_risk_class.load_risk_class(load_risk_class.LoadRiskClass.MEDIUM)
class XssScanner(ArtemisBase):  # type: ignore
    identity = "xss_scanner"
    """
    Checks for potential XSS vulnerabilities.
    Preapre result with parameters that can be exploited and further test with specific payloads.
    """

    num_retries = Config.Miscellaneous.SLOW_MODULE_NUM_RETRIES
    filters = [
        # We run on all HTTP services, as even if it's a known CMS, it may contain custom plugins
        # and therefore it's worth scanning.
        {"type": TaskType.SERVICE.value, "service": Service.HTTP.value},
    ]

    def _process(self, current_task: Task, host: str) -> None:
        host_sanitized = quote(host, safe="/:.?=&-_[]")
        assert host_sanitized.startswith("http://") or host_sanitized.startswith("https://")
        assert all(i.lower() in "/:.?=&-_[]%" + string.ascii_lowercase + string.digits for i in host_sanitized)

        if Config.Miscellaneous.CUSTOM_USER_AGENT:
            user_agent = Config.Miscellaneous.CUSTOM_USER_AGENT
        else:
            user_agent = "Mozilla/5.0"

        if self.requests_per_second_for_current_tasks:
            delay = math.ceil(1.0 / self.requests_per_second_for_current_tasks)
        else:
            delay = 0

        output = subprocess.run(
            ["sh", "run_crawler.sh", host_sanitized, user_agent, str(delay)], stdout=subprocess.PIPE
        )
        output_str = output.stdout.decode("utf-8")
        vectors = prepare_crawling_result(output_str)
        vectors_filtered = []
        for vector in vectors:
            # We need to add something before " in order to check whether " is not prefixed with \ to prevent
            # FPs when the payload is echoed back in Javascript context. The same is done e.g. by
            # https://github.com/projectdiscovery/nuclei-templates/blob/main/http/vulnerabilities/generic/xss-fuzz.yaml

            payload = 'test"><testpayload'
            try:
                response = http_requests.get(vector.replace(XSS_PLACEHOLDER, payload)).content
                if payload in response:
                    vectors_filtered.append(vector)
            except requests.exceptions.RequestException:
                continue

        error_messages = ["error", "timeout"]
        if vectors_filtered:
            status = TaskStatus.INTERESTING
            status_reason = "Detected XSS vulnerabilities: {}".format(str(vectors_filtered))

        elif any(msg in output_str for msg in error_messages):
            status = TaskStatus.ERROR
            status_reason = "Error or timeout occurred"

        else:
            status = TaskStatus.OK
            status_reason = "Could not identify any XSS Vulnerability"

        self.save_task_result(
            task=current_task,
            status=status,
            status_reason=status_reason,
            data={"result": vectors_filtered},
        )

    def run(self, current_task: Task) -> None:
        target_host = get_target_url(current_task)

        target_host = add_params(current_task.priority, self.log, target_host)

        self.log.info("Requested to check if %s has XSS Vulnerabilities", target_host)
        self._process(current_task, target_host)


if __name__ == "__main__":
    XssScanner.parallel_loop()
