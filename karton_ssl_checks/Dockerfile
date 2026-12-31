FROM certpl/artemis:latest AS runtime

RUN apk upgrade --no-cache --available && apk add --no-cache git chromium chromium-swiftshader

COPY karton_ssl_checks/requirements.txt /requirements_ssl_checks.txt
# We don't run `pip install -r /requirements.txt -r /requirements_ssl_checks.txt` because sometimes
# the sslyze requirements conflict with Artemis ones (e.g. sslyze requires slightly older `cryptography`
# version).
RUN pip install setuptools==82.0.1
RUN pip install -r /requirements_ssl_checks.txt --no-build-isolation

WORKDIR /opt/

COPY extra_modules_config.py /opt/
COPY karton_ssl_checks/karton_ssl_checks.py /opt/artemis/modules/
COPY karton_ssl_checks/test_ssl_checks.py /opt/
COPY test /opt/test

FROM runtime AS local-tests
RUN apk add --no-cache nss-tools
COPY karton_ssl_checks/test_local_ssl.py /opt/

FROM runtime AS production
