FROM php:8.2-apache

WORKDIR /var/www/html

RUN apt-get update && apt-get install -y \
    mariadb-server unzip \
    && rm -rf /var/lib/apt/lists/*

RUN docker-php-ext-install mysqli

COPY moodle-4.5-stripped.zip /tmp/moodle.zip
RUN unzip /tmp/moodle.zip -d /tmp && \
    cp -R /tmp/moodle/* /var/www/html/ && \
    rm -rf /tmp/moodle /tmp/moodle.zip

# Simulate an obsolete release because the bundled 4.5 branch is still supported.
RUN sed -i 's/^## 4[.]5$/## 4.4/' /var/www/html/UPGRADING.md

COPY config.php /var/www/html/config.php

RUN chmod -R 755 /var/www/html

RUN mkdir -p /var/www/moodledata && \
    chmod -R 777 /var/www/moodledata
