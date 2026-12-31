FROM nginx:alpine
RUN apk add --no-cache openssl
COPY setup.sh /setup.sh
WORKDIR /certs
CMD ["sh", "/setup.sh"]
