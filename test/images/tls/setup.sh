#!/bin/sh
set -eu

# Only public material and the request log are shared with the scanner.
issue() {
    name=$1
    subject=$2
    shift 2
    openssl req -new -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
        -days 90 -subj "$subject" -keyout "$name.key" -out "$name.pem" "$@"
}

issue_ca() {
    issue "$@" -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign
}

issue_ca root /CN=Trusted
issue_ca private /CN=Private
issue_ca unnamed /O=Unnamed
issue_ca intermediate /CN=Intermediate -CA root.pem -CAkey root.key
issue_ca impostor /CN=Intermediate -CA root.pem -CAkey root.key
openssl req -new -x509 -key intermediate.key -days 90 -subj /CN=Intermediate \
    -CA private.pem -CAkey private.key -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign -out alternate.pem
cp root.pem /public/root.pem
openssl x509 -in intermediate.pem -outform DER -out /public/issuer.der
: > /public/requests.log

leaf() {
    host=$1
    issuer=$2
    shift 2
    issue "$host" "/CN=$host.tls.example.com" -CA "$issuer.pem" -CAkey "$issuer.key" \
        -addext "subjectAltName=DNS:$host.tls.example.com" -addext basicConstraints=CA:FALSE "$@"
}

leaf valid intermediate
cat intermediate.pem >> valid.pem
leaf cross intermediate
cat alternate.pem intermediate.pem >> cross.pem
leaf unrelated intermediate
cat intermediate.pem private.pem >> unrelated.pem
leaf wrongkey intermediate
cat impostor.pem >> wrongkey.pem
leaf included private
cat private.pem >> included.pem
leaf omitted private
leaf nocn unnamed
leaf expired root -not_before 20200101000000Z -not_after 20210101000000Z
leaf combined private -not_before 20200101000000Z -not_after 20210101000000Z
issue self /CN=self.tls.example.com -addext subjectAltName=DNS:self.tls.example.com -addext basicConstraints=CA:FALSE
leaf recover intermediate -addext authorityInfoAccess=caIssuers\;URI:http://recover.tls.example.com/issuer.der
leaf missing intermediate -addext authorityInfoAccess=caIssuers\;URI:http://missing.tls.example.com/unavailable.der
leaf redirect root
leaf resource root
leaf dual private
openssl req -new -x509 -nodes -newkey rsa:2048 -days 90 -subj /CN=dual.tls.example.com \
    -CA unnamed.pem -CAkey unnamed.key -addext subjectAltName=DNS:dual.tls.example.com \
    -addext basicConstraints=CA:FALSE -keyout rsa.key -out rsa.pem

cat > /etc/nginx/conf.d/default.conf <<'EOF_NGINX'
log_format requests '$host $request_uri $status $http_user_agent';
access_log /public/requests.log requests;
server {
    listen 80;
    location = /issuer.der { root /public; default_type application/pkix-cert; }
    location = /unavailable.der { return 404; }
    location / { return 301 https://$host/; }
}
EOF_NGINX

site() {
    cat >> /etc/nginx/conf.d/default.conf <<EOF_SITE
server {
    listen 443 ssl;
    server_name $1;
    ssl_certificate /certs/$2.pem;
    ssl_certificate_key /certs/$2.key;
    default_type text/html;
    $3
}
EOF_SITE
}

# The worker skips hosts serving the same content as their parent.
site tls.example.com valid 'return 200 "parent";'
page='return 200 "<html><body>Local certificate verification test fixture</body></html>";'
for host in valid cross unrelated wrongkey included omitted nocn expired combined self recover missing; do
    site "$host.tls.example.com" "$host" "$page"
done
site wrong.tls.example.com valid "$page"
site dual.tls.example.com dual "ssl_certificate /certs/rsa.pem; ssl_certificate_key /certs/rsa.key; $page"
site redirect.tls.example.com redirect 'return 302 https://omitted.tls.example.com/;'
site resource.tls.example.com resource 'return 200 "<html><img src=https://omitted.tls.example.com/image></html>";'
exec nginx -g 'daemon off;'
