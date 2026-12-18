#!/bin/bash
# Run as root on a dedicated, fresh Ubuntu server after approving the ACME terms.
set -euo pipefail
cd "$(dirname "$0")"
ip=$(python3 -c 'import ipaddress,sys; print(ipaddress.IPv4Address(sys.argv[1]))' "${1:?public IPv4 required}")
export DEBIAN_FRONTEND=noninteractive
apt-get -o Acquire::Retries=3 update
apt-get -o DPkg::Lock::Timeout=180 install -y docker.io git curl nginx python3-venv cron
command -v docker || apt-get install -y docker-cli
systemctl enable --now docker nginx
install -d /var/www/html/.well-known/acme-challenge
if [[ ! -e /etc/letsencrypt/live/flaskr/fullchain.pem ]]; then
    echo 'server { listen 80 default_server; location /.well-known/acme-challenge/ { root /var/www/html; } location / { return 503; } }' > /etc/nginx/sites-available/flaskr
    ln -sfn /etc/nginx/sites-available/flaskr /etc/nginx/sites-enabled/default
    nginx -t && systemctl reload nginx
fi
install -d -m 700 /etc/flaskr
if [[ ! -s /etc/flaskr/server.env ]]; then
    (umask 077; printf 'FLASK_SECRET_KEY=%s\n' "$(openssl rand -hex 32)" > /etc/flaskr/server.env)
fi
install -m 755 flaskr-deploy /usr/local/sbin/
install -m 644 flaskr-deploy.service flaskr-deploy.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now flaskr-deploy.timer
systemctl start --no-block flaskr-deploy.service
python3 -m venv /opt/flaskr-certbot
/opt/flaskr-certbot/bin/pip install --only-binary=:all: 'certbot>=5.4,<7'
/opt/flaskr-certbot/bin/certbot certonly -n --agree-tos --register-unsafely-without-email \
    --preferred-profile shortlived --webroot -w /var/www/html --cert-name flaskr \
    --ip-address "$ip" --keep-until-expiring
sed "s/FLASKR_IP/$ip/g" nginx.conf > /etc/nginx/sites-available/flaskr
ln -sfn /etc/nginx/sites-available/flaskr /etc/nginx/sites-enabled/default
nginx -t
systemctl reload nginx
echo '17 */6 * * * root /opt/flaskr-certbot/bin/certbot renew -q --deploy-hook "systemctl reload nginx"' > /etc/cron.d/flaskr-certbot
systemctl enable --now cron
echo "HTTPS configured for $ip"
