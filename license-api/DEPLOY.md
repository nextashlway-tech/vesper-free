# Deploy VESPER License API + panel on a VPS

Tested layout: Ubuntu 22.04/24.04, Python 3, nginx reverse proxy, systemd,
HTTPS with Let's Encrypt. The panel is served by the same Flask app at `/`.

## 0. Before you start

- A VPS with a public IPv4 address.
- A domain or subdomain, for example `license.yourdomain.com`, with an `A`
  record pointing to the VPS IP.
- Ports 80 and 443 open in the VPS firewall/provider panel.

## 1. Install packages

```bash
sudo apt update
sudo apt install -y python3-venv python3-pip nginx rsync
```

## 2. Upload the API folder

From your computer (run in the project root):

```bash
rsync -avz --exclude '.secrets' --exclude 'data' --exclude '__pycache__' \
  extrenal-main/license-api/ root@YOUR_VPS_IP:/opt/vesper-license/

# SDK files for the panel's SDK page (downloads).
rsync -avz extrenal-main/sdk/ root@YOUR_VPS_IP:/opt/vesper-license/sdk/
```

Copy the signing seed separately and keep it private:

```bash
ssh root@YOUR_VPS_IP 'mkdir -p /opt/vesper-license/.secrets && chmod 700 /opt/vesper-license/.secrets'
scp extrenal-main/license-api/.secrets/rs1.seed root@YOUR_VPS_IP:/opt/vesper-license/.secrets/rs1.seed
ssh root@YOUR_VPS_IP 'chmod 600 /opt/vesper-license/.secrets/rs1.seed'
```

## 3. System user, folders and Python environment

```bash
ssh root@YOUR_VPS_IP
sudo useradd --system --no-create-home --shell /usr/sbin/nologin vesper || true
sudo mkdir -p /var/lib/vesper-license
sudo chown -R vesper:vesper /var/lib/vesper-license /opt/vesper-license
cd /opt/vesper-license
sudo -u vesper python3 -m venv .venv
sudo -u vesper .venv/bin/pip install --upgrade pip
sudo -u vesper .venv/bin/pip install -r requirements.txt
```

## 4. Environment file (secrets)

```bash
TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
SEED="$(cat /opt/vesper-license/.secrets/rs1.seed)"
sudo tee /etc/vesper-license.env >/dev/null <<EOF
LICENSE_API_DATA=/var/lib/vesper-license
LICENSE_API_ADMIN_TOKEN=$TOKEN
LICENSE_API_SIGNING_KEY_ID=rs1
LICENSE_API_SIGNING_SEED=$SEED
LICENSE_API_REQUIRE_HTTPS=1
EOF
sudo chmod 600 /etc/vesper-license.env
sudo chown root:vesper /etc/vesper-license.env
echo "ADMIN TOKEN: $TOKEN"    # save this to log in to the panel
```

The seed is only used on the first boot when the database has no signing key.
After that it lives in the database. Back up `/var/lib/vesper-license`.

## 5. systemd service

```bash
sudo tee /etc/systemd/system/vesper-license.service >/dev/null <<'EOF'
[Unit]
Description=VESPER License API
After=network.target

[Service]
User=vesper
Group=vesper
WorkingDirectory=/opt/vesper-license
EnvironmentFile=/etc/vesper-license.env
ExecStart=/opt/vesper-license/.venv/bin/gunicorn -b 127.0.0.1:8787 --workers 2 --threads 4 server:app
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable --now vesper-license
sudo systemctl status vesper-license --no-pager
```

Check locally:

```bash
curl -sS http://127.0.0.1:8787/healthz
```

## 6. nginx reverse proxy + HTTPS

```bash
sudo tee /etc/nginx/sites-available/vesper-license >/dev/null <<'EOF'
server {
    listen 80;
    listen [::]:80;
    server_name license.yourdomain.com;

    client_max_body_size 1m;

    location / {
        proxy_pass http://127.0.0.1:8787;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
EOF
sudo ln -sf /etc/nginx/sites-available/vesper-license /etc/nginx/sites-enabled/vesper-license
sudo nginx -t && sudo systemctl reload nginx

sudo apt install -y certbot python3-certbot-nginx
sudo certbot --nginx -d license.yourdomain.com -m you@example.com --agree-tos --redirect
```

Open `https://license.yourdomain.com/` in a browser. Log in with the admin
token printed in step 4.

## 7. First use

1. In the panel open **Packages** → **+ New package** (for example `vesper`).
   Copy the `token` and `hmac_secret` shown once.
2. Open **Licenses** → **+ New license** and create keys.
3. Build the app with:
   - `VESPER_LICENSE_URL=https://license.yourdomain.com`
   - `VESPER_PACKAGE_TOKEN=<package token>`
   - `VESPER_HMAC_SECRET=<package hmac secret>`

   Add the two secrets to GitHub Actions Secrets and set
   `VESPER_LICENSE_URL` in the build environment/variables.
4. Keep `legacy_v2_enabled` ON until your VesperDash bridge verifies V4.
   Then switch it OFF and rebuild the app.

## 8. Firewall (if enabled)

```bash
sudo ufw allow OpenSSH
sudo ufw allow 'Nginx Full'
sudo ufw enable
```

## 9. Updates and backups

Update the code:

```bash
rsync -avz --exclude '.secrets' --exclude 'data' --exclude '.venv' --exclude '__pycache__' \
  extrenal-main/license-api/ root@YOUR_VPS_IP:/opt/vesper-license/
ssh root@YOUR_VPS_IP 'sudo systemctl restart vesper-license'
```

Backup the database and env:

```bash
ssh root@YOUR_VPS_IP 'sudo tar czf /root/vesper-license-backup-$(date +%F).tgz /var/lib/vesper-license /etc/vesper-license.env'
```

Rotate the admin token: edit `LICENSE_API_ADMIN_TOKEN` in
`/etc/vesper-license.env` and run `sudo systemctl restart vesper-license`.

Rotate the response signing key: **Signing Keys** → **+ Generate signing key**
(copy the new public key into `VesperSDKConfig.responsePublicKeys` in the app),
rebuild, publish. Then set the old package to `legacy_v2_enabled: false`.
