#!/usr/bin/env bash
# VESPER one-shot server deploy. Run on the VPS as root:
#   bash <(curl -fsSL https://raw.githubusercontent.com/bilalslaoui2098-hub/extrenal/main/deploy.sh)
# No paste needed. Generates the release-policy signing seed ON the VPS,
# installs it into /etc/vesperdash.env, prints the matching public key.
# After it prints PUBKEY=... send that line to the owner chat: the app must
# be rebuilt with that public key pinned before the new IPA is installed.
set -u
cd /tmp || exit 1
rm -rf extrenal-deploy
git clone --depth 1 -q https://github.com/bilalslaoui2098-hub/extrenal.git extrenal-deploy || { echo CLONE_FAILED; exit 1; }

if [ -f /opt/vesper-license/server.py ]; then
  cp -a /opt/vesper-license/server.py /opt/vesper-license/server.py.bak-deploy
  cp extrenal-deploy/license-api/server.py /opt/vesper-license/server.py
  echo license-api-updated
fi
if [ -f /opt/vesperdash/app/server.py ]; then
  cp -a /opt/vesperdash/app/server.py /opt/vesperdash/app/server.py.bak-deploy
  cp extrenal-deploy/vesperdash/server.py /opt/vesperdash/app/server.py
  echo vesperdash-updated
fi

for f in /etc/vesper-license.env /etc/vesperdash.env; do
  [ -f "$f" ] || continue
  cp -a "$f" "$f.bak-deploy"
  grep -q "^TRUST_PROXY_HEADERS=" "$f" && sed -i "s/^TRUST_PROXY_HEADERS=.*/TRUST_PROXY_HEADERS=1/" "$f" || echo "TRUST_PROXY_HEADERS=1" >> "$f"
done

if [ -f /etc/vesper-license.env ]; then
  grep -q "^LICENSE_API_REQUIRE_HTTPS=" /etc/vesper-license.env && sed -i "s/^LICENSE_API_REQUIRE_HTTPS=.*/LICENSE_API_REQUIRE_HTTPS=1/" /etc/vesper-license.env || echo "LICENSE_API_REQUIRE_HTTPS=1" >> /etc/vesper-license.env
  echo https-required-set
fi

# --- policy signing seed: generate once on the VPS, reuse afterwards ---
if [ -f /etc/vesperdash.env ] && grep -q "^VESPERDASH_POLICY_SIGNING_SEED=.\+" /etc/vesperdash.env; then
  echo seed-kept
else
  PYBIN=""
  for c in /opt/vesperdash/venv/bin/python python3; do command -v "$c" >/dev/null 2>&1 && PYBIN="$c" && break; done
  if [ -z "$PYBIN" ]; then echo NO_PYTHON; exit 1; fi
  SEED=$("$PYBIN" -c "import secrets,base64;print(base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b'=').decode())")
  touch /etc/vesperdash.env
  grep -q "^VESPERDASH_POLICY_SIGNING_SEED=" /etc/vesperdash.env && sed -i "s|^VESPERDASH_POLICY_SIGNING_SEED=.*|VESPERDASH_POLICY_SIGNING_SEED=${SEED}|" /etc/vesperdash.env || echo "VESPERDASH_POLICY_SIGNING_SEED=${SEED}" >> /etc/vesperdash.env
  echo seed-created
fi

systemctl restart vesper-license 2>/dev/null || true
systemctl restart vesperdash 2>/dev/null || true
sleep 2
echo "license: $(systemctl is-active vesper-license 2>/dev/null || echo ?)"
echo "dash: $(systemctl is-active vesperdash 2>/dev/null || echo ?)"

# --- print the public key that must be pinned in the next app build ---
if [ -f /etc/vesperdash.env ]; then
  SEED=$(grep "^VESPERDASH_POLICY_SIGNING_SEED=" /etc/vesperdash.env | cut -d= -f2)
  PYBIN=""
  for c in /opt/vesperdash/venv/bin/python python3; do command -v "$c" >/dev/null 2>&1 && PYBIN="$c" && break; done
  if [ -n "$SEED" ]; then
    PUB=$("$PYBIN" -c "
import base64,sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
s=sys.argv[1]; s+='='*((4-len(s)%4)%4)
seed=base64.urlsafe_b64decode(s)
pub=Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
print(base64.urlsafe_b64encode(pub).rstrip(b'=').decode())
" "$SEED" 2>/dev/null || echo DERIVE_FAILED)
    echo "PUBKEY=${PUB}"
  fi
fi
echo "--- policy check:"
curl -s https://api.vesperdash.com/api/release-policy | head -c 400 || true
echo
echo DONE
