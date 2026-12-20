#!/bin/bash
# End-to-end check of a real deployment shape: Traefik terminating TLS on a custom domain in front of
# Compendium, with Pocket ID as the OIDC provider. Everything runs in Docker; browsers are driven by Playwright.
#   ./run.sh            run from a clean stack, then tear it down
#   KEEP=1 ./run.sh     leave the stack running afterwards
set -euo pipefail
cd "$(dirname "$0")"
export PATH=$HOME/.hermes/tools/node-26.15.1-darwin-arm64/bin:/opt/homebrew/bin:$PATH
DC=$(command -v docker-compose || echo "docker compose")
APP=https://compendium.localtest.me:8443
IDP=https://id.localtest.me:8443
API_KEY=test-only-static-api-key-0123456789

docker image inspect compendium-server:dev >/dev/null 2>&1 || { echo "build the image first: docker build -t compendium-server:dev ../.."; exit 1; }

# A throwaway local CA (never installed into the system trust store) and a certificate for both names.
[ -f certs/local.pem ] || CAROOT=$PWD/certs mkcert -cert-file certs/local.pem -key-file certs/local-key.pem compendium.localtest.me id.localtest.me

$DC --profile app down -v >/dev/null 2>&1 || true
rm -f .env
$DC up -d traefik pocket-id
echo "waiting for Pocket ID through Traefik..."
for i in $(seq 1 60); do curl -fs --cacert certs/rootCA.pem $IDP/.well-known/openid-configuration >/dev/null 2>&1 && break; sleep 2; done

OUT=$(python3 provision-pocket-id.py $IDP certs/rootCA.pem $API_KEY $APP)
printf 'OIDC_CLIENT_ID=%s\nOIDC_CLIENT_SECRET=%s\n' \
  "$(echo "$OUT" | python3 -c 'import sys,json;print(json.load(sys.stdin)["client_id"])')" \
  "$(echo "$OUT" | python3 -c 'import sys,json;print(json.load(sys.stdin)["secret_raw"]["secret"])')" > .env
$DC --profile app up -d compendium
echo "waiting for Compendium to become healthy (Traefik only routes healthy containers)..."
for i in $(seq 1 60); do curl -fs --cacert certs/rootCA.pem $APP/healthz >/dev/null 2>&1 && break; sleep 2; done
curl -fs --cacert certs/rootCA.pem $APP/healthz >/dev/null

set +e
(cd ../../web && NODE_EXTRA_CA_CERTS=$OLDPWD/certs/rootCA.pem POCKET_API_KEY=$API_KEY npx playwright test -c playwright.traefik.config.ts)
STATUS=$?
if [ $STATUS -ne 0 ]; then
  echo "--- tests failed; stack state for debugging"
  $DC ps 2>&1 | tail -5
  $DC logs --tail 15 traefik compendium 2>&1 | cut -c1-240
fi
[ "${KEEP:-0}" = 1 ] || $DC --profile app down -v >/dev/null 2>&1
exit $STATUS
