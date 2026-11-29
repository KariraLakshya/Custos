#!/usr/bin/env bash
# `pnpm images:up`: brings the Custos stack up from its images alone (ADR 0019).
#   1. secrets file (env.sh), if missing
#   2. postgres, seal store, redis and the network owner
#   3. migrations, from custos-tools
#   4. API keys, from custos-tools, unless the file already holds active ones
#      with every scope they now need
#   5. the dashboard's accepted audit seal key (public), from the audit seed
#   6. the services, in dependency order, waiting until each is healthy,
#      including the stack's company login (keycloak-sso, before identity)
#   7. the stand-in tools mock-database and mock-slack stored in the vault,
#      as `pnpm demo` does
# Needs `pnpm images:build` first. Prints no secret.
set -euo pipefail
export MSYS_NO_PATHCONV=1 # Git Bash: leave /opt/... arguments alone

cd "$(dirname "$0")/../../.."
ENV_FILE="infra/docker/images.env"
export CUSTOS_IMAGES_ENV="$ENV_FILE"
compose() {
  docker compose --env-file "$ENV_FILE" -f infra/docker/docker-compose.yml --profile images "$@"
}
KEY_VARS="CUSTOS_OPERATOR_KEY IDENTITY_SERVICE_KEY REVOCATION_SERVICE_KEY VAULT_SERVICE_KEY"

bash infra/docker/images/env.sh

echo "images: starting postgres, seal-store, redis"
compose up -d --wait postgres seal-store redis custos-net

echo "images: migrating"
compose run --rm --no-deps -T tools custos-migrate

# The keys in the file are usable only if the database still holds them
# active (a wiped volume, or expiry, leaves them dangling) and each still has
# every scope `custos-admin dev-keys` now gives it (ADR 0022 §3: a key made
# before a scope was added would be refused once its route is guarded).
# `dev-keys --check` decides, from the keys passed in the environment (never
# on a command line), and prints variable names only. A subshell, so the
# exported values cannot shadow the file's when compose starts the services.
keys_usable() (
  for var in $KEY_VARS; do
    export "$var=$(sed -n "s/^${var}=//p" "$ENV_FILE")"
  done
  compose run --rm --no-deps -T \
    -e CUSTOS_OPERATOR_KEY -e IDENTITY_SERVICE_KEY -e REVOCATION_SERVICE_KEY -e VAULT_SERVICE_KEY \
    tools custos-admin dev-keys --check
)

if keys_usable; then
  echo "images: API keys in $ENV_FILE are active and have their scopes"
else
  echo "images: creating API keys (custos-admin dev-keys)"
  created="$(compose run --rm --no-deps -T tools custos-admin dev-keys --shell bash --expires-in 90d)"
  tmp="$ENV_FILE.tmp"
  umask 077
  grep -vE "^($(echo "$KEY_VARS" | tr ' ' '|'))=" "$ENV_FILE" >"$tmp" || true
  printf '%s\n' "$created" | tr -d '\r' | sed -n 's/^export \([A-Z_]*=custos_.*\)$/\1/p' >>"$tmp"
  mv "$tmp" "$ENV_FILE"
  for var in $KEY_VARS; do
    grep -q "^${var}=custos_" "$ENV_FILE" || {
      echo "images: $var was not created" >&2
      exit 1
    }
  done
fi

# The audit log's seal key the dashboard accepts (screen G, ADR 0022 §5):
# the public half of the file's AUDIT_SIGNING_SEED, worked out inside
# custos-tools with Node's own crypto. The seed goes in through the
# environment, never a command line; only the public key comes out.
seal_key="$(
  AUDIT_SIGNING_SEED="$(sed -n 's/^AUDIT_SIGNING_SEED=//p' "$ENV_FILE")"
  export AUDIT_SIGNING_SEED
  compose run --rm --no-deps -T -e AUDIT_SIGNING_SEED tools node --input-type=module -e '
import { createPrivateKey, createPublicKey } from "node:crypto";
const seed = Buffer.from(process.env.AUDIT_SIGNING_SEED ?? "", "hex");
if (seed.length !== 32) process.exit(1);
const der = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]);
const jwk = createPublicKey(createPrivateKey({ key: der, format: "der", type: "pkcs8" })).export({ format: "jwk" });
const bytes = Buffer.concat([Buffer.from([0xed, 0x01]), Buffer.from(jwk.x, "base64url")]);
const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
let n = BigInt("0x" + bytes.toString("hex"));
let out = "";
while (n > 0n) { out = alphabet[Number(n % 58n)] + out; n /= 58n; }
console.log("z" + out);
' | tr -d '\r'
)"
case "$seal_key" in
  z6Mk*) ;;
  *)
    echo "images: could not work out the audit seal key from $ENV_FILE" >&2
    exit 1
    ;;
esac
tmp="$ENV_FILE.tmp"
umask 077
grep -v '^DASHBOARD_AUDIT_SEAL_KEYS=' "$ENV_FILE" >"$tmp" || true
echo "DASHBOARD_AUDIT_SEAL_KEYS=$seal_key" >>"$tmp"
mv "$tmp" "$ENV_FILE"
echo "images: dashboard accepts the audit seal key $seal_key"

echo "images: starting services (waits for each to be healthy)"
compose up -d --wait

echo "images: storing stand-in tool credentials"
compose exec -T tools node --input-type=module -e '
const key = process.env.CUSTOS_OPERATOR_KEY;
for (const tool of ["mock-database", "mock-slack"]) {
  const r = await fetch("http://localhost:4002/credentials", {
    method: "POST",
    headers: { "content-type": "application/json", authorization: `Bearer ${key}` },
    body: JSON.stringify({ tool, secret: "any-placeholder-secret" }),
  });
  if (!r.ok) { console.error(`seeding ${tool} failed: vault returned ${r.status}`); process.exit(1); }
}
'

cat <<'EOF'
images: Custos is up from its images.
  dashboard   http://localhost:4005   (sign in at /login as alice)
  identity    http://localhost:4001   vault       http://localhost:4002
  revocation  http://localhost:4003   audit       http://localhost:4004
  company login (Keycloak)  http://localhost:8280   users alice / alice-dev-password,
                            bob / bob-dev-password (throwaway, infra/sso/realm-custos.json)
Run the CLI inside the stack (operator key already set there):
  docker compose --env-file infra/docker/images.env -f infra/docker/docker-compose.yml --profile images exec tools custos --help
Stop: pnpm images:down
EOF
