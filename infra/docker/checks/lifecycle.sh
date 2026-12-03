#!/usr/bin/env bash
# The step 4 lifecycle (docs/getting-started.md) against the running image stack (`pnpm
# images:up`), entirely inside a custos-tools container that shares the
# services' network namespace: no host Node, no source mount.
#   operator key (custos-admin) → store the stand-in tool passwords →
#   register → verify → use before grant: denied → grant → use: allowed →
#   other tool: denied → revoke → use: AGENT_REVOKED →
#   dashboard: signed out 401 → sign in as alice through the stack's company
#   login → /api/session, /api/now, /api/proof (Verified with the seal key
#   up.sh gave it) → sign out → 401 (ADR 0022 §4, §5)
# The operator key is created, used and revoked inside the container; it is
# never on a host command line or in this script's output.
#
# Usage: lifecycle.sh
#   LIFECYCLE_NETNS_CONTAINER  container whose network namespace to join
#                              (default: the running container publishing 4001)
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

TOOLS_IMAGE="${TOOLS_IMAGE:-custos-tools:local}"
owner="${LIFECYCLE_NETNS_CONTAINER:-$(docker ps -q --filter publish=4001 | head -n1)}"
if [ -z "$owner" ]; then
  bad "no running container publishes port 4001: start the stack with pnpm images:up"
  finish lifecycle
fi
if ! docker image inspect "$TOOLS_IMAGE" >/dev/null 2>&1; then
  bad "$TOOLS_IMAGE: image not found"
  finish lifecycle
fi

work="$(mktemp -d)"
chmod 700 "$work"
trap 'rm -rf "$work"' EXIT
# Only DATABASE_URL is needed (custos-admin); take the stack's own value.
: >"$work/tools.env"
chmod 600 "$work/tools.env"
if [ -f "$IMAGES_ENV" ] && grep -q '^DATABASE_URL=' "$IMAGES_ENV"; then
  grep '^DATABASE_URL=' "$IMAGES_ENV" >"$work/tools.env"
else
  echo "DATABASE_URL=postgres://custos:custos@postgres:5432/custos" >"$work/tools.env"
fi

# Runs inside custos-tools (POSIX sh, as the image's non-root user).
read -r -d '' INNER <<'EOS'
set -u
cd "$(mktemp -d)" || exit 2
fails=0
ok() { echo "  ok   $*"; }
bad() { echo "  FAIL $*"; fails=$((fails + 1)); }
# run NAME CMD...: stdout → NAME.out, stderr → NAME.err, exit code → rc
run() { name=$1; shift; "$@" >"$name.out" 2>"$name.err"; rc=$?; }
first() { head -n1 "$1" | cut -c1-160; }

run key custos-admin key create --kind operator --name images-lifecycle-check \
  --scopes credentials:write,policies:write,agents:revoke,agents:register,audit:read,revocations:read,policies:read,agents:read --expires-in 1h
key_id=$(sed -n 's/^id: *//p' key.out)
CUSTOS_OPERATOR_KEY=$(sed -n 's/^key: *//p' key.out)
rm -f key.out
if [ "$rc" -ne 0 ] || [ -z "$key_id" ] || [ -z "$CUSTOS_OPERATOR_KEY" ]; then
  bad "custos-admin key create: exit $rc — $(first key.err)"
  exit 1
fi
export CUSTOS_OPERATOR_KEY
trap 'custos-admin key revoke "$key_id" >/dev/null 2>&1 && echo "  info operator key $key_id revoked"' EXIT
ok "custos-admin key create: operator key $key_id"

# Step 3 of docs/getting-started.md: store the stand-in tool passwords (POST /credentials, as the
# vault's seed script does; that script is not in the tools image).
for tool in mock-database mock-slack; do
  status=$(node -e '
    fetch("http://localhost:4002/credentials", {
      method: "POST",
      headers: { "content-type": "application/json", authorization: "Bearer " + process.env.CUSTOS_OPERATOR_KEY },
      body: JSON.stringify({ tool: process.argv[1], secret: "any-placeholder-secret" }),
    }).then((r) => console.log(r.status), (e) => console.log("error " + e.message));
  ' "$tool")
  case "$status" in 2??) ok "store credential $tool: HTTP $status" ;; *) bad "store credential $tool: $status" ;; esac
done

# The main path, with no flags: register saves agent.json and agent.key, and
# use reads them (ADR 0022 §7). --json is for this script to read the id.
# --name is shown only; every later command still names the agent by id/DID.
run register custos register --name lifecycle-bot --json
agent_id=$(node -e 'const a = JSON.parse(require("fs").readFileSync("register.out", "utf8")); process.stdout.write(String(a.id ?? ""))' 2>/dev/null)
agent_did=$(node -e 'const a = JSON.parse(require("fs").readFileSync("register.out", "utf8")); process.stdout.write(String(a.did ?? ""))' 2>/dev/null)
if [ "$rc" -eq 0 ] && [ -n "$agent_id" ] && [ -s agent.json ] && [ -s agent.key ]; then
  ok "register: id $agent_id, did $agent_did"
else
  bad "register: exit $rc — $(first register.err)"
  exit 1
fi
case "$agent_did" in
  did:web:localhost%3A4001:agents:*) ok "register: agent DID is under did:web:localhost%3A4001" ;;
  *) bad "register: unexpected agent DID '$agent_did'" ;;
esac
agent_name=$(node -e 'const a = JSON.parse(require("fs").readFileSync("register.out", "utf8")); process.stdout.write(String(a.name ?? ""))' 2>/dev/null)
if [ "$agent_name" = "lifecycle-bot" ]; then ok "register: name stored and returned"; else bad "register: name '$agent_name', expected lifecycle-bot"; fi
if grep -q "$(cat agent.key)" register.out register.err; then bad "register: private key printed"; else ok "register: private key not printed"; fi

run verify custos verify agent.json
if [ "$rc" -eq 0 ] && grep -q '^verified: credential is authentic' verify.out; then
  ok "verify: $(first verify.out)"
else
  bad "verify: exit $rc — $(first verify.out) $(first verify.err)"
fi

expect_denied() { # step code tool action input
  step=$1 code=$2
  shift 2
  run "$step" custos use "$1" "$2" --input "$3"
  if [ "$rc" -ne 0 ] && grep -q "^Code: $code\$" "$step.err" && [ ! -s "$step.out" ]; then
    ok "$step: exit $rc, $(first "$step.err")"
  else
    bad "$step: expected 'Code: $code', got exit $rc — $(first "$step.out") $(first "$step.err")"
  fi
}

expect_denied use-before-grant POLICY_DENIED mock-database query '{"table":"customers"}'

run grant custos grant mock-database --to "$agent_did"
if [ "$rc" -eq 0 ]; then ok "grant mock-database: exit 0"; else bad "grant: exit $rc — $(first grant.err)"; fi

run use-allowed custos use mock-database query --input '{"table":"customers"}'
if [ "$rc" -eq 0 ] && grep -q '"result"' use-allowed.out && grep -q 'Ada Lovelace' use-allowed.out && grep -q 'Alan Turing' use-allowed.out; then
  ok "use mock-database after grant: allowed, result has Ada Lovelace and Alan Turing"
else
  bad "use mock-database after grant: exit $rc — $(first use-allowed.out) $(first use-allowed.err)"
fi

expect_denied use-other-tool POLICY_DENIED mock-slack post-message '{"channel":"#ops","text":"hi"}'

run deprovision custos revoke "$agent_id" --json --reason "images lifecycle check"
if [ "$rc" -eq 0 ] && grep -Eq '"delivered": *1' deprovision.out; then
  ok "deprovision: exit 0, broadcast delivered 1"
else
  bad "deprovision: exit $rc — $(tr -d '\n' <deprovision.out | cut -c1-200) $(first deprovision.err)"
fi

expect_denied use-after-revoke AGENT_REVOKED mock-database query '{"table":"customers"}'

# The dashboard, signed in as a person would be: the browser's part of the
# company login is played here with fetch (Keycloak's form, then identity's
# callback, then /login/done with the pending cookie). The key stays in the
# dashboard; this sees only cookies and the /api answers.
if node --input-type=module -e '
const D = "http://localhost:4005";
const fail = (m) => { console.log("  FAIL dashboard: " + m); process.exit(1); };
const ok = (m) => console.log("  ok   dashboard: " + m);
const cookie = (r, name) => r.headers.getSetCookie().map((c) => c.split(";")[0]).find((c) => c.startsWith(name + "=") && c !== name + "=");
const jar = new Map();
const keep = (r) => { for (const c of r.headers.getSetCookie()) { const pair = c.split(";")[0]; const i = pair.indexOf("="); jar.set(pair.slice(0, i), pair.slice(i + 1)); } };
const kc = () => [...jar].map(([k, v]) => k + "=" + v).join("; ");

const out = await fetch(D + "/api/now");
if (out.status !== 401) fail("signed out, /api/now answered " + out.status);
ok("signed out, /api/now is 401");
const start = await fetch(D + "/login", { method: "POST", headers: { origin: D, "content-type": "application/x-www-form-urlencoded" }, body: "", redirect: "manual" });
const pending = cookie(start, "custos_pending");
if (start.status !== 303 || !pending) fail("/login answered " + start.status);
const form = await fetch(start.headers.get("location"), { redirect: "manual" });
keep(form);
const action = /<form[^>]*action="([^"]+)"/.exec(await form.text())?.[1]?.replaceAll("&amp;", "&");
if (!action) fail("no company login form (HTTP " + form.status + ")");
const posted = await fetch(action, {
  method: "POST",
  redirect: "manual",
  headers: { "content-type": "application/x-www-form-urlencoded", cookie: kc() },
  body: new URLSearchParams({ username: "alice", password: "alice-dev-password", credentialId: "" }).toString(),
});
if (posted.status !== 302 && posted.status !== 303) fail("company login answered " + posted.status);
const callback = await fetch(posted.headers.get("location"), { redirect: "manual" });
const back = callback.headers.get("location") ?? "";
if (callback.status !== 303 || !back.startsWith(D + "/login/done?code=")) fail("identity did not return to /login/done (HTTP " + callback.status + ")");
const done = await fetch(back, { headers: { cookie: pending }, redirect: "manual" });
const session = cookie(done, "custos_session");
if (done.status !== 200 || !session) fail("/login/done answered " + done.status + " with no session");
const read = async (path) => { const r = await fetch(D + path, { headers: { cookie: session } }); if (r.status !== 200) fail(path + " answered " + r.status); return r.json(); };
const me = await read("/api/session");
if (me.person !== "alice@custos.local" || me.scopes.length !== 4) fail("/api/session: " + JSON.stringify(me));
ok("signed in as " + me.person + " with " + me.scopes.join(", "));
const now = await read("/api/now");
if (typeof now.headline?.text !== "string") fail("/api/now has no headline");
ok("/api/now: " + now.headline.text + (now.headline.cutOff ? " · " + now.headline.cutOff : ""));
const proof = await read("/api/proof");
if (proof.result.headline !== "✓ Verified") fail("/api/proof: " + proof.result.headline + " — " + (proof.result.lines[0] ?? ""));
ok("/api/proof: " + proof.result.headline + ", " + proof.result.lines[0]);
const bye = await fetch(D + "/logout", { method: "POST", headers: { cookie: session, origin: D }, redirect: "manual" });
const after = await fetch(D + "/api/now", { headers: { cookie: session } });
if (bye.status !== 303 || after.status !== 401) fail("sign-out: " + bye.status + ", then /api/now " + after.status);
ok("signed out again, /api/now is 401");
'; then :; else fails=$((fails + 1)); fi

echo "  info $fails inner failure(s)"
[ "$fails" -eq 0 ]
EOS

echo "  info joining the network namespace of container $(docker inspect -f '{{.Name}}' "$owner" 2>/dev/null)"
docker run --rm -i --network "container:$owner" --env-file "$(hostpath "$work/tools.env")" \
  "$TOOLS_IMAGE" sh -s <<<"$INNER" >"$work/out" 2>&1
status=$?
cat "$work/out"
fail_count=$(grep -c '^  FAIL' "$work/out")
if [ "$status" -ne 0 ] && [ "$fail_count" -eq 0 ]; then
  bad "tools container exited $status"
fi
grep -q '^  ok   dashboard: signed out again' "$work/out" || [ "$fail_count" -gt 0 ] || bad "lifecycle did not reach the final step"
finish lifecycle
