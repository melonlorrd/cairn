#!/usr/bin/env bash
# End-to-end test for M1, run inside the cairn-e2e VM by `nix run .#e2e`. It installs cairn exactly
# as README.md describes, seals real sshd and sudo events, verifies the chain, then tampers with
# copies of it. Every step prints "ok" or stops with "FAIL".
set -euo pipefail
trap 'echo "FAIL  command failed at deploy/e2e.sh line $LINENO"' ERR

P=/mnt/project
FIXTURE=$P/internal/collect/testdata/debian13-auth.log

ok() { echo "ok    $*"; }
fail() {
  echo "FAIL  $*"
  sudo journalctl -u cairn --no-pager -n 20 || true
  exit 1
}
verify_in() {
  local dir=$1
  shift
  sudo -u cairn env CAIRN_STATE_DIR="$dir" cairn verify --node "$ID" "$@"
}
blocks_containing() { sudo grep -rl --fixed-strings "$1" /var/lib/cairn/blocks | wc -l; }
# Our own `sudo grep` commands are logged and sealed too, quoting the marker. Matching it as the end
# of an event's raw text (raw is followed by "source"; quotes inside raw are escaped) counts only
# the logger line itself.
marker_blocks() { blocks_containing "$1\",\"source\""; }
wait_sealed() {
  for _ in $(seq 60); do
    [ "$(marker_blocks "$1")" -ge 1 ] && return 0
    sleep 1
  done
  fail "nothing sealed containing $1 within 60s"
}

# --- install, as in README.md "Running Cairn" ---
sudo install -m 0755 "$P/.e2e/cairn" /usr/local/bin/cairn
sudo install -m 0644 "$P/deploy/cairn.sysusers" /usr/lib/sysusers.d/cairn.conf
sudo systemd-sysusers
sudo install -d -o cairn -g cairn -m 0700 /var/lib/cairn
ID=$(sudo -u cairn cairn init | sed -n 's/^node id: //p')
[ -n "$ID" ] || fail "cairn init printed no node id"
sudo install -m 0644 "$P/deploy/cairn.service" /etc/systemd/system/cairn.service
sudo systemctl daemon-reload
sudo systemctl enable --now cairn
sleep 2
systemctl is-active --quiet cairn || fail "service not active after start"
ok "installed as in the README; node $ID"

# --- real events ---
start=$(sudo stat -c %s /var/log/auth.log)
sudo useradd -m e2euser
echo 'e2euser:right-password' | sudo chpasswd
SSH=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
sshpass -p wrong ssh "${SSH[@]}" -o PreferredAuthentications=password -o PubkeyAuthentication=no e2euser@127.0.0.1 true 2>/dev/null || true
sshpass -p wrong ssh "${SSH[@]}" -o PreferredAuthentications=password -o PubkeyAuthentication=no nosuchuser@127.0.0.1 true 2>/dev/null || true
ssh-keygen -q -t ed25519 -N '' -f ~/.ssh/e2e
cat ~/.ssh/e2e.pub >> ~/.ssh/authorized_keys
ssh "${SSH[@]}" -i ~/.ssh/e2e -o BatchMode=yes "$USER@127.0.0.1" true
sudo -n /usr/bin/true
script -qc 'sudo -n /usr/bin/id' /dev/null >/dev/null
events_end=$(sudo stat -c %s /var/log/auth.log)
logger -p auth.info cairn-e2e-marker-one

wait_sealed cairn-e2e-marker-one
ok "events sealed"
for action in ssh_fail ssh_invalid_user ssh_accept sudo_command; do
  [ "$(blocks_containing "\"action\":\"$action\"")" -ge 1 ] || fail "no $action event in the chain"
done
ok "chain holds ssh_fail, ssh_invalid_user, ssh_accept and sudo_command"
verify_in /var/lib/cairn >/dev/null || fail "cairn verify --node failed on the live chain"
ok "cairn verify --node passes"

# --- stop and restart ---
sudo systemctl stop cairn
[ "$(systemctl show -p ExecMainStatus --value cairn)" = 0 ] || fail "systemctl stop did not exit 0"
[ "$(systemctl show -p NRestarts --value cairn)" = 0 ] || fail "a clean stop was restarted"
ok "systemctl stop exits 0 and is not restarted"
logger -p auth.info cairn-e2e-marker-two
sudo systemctl start cairn
wait_sealed cairn-e2e-marker-two
[ "$(marker_blocks cairn-e2e-marker-one)" = 1 ] || fail "a line sealed before the restart was sealed again"
ok "restart resumes without duplicating sealed lines"

# --- fixtures for the parser tests, with this machine's names replaced ---
mkdir -p "$(dirname "$FIXTURE")"
sudo tail -c +"$((start + 1))" /var/log/auth.log | head -c "$((events_end - start))" |
  grep -E 'sshd-session\[|sudo(\[|:)' |
  grep -vE 'pam_unix|Connection closed|Disconnected|Received disconnect|session (opened|closed)' |
  sed -e "s/ $(hostname) / web-1 /" -e "s/\b$USER\b/alice/g" >"$FIXTURE"
[ -s "$FIXTURE" ] || fail "no fixture lines captured"
ok "$(wc -l <"$FIXTURE") real lines saved to internal/collect/testdata/debian13-auth.log"

# --- tampering, each on a copy of the stopped node's state ---
sudo systemctl stop cairn
HEAD_SEQ=$(sudo sed -n 's/.*"seq":\([0-9]*\).*/\1/p' /var/lib/cairn/head)
HEAD_CID=$(sudo sed -n 's/.*"cid":"\([a-z0-9]*\)".*/\1/p' /var/lib/cairn/head)
copy() {
  sudo rm -rf "/tmp/$1"
  sudo cp -a /var/lib/cairn "/tmp/$1"
}
expect_fail() {
  local name=$1 want=$2 dir=$3
  shift 3
  if out=$(verify_in "$dir" "$@" 2>&1); then fail "$name: verify passed"; fi
  echo "$out" | grep -q "$want" || fail "$name: want '$want', got: $out"
  ok "$name: verify fails ($want)"
}

copy edit
f=$(sudo grep -rl '"seq":0,' /tmp/edit/blocks)
sudo sed -i 's/cairn-e2e-marker/cairn-e2e-MARKER/; s/"seq":0,/"seq":0, /' "$f"
expect_fail "genesis block edited" "does not match its CID" /tmp/edit

copy delete
f=$(sudo grep -rl '"seq":0,' /tmp/delete/blocks)
sudo rm "$f"
expect_fail "genesis block deleted" "missing block" /tmp/delete

copy swap
mapfile -t two < <(sudo find /tmp/swap/blocks -type f | head -n 2)
sudo sh -c "cat '${two[0]}' >/tmp/swap.tmp && cat '${two[1]}' >'${two[0]}' && cat /tmp/swap.tmp >'${two[1]}'"
expect_fail "two block files swapped" "does not match its CID" /tmp/swap

OTHER=$(sudo rm -rf /tmp/other && sudo install -d -m 0700 /tmp/other && sudo env CAIRN_STATE_DIR=/tmp/other cairn init | sed -n 's/^node id: //p')
if out=$(sudo -u cairn cairn verify --node "$OTHER" 2>&1); then fail "wrong --node: verify passed"; fi
echo "$out" | grep -q "unexpected node" || fail "wrong --node: got $out"
ok "wrong --node: verify fails (unexpected node)"

copy truncate
PREV=$(sudo find /tmp/truncate/blocks -type f -exec grep -l "\"seq\":$HEAD_SEQ," {} + | head -1 | xargs sudo sed -n 's/.*"prev":{"\/":"\([a-z0-9]*\)"}.*/\1/p')
[ -n "$PREV" ] || fail "truncate: no previous batch found"
printf '{"v":1,"seq":%d,"cid":"%s"}\n' "$((HEAD_SEQ - 1))" "$PREV" | sudo -u cairn tee /tmp/truncate/head >/dev/null
verify_in /tmp/truncate >/dev/null || fail "truncated chain should still verify (the documented single-node limit)"
ok "truncated chain still verifies without a checkpoint (documented limit)"
expect_fail "truncated chain with --expect" "does not match checkpoint" /tmp/truncate --expect "seq=$HEAD_SEQ,cid=$HEAD_CID"

echo "e2e: all checks passed"
