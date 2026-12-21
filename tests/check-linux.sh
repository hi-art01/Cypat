#!/usr/bin/env bash
set -e
cd "$(dirname "$0")/.."

for script in scripts/*.sh; do
  "$BASH" -n "$script"
  preview=$("$BASH" "$script" --self-test --users 'alice,bob' --admins bob --keep ssh --unlisted lock --keep-passwords)
  [[ "$preview" == *"Accounts to LOCK"* && "$preview" == *"22/tcp"* && "$preview" == *"Self-test"* ]] || {
    echo "Unexpected preview for $script"
    echo "$preview"
    exit 1
  }
  for option in --unknown --users --admins --password --keep --unlisted; do
    status=0
    "$BASH" "$script" --self-test "$option" --scan >/dev/null 2>&1 || status=$?
    [[ $status == 2 ]] || { echo "Unexpected status $status for $script $option"; exit 1; }
  done
  for invalid in '--unlisted typo' '--keep-passwords --password sample' '--audit-only'; do
    status=0
    "$BASH" "$script" --self-test $invalid >/dev/null 2>&1 || status=$?
    [[ $status == 2 ]] || exit 1
  done
  (
    source <(sed -n '/^ext_set_password() {$/,/^}$/p' "$script")
    ext_is_operator() { [[ $1 == operator ]]; }
    inlist() { [[ $1 == locked ]]; }
    ext_new_password() { echo sample; }
    warn() { :; }
    ext_fail() { failure=$2; }
    chpasswd() { exit 99; }
    CPX_PWFILE=/dev/null
    CLI_KEEP_PASSWORDS=yes
    ext_set_password alice
    CLI_KEEP_PASSWORDS=no
    ext_set_password operator
    ext_set_password locked
    if ext_set_password alice; then exit 1; fi
    [[ "$failure" == "Could not save password"* ]]
  )
  echo "PASS $script"
done
