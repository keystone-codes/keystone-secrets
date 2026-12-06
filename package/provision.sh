#!/bin/sh
# Issue one sst_ token for a secrets/v1 consumer. Called by keystonectl as
#   provision.sh --consumer <pkg> --secret-file /out/<pkg>.secret \
#                --name <registry entry name> --namespace <secrets namespace>
# The token goes only to --secret-file. stdout carries one JSON line; the rest goes to stderr.
set -eu
set -f

fail2() { printf '%s\n' "$1" >&2; exit 2; }
fail3() { printf '%s\n' "$1" >&2; exit 3; }
matches() { printf '%s\n' "$1" | grep -Eq -- "$2"; }

consumer= secret_file= name= namespace=
while [ "$#" -gt 0 ]; do
  case "$1" in
    --consumer|--secret-file|--name|--namespace)
      if [ "$#" -lt 2 ] || [ -z "$2" ]; then fail2 "missing value for $1"; fi
      case "$1" in
        --consumer) consumer=$2 ;;
        --secret-file) secret_file=$2 ;;
        --name) name=$2 ;;
        --namespace) namespace=$2 ;;
      esac
      shift 2 ;;
    *) fail2 "unknown argument" ;;
  esac
done
[ -n "$consumer" ] && [ -n "$secret_file" ] && [ -n "$name" ] && [ -n "$namespace" ] \
  || fail2 "consumer, secret-file, name and namespace are required"
matches "$consumer" '^[a-z][a-z0-9-]{1,38}[a-z0-9]$' || fail2 "invalid consumer name"
matches "$name" '^[a-z][a-z0-9_-]{0,62}$' || fail2 "invalid name"
matches "$namespace" '^[a-z0-9][a-z0-9-]{0,63}(/[a-z0-9][a-z0-9._-]{0,63})?$' || fail2 "invalid namespace"
case "$secret_file" in /out/*) ;; *) fail2 "secret-file must be under /out" ;; esac

db=${SECRETS_SQLITE_PATH:-/data/secrets.sqlite3}
step_out=$(mktemp)
trap 'rm -f "$step_out"' EXIT
set +e
keystone-secrets --backend local-sqlite --db "$db" tokens issue \
  --name "$name" --ns "$namespace" --grant use,read-meta,bind,write \
  --replace --out "$secret_file" >"$step_out" 2>&1
status=$?
set -e
cat "$step_out" >&2
case "$status" in
  0) ;;
  2) fail2 "tokens issue refused the arguments" ;;
  *) fail3 "tokens issue failed (exit $status)" ;;
esac
chmod 0644 "$secret_file"
printf '{"interface":"secrets/v1","url":"http://server:8080","token_file":"%s"}\n' "$secret_file"