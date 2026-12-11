#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
: "${WAG_IMAGE:?Set WAG_IMAGE to a locally built Hydra WAG image}"
export WAG_FORMAT=${1:-opaque} database=${2:-postgres}
export WAG_ENABLED=${WAG_ENABLED:-true} WAG_SCOPE_FORMAT=${WAG_SCOPE_FORMAT:-list}
case "$WAG_FORMAT" in jwt|opaque) ;; *) exit 2 ;; esac
case "$WAG_ENABLED" in true|false) ;; *) exit 2 ;; esac
case "$WAG_SCOPE_FORMAT" in list|string|both) ;; *) exit 2 ;; esac
export WAG_PUBLIC_PORT=${WAG_PUBLIC_PORT:-29444} WAG_ADMIN_PORT=${WAG_ADMIN_PORT:-29445} WAG_HOOK_PORT=${WAG_HOOK_PORT:-29765}
export DSN SECRETS_SYSTEM DATABASE_PASSWORD
SECRETS_SYSTEM=$(openssl rand -hex 32)
DATABASE_PASSWORD=$(openssl rand -hex 24)
case "$database" in
  sqlite) DSN='sqlite:///tmp/wag.sqlite?_fk=true&mode=rwc' ;;
  postgres) DSN="postgres://hydra:$DATABASE_PASSWORD@postgres:5432/hydra?sslmode=disable" ;;
  mysql) DSN="mysql://hydra:$DATABASE_PASSWORD@tcp(mysql:3306)/hydra" ;;
  cockroach) DSN='cockroach://root@cockroach:26257/defaultdb?sslmode=disable' ;;
  *) echo 'Expected sqlite, postgres, mysql or cockroach' >&2; exit 2 ;;
esac
compose=(docker compose -f compose.yaml -p "wag-acceptance-$(openssl rand -hex 8)")
"${compose[@]}" config --quiet
image_id=$(docker image inspect --format '{{.Id}}' "$WAG_IMAGE")
trap '"${compose[@]}" down --volumes --remove-orphans >/dev/null' EXIT
if [[ "$database" != sqlite ]]; then
  "${compose[@]}" up -d --wait --wait-timeout 240 "$database"
  db=$("${compose[@]}" ps -q "$database")
  docker inspect --format 'Database image {{.Image}}' "$db"
fi
"${compose[@]}" create hook
"${compose[@]}" cp hook.mjs hook:/fixture.mjs
"${compose[@]}" start --wait hook
if [[ ${WAG_SCHEMA_START:-fresh} == upgraded ]]; then
  : "${WAG_BASELINE_IMAGE:?Set the pre-WAG image to verify schema upgrades}"
  baseline_id=$(docker image inspect --format '{{.Id}}' "$WAG_BASELINE_IMAGE")
  [[ "$baseline_id" != "$image_id" ]] || { echo 'Upgrade requires distinct images' >&2; exit 1; }
  echo "Pre-upgrade Hydra $baseline_id"
  WAG_IMAGE="$WAG_BASELINE_IMAGE" "${compose[@]}" run --rm --no-deps migrate >/dev/null 2>&1
  WAG_IMAGE="$WAG_BASELINE_IMAGE" "${compose[@]}" up -d --no-deps hydra
  legacy_token=$(node acceptance.mjs --seed-upgrade)
  [[ -n "$legacy_token" ]] || { echo 'Pre-upgrade token missing' >&2; exit 1; }
  "${compose[@]}" stop hydra >/dev/null
fi
"${compose[@]}" run --rm --no-deps migrate >/dev/null 2>&1 || { echo 'Hydra migration failed' >&2; exit 1; }
"${compose[@]}" up -d hydra
export WAG_CONTAINER
WAG_CONTAINER=$("${compose[@]}" ps -q hydra)
echo "Testing Hydra $image_id / $database / $WAG_FORMAT / $WAG_SCOPE_FORMAT / WAG enabled=$WAG_ENABLED"
if [[ ${WAG_SCHEMA_START:-fresh} == upgraded ]]; then
  printf '%s' "$legacy_token" | node acceptance.mjs --check-upgrade
  unset legacy_token
fi
if [[ ${WAG_PROVIDER_PRECHECK:-false} == true ]]; then
  node acceptance.mjs --check-providers
elif [[ ${WAG_BASELINE_PRECHECK:-false} == true ]]; then
  precheck=$(node acceptance.mjs --seed-upgrade)
  "${compose[@]}" restart hydra >/dev/null
  printf '%s' "$precheck" | node acceptance.mjs --check-precheck
else
  node acceptance.mjs
fi
