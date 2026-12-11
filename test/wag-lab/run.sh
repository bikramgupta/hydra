#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
export BASELINE_REVISION=${1:-release}
export STRATEGIES_ACCESS_TOKEN=${2:-opaque}
case "$STRATEGIES_ACCESS_TOKEN" in
  opaque|jwt) ;;
  *) echo "Expected token format opaque or jwt" >&2; exit 2 ;;
esac
export STRATEGIES_JWT_SCOPE_CLAIM=${STRATEGIES_JWT_SCOPE_CLAIM:-list}
options=(--env STRATEGIES_ACCESS_TOKEN --env STRATEGIES_JWT_SCOPE_CLAIM --env OAUTH2_EXPOSE_INTERNAL_ERRORS=false)
export OAUTH2_CLIENT_CREDENTIALS_DEFAULT_GRANT_ALLOWED_SCOPE=false
if [[ ${LAB_DEFAULT_SCOPES:-0} == 1 ]]; then
  OAUTH2_CLIENT_CREDENTIALS_DEFAULT_GRANT_ALLOWED_SCOPE=true
fi
options+=(--env OAUTH2_CLIENT_CREDENTIALS_DEFAULT_GRANT_ALLOWED_SCOPE)
if [[ ${LAB_HOOK:-0} == 1 ]]; then
  options+=(--env 'OAUTH2_TOKEN_HOOK={"url":"http://127.0.0.1:18765/hook"}')
fi
case "$BASELINE_REVISION" in
  release)
    revision=0b84568fffccf151dc5e6c7955fdfb738555bf4b
    image=oryd/hydra@sha256:ff67c7fb5f95074fa53374d41151713554960504b340cd3f95b09e65deaea2a9
    ;;
  fork|fork-compat)
    revision=4174065ffb052799890f7480f5360a877a67ffc1
    image=hydra-wag-baseline:4174065f
    git -C ../.. archive "$revision" | docker build \
      --label "org.opencontainers.image.revision=$revision" \
      -t "$image" -f .docker/Dockerfile-local-build -
    if [[ "$BASELINE_REVISION" = fork-compat ]]; then
      options+=(--env OAUTH2_GRANT_JWT_OMIT_ASSERTION_AUDIENCE=false)
    fi
    ;;
  *) echo "Expected revision release, fork or fork-compat" >&2; exit 2 ;;
esac
export HYDRA_PUBLIC_PORT=${HYDRA_PUBLIC_PORT:-18444}
export HYDRA_ADMIN_PORT=${HYDRA_ADMIN_PORT:-18445}
export SECRETS_SYSTEM
SECRETS_SYSTEM=$(openssl rand -hex 32)
database=${3:-memory}
export DSN=memory
network=
db=
container=
hook=
cleanup() {
  local status=$?
  if [[ $status != 0 && -n "$container" ]]; then
    # Report operational context without printing assertions, credentials or arbitrary log messages.
    docker inspect --format 'Hydra status={{.State.Status}} exit={{.State.ExitCode}}' "$container" >&2 || true
    docker logs --tail 40 "$container" 2>&1 | node -e '
      const fs = require("node:fs");
      const levels = {};
      for (const line of fs.readFileSync(0, "utf8").split("\n")) {
        const level = line.match(/level[=": ]+(debug|info|warn|error|fatal|panic)/i)?.[1];
        if (level) levels[level] = (levels[level] ?? 0) + 1;
      }
      console.error("Recent Hydra log counts by level", levels);
    ' || true
  fi
  if [[ -n "$hook" ]]; then docker rm -fv "$hook" >/dev/null || true; fi
  if [[ -n "$container" ]]; then docker rm -fv "$container" >/dev/null || true; fi
  if [[ -n "$db" ]]; then docker rm -fv "$db" >/dev/null || true; fi
  if [[ -n "$network" ]]; then docker network rm "$network" >/dev/null || true; fi
}
trap cleanup EXIT
case "$database" in
  memory) ;;
  postgres|mysql)
    network=$(docker network create "wag-lab-$(openssl rand -hex 8)")
    options+=(--network "$network")
    password=$(openssl rand -hex 24)
    if [[ "$database" == postgres ]]; then
      export POSTGRES_USER=hydra POSTGRES_DB=hydra POSTGRES_PASSWORD="$password"
      db=$(docker run -d --network "$network" --network-alias db \
        -e POSTGRES_USER -e POSTGRES_DB -e POSTGRES_PASSWORD \
        --health-cmd='pg_isready -h 127.0.0.1 -U hydra' --health-interval=2s --health-retries=45 \
        postgres@sha256:ce81150802644ddfac1db4da9e63be6f2a3818aa6ee98a7a28838aeea65dc37a)
      DSN="postgres://hydra:${password}@db:5432/hydra?sslmode=disable"
    else
      export MYSQL_USER=hydra MYSQL_DATABASE=hydra MYSQL_PASSWORD="$password" MYSQL_RANDOM_ROOT_PASSWORD=yes
      db=$(docker run -d --network "$network" --network-alias db \
        -e MYSQL_USER -e MYSQL_DATABASE -e MYSQL_PASSWORD -e MYSQL_RANDOM_ROOT_PASSWORD \
        --health-cmd='mysqladmin ping -h 127.0.0.1 --protocol=tcp --silent' --health-interval=2s --health-retries=45 \
        mysql@sha256:7dcddc01f13bab2f15cde676d44d01f61fc9f99fe7785e86196dfc07d358ae2b)
      DSN="mysql://hydra:${password}@tcp(db:3306)/hydra"
    fi
    for attempt in {1..90}; do
      if [[ $(docker inspect -f '{{.State.Health.Status}}' "$db") == healthy ]]; then break; fi
      sleep 1
    done
    [[ $(docker inspect -f '{{.State.Health.Status}}' "$db") == healthy ]] || { echo "Database readiness timed out" >&2; exit 1; }
    docker run --rm --network "$network" -e DSN "$image" migrate sql up -e --yes >/dev/null
    if [[ "$database" == postgres ]]; then
      definition=$(docker exec "$db" psql -U hydra -d hydra -Atc \
        "SELECT character_maximum_length FROM information_schema.columns WHERE table_schema='public' AND table_name='hydra_oauth2_access' AND column_name='subject'")
      [[ "$definition" == 255 ]]
    else
      definition=$(docker exec "$db" sh -c 'MYSQL_PWD="$MYSQL_PASSWORD" exec mysql -u hydra -D hydra -BN -e "$1"' sh \
        "SELECT CONCAT(character_maximum_length,' ',collation_name) FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name='hydra_oauth2_access' AND column_name='subject'")
      [[ "$definition" == "255 "* ]]
    fi
    echo "PASS  migrated $database access subject column: $definition"
    ;;
  *) echo "Expected database memory, postgres or mysql" >&2; exit 2 ;;
esac
container=$(docker run --detach \
  --publish "127.0.0.1:${HYDRA_PUBLIC_PORT}:4444" \
  --publish "127.0.0.1:${HYDRA_ADMIN_PORT}:4445" \
  --env DSN --env SECRETS_SYSTEM --env SQA_OPT_OUT=true "${options[@]}" \
  --env "URLS_SELF_ISSUER=http://127.0.0.1:${HYDRA_PUBLIC_PORT}/" \
  "$image" serve all --dev)
echo "Baseline: $BASELINE_REVISION / $revision / $STRATEGIES_ACCESS_TOKEN / $database / $STRATEGIES_JWT_SCOPE_CLAIM"
if [[ ${LAB_HOOK:-0} == 1 ]]; then
  hook=$(docker create --network "container:$container" \
    node@sha256:2dcba0c1231f6aeb65339ab6c76a46f4c1e5f697de5a48243abdcbf50edbc498 node /fixture.mjs)
  docker cp hook.mjs "$hook:/fixture.mjs"
  docker start "$hook" >/dev/null
  docker exec "$hook" node --input-type=module -e \
    'const res = await fetch("http://127.0.0.1:18765/ready"); process.exit(res.status === 204 ? 0 : 1)'
fi
for attempt in {1..90}; do
  if curl --fail --silent --output /dev/null "http://127.0.0.1:${HYDRA_ADMIN_PORT}/health/ready"; then
    node baseline.mjs
    exit 0
  fi
  sleep 1
done
echo "Hydra did not become ready within 90 seconds" >&2
exit 1
