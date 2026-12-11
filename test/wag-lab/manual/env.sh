# Source this from test/wag-lab/manual:  source ./env.sh
# Settings mirror test/wag-lab/wag/run.sh so the manual stack matches the automated one.
export WAG_IMAGE=${WAG_IMAGE:-hydra-wag:integration}
export WAG_FORMAT=${WAG_FORMAT:-opaque}            # opaque or jwt
export WAG_ENABLED=${WAG_ENABLED:-true}            # feature flag
export WAG_SCOPE_FORMAT=${WAG_SCOPE_FORMAT:-list}  # JWT scope claim: list, string or both
export WAG_PUBLIC_PORT=29444 WAG_ADMIN_PORT=29445 WAG_HOOK_PORT=29765
export DSN=${DSN:-'sqlite:///tmp/wag.sqlite?_fk=true&mode=rwc'}
# Keep the system secret stable across restarts, or Hydra cannot read its own keys.
[ -f .secret ] || openssl rand -hex 32 > .secret
[ -f .dbpass ] || openssl rand -hex 24 > .dbpass
export SECRETS_SYSTEM=$(cat .secret) DATABASE_PASSWORD=$(cat .dbpass)

export PUB=http://127.0.0.1:$WAG_PUBLIC_PORT       # Hydra public API (token, discovery)
export ADMIN=http://127.0.0.1:$WAG_ADMIN_PORT      # Hydra admin API (clients, providers, introspection)
export HOOK=http://127.0.0.1:$WAG_HOOK_PORT        # token hook fixture (test/wag-lab/wag/hook.mjs)
export ISSUER=$PUB/                                # Hydra's issuer URL, the WAG assertion audience
export TOKEN=$PUB/oauth2/token
export WAG_GRANT=urn:ietf:params:oauth:grant-type:jwt-bearer
export TICKETS=https://tickets.example/api LOGS=https://logs.example/api
export PLATFORM=https://workloads.example         # the simulated workload platform (assertion issuer)

dc() { docker compose -f ../wag/compose.yaml -f compose.manual.yaml -p wag-manual "$@"; }
introspect() { curl -s -X POST "$ADMIN/admin/oauth2/introspect" -d "token=$1" | jq; }
echo "Hydra image $WAG_IMAGE, format $WAG_FORMAT, WAG enabled $WAG_ENABLED, DSN ${DSN%%:*}"
