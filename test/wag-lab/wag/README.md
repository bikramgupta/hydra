# Workload Authorization Grant acceptance lab

Build the approved Hydra implementation into a local image and supply its tag or digest through `WAG_IMAGE`. The upgrade profiles also use a local pre-WAG image built from fork commit `4174065f`. The project baseline runner builds that image under the default tag `hydra-wag-baseline:4174065f`.

From the project root, run the integration matrix on OrbStack.

```sh
export DOCKER_CONTEXT=orbstack
export WAG_IMAGE=hydra-wag:integration
node test/wag-lab/wag/matrix.mjs
```

For a single case, run `bash test/wag-lab/wag/run.sh jwt postgres`. Set `WAG_ENABLED=false` for the disabled-profile compatibility checks, or `WAG_SCHEMA_START=upgraded WAG_BASELINE_IMAGE=hydra-wag-baseline:4174065f` for a populated upgrade. Docker Compose v2 and a Node.js release supporting `Array.prototype.toSorted` are required.

The matrix exercises opaque and JWT access tokens against SQLite, PostgreSQL, MySQL and CockroachDB. Each upgrade profile starts the previous binary, creates a client, issues a token, stops the server, runs the new binary’s migrations and checks the original token through introspection. The token stays in process memory. Supplementary profiles exercise list, string and combined JWT scopes, the legacy audience-copying option, and feature disablement.

Hydra, the test hook and the database run under a unique Compose project name per invocation. Public HTTP, admin HTTP and hook control ports are bound to loopback. The harness checks the resource server over HTTP, validates JWT signatures with Hydra’s public JWKS, and compares the exact WAG hook request with the expected consent-free decision. Each run removes its Compose project and volumes on exit. From the project root, the result is written to `test/wag-lab/results/wag-matrix.json` after every profile passes. It records the tested image IDs, harness hashes and successful checks.

The acceptance harness tests public behavior. The layers that introduce SQL migrations also need focused migration rollback, transaction retry, concurrent disable and janitor checks. Short-lived generation and expiry races need controlled-clock Go tests.
