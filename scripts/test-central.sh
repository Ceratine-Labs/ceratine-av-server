#!/usr/bin/env bash
set -euo pipefail
# A private disposable PostgreSQL cluster; no host database or network listener.
ROOT=$(cd "$(dirname "$0")/.." && pwd)
PG_BIN=${CERATINE_TEST_PG_BIN:-/usr/lib/postgresql/14/bin}
RUN=$(mktemp -d /tmp/ceratine-av-pg.XXXXXX)
cleanup() {
  "$PG_BIN/pg_ctl" -D "$RUN/db" -m immediate stop >/dev/null 2>&1 || true
  rm -rf -- "$RUN"
}
trap cleanup EXIT
mkdir -p "$RUN/socket"
"$PG_BIN/initdb" -D "$RUN/db" -A trust --no-locale -E UTF8 >"$RUN/init.log"
"$PG_BIN/pg_ctl" -D "$RUN/db" -l "$RUN/postgres.log" -o "-k $RUN/socket -c listen_addresses='' -c max_connections=16 -c shared_buffers=16MB" start >"$RUN/start.log"
cd "$ROOT"
CGO_ENABLED=0 go build -o "$RUN/ceratine-av" ./cmd/ceratine-av
chmod 0755 "$RUN/ceratine-av"
export CERATINE_TEST_WORKER="$RUN/ceratine-av"
export CERATINE_TEST_DATABASE="postgres://$(id -un)@/postgres?host=$RUN/socket&sslmode=disable"
# CERATINE_TEST_RACE= (empty) leaves the race detector out, for the browser run.
GOMAXPROCS=2 go test ${CERATINE_TEST_RACE--race} -p 1 ./central ./cmd/ceratine-av-server -count=1 "$@"
