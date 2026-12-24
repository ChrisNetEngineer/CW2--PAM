#!/usr/bin/env bash
set -euo pipefail

postgres_pid=""

stop_postgres() {
  if [[ -n "${postgres_pid}" ]]; then
    kill -TERM "${postgres_pid}" >/dev/null 2>&1 || true
    wait "${postgres_pid}" || true
  fi
}

trap 'stop_postgres; exit 0' TERM INT

docker-entrypoint.sh "$@" &
postgres_pid=$!

ready=0
for _ in $(seq 1 60); do
  if pg_isready -U "${POSTGRES_USER}" -d "${POSTGRES_DB}" >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 1
done

if [[ "${ready}" -ne 1 ]]; then
  echo "PostgreSQL did not become ready in time." >&2
  stop_postgres
  exit 1
fi

/opt/pam/migrate.sh

wait "${postgres_pid}"
