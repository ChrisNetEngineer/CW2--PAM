#!/usr/bin/env bash
set -euo pipefail

export PGUSER="${POSTGRES_USER}"
export PGDATABASE="${POSTGRES_DB}"

psql -v ON_ERROR_STOP=1 <<'SQL'
CREATE TABLE IF NOT EXISTS schema_migrations (
  version TEXT PRIMARY KEY,
  applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
SQL

shopt -s nullglob
for migration in /opt/pam/migrations/*.sql; do
  version="$(basename "${migration}")"
  applied="$(psql -v ON_ERROR_STOP=1 -tAc "SELECT 1 FROM schema_migrations WHERE version = '${version}'")"

  if [[ "${applied}" == "1" ]]; then
    echo "Migration already applied: ${version}"
    continue
  fi

  echo "Applying migration: ${version}"
  psql -v ON_ERROR_STOP=1 --single-transaction -f "${migration}"
  psql -v ON_ERROR_STOP=1 -c "INSERT INTO schema_migrations (version) VALUES ('${version}')"
done
