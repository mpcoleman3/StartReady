#!/bin/sh
# Runs the database setup and the security checks on a local Postgres (not Supabase).
# Usage: PGHOST=... PGPORT=... PGUSER=postgres sh supabase/tests/run_local.sh
set -e
here=$(dirname "$0")
psql -q -c "drop database if exists startready_test" -c "create database startready_test"
psql -q -d startready_test -v ON_ERROR_STOP=1 -f "$here/local_stub.sql"
for m in "$here"/../migrations/*.sql; do case "$m" in *pg_net*) continue;; esac; psql -q -d startready_test -v ON_ERROR_STOP=1 -f "$m"; done
psql -q -d startready_test -t -f "$here/security_test.sql" 2>&1 | grep -E "PASS|FAIL|ERROR|passed" | sed 's/^.*NOTICE:  //'
psql -q -d startready_test -t -f "$here/site_saving_test.sql" 2>&1 | grep -E "PASS|FAIL|ERROR|passed" | sed 's/^.*NOTICE:  //'
