#!/bin/sh
set -eu
case "${RAILWAY_SERVICE_NAME}" in
  api)
    exec uvicorn app.main:app --host 0.0.0.0 --port "${PORT:-8000}" --no-access-log --no-proxy-headers --limit-concurrency 32 ;;
  worker)
    exec celery -A app.worker:queue worker -B --schedule=/tmp/zt-beat --concurrency=1 -l WARNING --without-gossip --without-mingle ;;
  *) exit 1 ;;
esac
