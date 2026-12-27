#!/bin/sh
set -eu
case "${REDIS_PASSWORD}" in
  *[!a-zA-Z0-9_-]*|'') exit 1 ;;
esac
[ "${#REDIS_PASSWORD}" -ge 32 ]
printf 'requirepass %s\n' "$REDIS_PASSWORD" | exec redis-server - --bind 0.0.0.0 -:: --protected-mode yes --maxmemory 128mb --maxmemory-policy noeviction --save '' --appendonly no
