set -eu
umask 077
password=$(cat /run/secrets/redis_password)
case "$password" in ''|*[!A-Za-z0-9_-]*) exit 1;; esac
test "${#password}" -ge 32
printf 'requirepass %s\nsave ""\nappendonly no\nmaxmemory 192mb\nmaxmemory-policy noeviction\n' "$password" > /tmp/redis.conf
exec redis-server /tmp/redis.conf
