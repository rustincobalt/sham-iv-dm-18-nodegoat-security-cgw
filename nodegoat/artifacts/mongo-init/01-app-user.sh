#!/bin/sh
# Executed only during initialization of the new MongoDB volume.
case "$MONGO_APP_PASSWORD" in
  ''|*[!0-9a-f]*) echo "Invalid application database password" >&2; exit 1 ;;
esac
[ "${#MONGO_APP_PASSWORD}" -eq 64 ] || exit 1
mongo --quiet --host 127.0.0.1 nodegoat --eval "db.createUser({user:'nodegoat_app',pwd:'$MONGO_APP_PASSWORD',roles:[{role:'readWrite',db:'nodegoat'}]})" >/dev/null
