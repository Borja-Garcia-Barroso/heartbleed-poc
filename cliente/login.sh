#!/bin/sh
N="${1:-10}"
echo "[victima] enviando $N login(s) a https://$TARGET/login.php ..."
i=0
while [ "$i" -lt "$N" ]; do
  curl -sk -m 8 "https://$TARGET/login.php" \
    --ciphers 'DEFAULT@SECLEVEL=0' --tls-max 1.2 \
    -d 'username=SSI&password=TestSSI&login_user=' >/dev/null 2>&1
  i=$((i + 1))
done
echo "[victima] hecho."
