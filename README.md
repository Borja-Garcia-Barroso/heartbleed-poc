# Laboratorio Heartbleed (CVE-2014-0160) en Docker

Demo educativa del fallo **Heartbleed**. Todo en contenedores, sin Kali.

| Contenedor | Qué hace |
|------------|----------|
| `servidor` | Servidor HTTPS **vulnerable** (imagen `jas9reet/heartbleed`: Apache + PHP + MySQL con OpenSSL **1.0.1e**) en el puerto 443, sirviendo el portal de login. |
| `cliente`  | "Víctima". No hace nada solo: **tú** disparas el login (por navegador o por comando) y manda sus credenciales, que quedan en la memoria del servidor. |
| `atacante` | Exploit en **Python** (sin metasploit): roba memoria del servidor y saca los secretos **sin autenticarse**. |
| `metasploit` | Atacante alternativo: el módulo de **metasploit** del vídeo, por si lo quieres enseñar también. |

## Demostración en vídeo

<video src="./Heartbleed_Lab.mp4" controls width="720"></video>

▶️ [Ver / descargar el vídeo (`Heartbleed_Lab.mp4`)](./Heartbleed_Lab.mp4) — por si tu visor no lo reproduce incrustado.

## Requisitos
Solo Docker (con el plugin `compose`). Nada más.

## Levantar el laboratorio
```sh
docker compose up -d --build
```
Descarga las imágenes (el servidor vulnerable y metasploit, que es grande la
primera vez) y lo levanta todo.

## Paso 1 · La víctima entra (elige una)
- **Como en el vídeo (navegador):** abre `https://localhost:8443/login.php`
  (acepta el aviso del certificado autofirmado), escribe usuario `SSI` y
  contraseña `TestSSI` y pulsa **Login**. Manda las credenciales por HTTPS.
- **Por comando:** `docker compose exec cliente ./login.sh`
  (manda 10 logins para sembrar bien la memoria; `./login.sh 1` manda uno solo).

## Paso 2 · Lanzar el ataque (elige el que quieras)

**a) En Python:**
```sh
docker compose exec atacante ./attack.sh
```
Verás: **PASO 1** el servidor responde al latido → `VULNERABLE`; **PASO 2** roba
cientos de KB de memoria; **PASO 3** aparecen las credenciales de la víctima
(`username=SSI&password=TestSSI`) leídas de la memoria **sin usuario ni
contraseña**. Esa es la prueba del fallo.

**b) Con metasploit** (el módulo del vídeo):
```sh
docker compose exec metasploit sh /lab/attack-msf.sh
```
Lanza `auxiliary/scanner/ssl/openssl_heartbleed` (action DUMP) y muestra las
credenciales filtradas.

Si alguna vez no salen, repite el Paso 1 y el ataque (cada latido trae un trozo
distinto de memoria).

### Ver la memoria cruda filtrada en Python (hex + ascii)
```sh
docker compose exec atacante python3 /opt/heartbleed.py servidor -n 5 --raw
```

## Parar y limpiar
```sh
docker compose down
```

## Notas técnicas
- **Por qué el Python funciona igual que metasploit:** el `ClientHello` del
  exploit imita al de metasploit (TLS 1.0 y **solo** la extensión Heartbeat). Con
  extensiones de más (curvas elípticas, session_ticket) el servidor reserva
  memoria distinta y el latido lee otra zona del heap, sin las credenciales.
- La víctima entra a la carta (no en bucle) para no saturar el servidor; las
  credenciales recién enviadas quedan en memoria y es lo que roba el ataque.

> Uso exclusivamente educativo, en este entorno aislado. El servidor es
> vulnerable a propósito: no lo expongas fuera de tu máquina.
