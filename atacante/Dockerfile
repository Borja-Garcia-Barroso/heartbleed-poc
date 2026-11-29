FROM python:3-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends binutils \
 && rm -rf /var/lib/apt/lists/*
COPY heartbleed.py attack.sh /opt/
RUN chmod +x /opt/attack.sh
WORKDIR /opt
CMD ["sleep", "infinity"]
