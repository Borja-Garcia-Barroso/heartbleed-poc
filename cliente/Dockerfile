FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends curl ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY login.sh /opt/login.sh
RUN chmod +x /opt/login.sh
WORKDIR /opt
CMD ["sleep", "infinity"]
