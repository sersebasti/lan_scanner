FROM python:3.9-slim

RUN apt update && apt install -y --no-install-recommends \
    procps git avahi-utils iputils-ping util-linux libnss-mdns \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY ./src /src

RUN chmod +x /src/start.sh && \
    mkdir -p /src/data /src/logs && \
    chmod -R 777 /src

RUN pip install --no-cache-dir -r /src/requirements.txt