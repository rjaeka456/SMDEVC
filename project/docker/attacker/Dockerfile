FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        hping3 \
        iproute2 \
        iputils-ping \
        netcat-openbsd \
        nmap \
        python3 \
        python3-pip \
        tcpdump \
        tshark \
    && rm -rf /var/lib/apt/lists/*

COPY docker/attacker/app/attack_runner.py /app/attack_runner.py
RUN chmod +x /app/attack_runner.py

CMD ["sleep", "infinity"]
