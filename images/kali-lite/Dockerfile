# yuzu-toolbox: the default sandbox image for pentest, debug and build modes.
#   docker build -t yuzu-toolbox:latest images/kali-lite
FROM kalilinux/kali-rolling

ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates coreutils tar procps file less vim-tiny jq \
        python3 python3-pip python3-venv git build-essential gdb strace ltrace \
        curl wget netcat-openbsd dnsutils iputils-ping \
        nmap nikto gobuster ffuf sqlmap whatweb \
        binwalk radare2 \
    && rm -rf /var/lib/apt/lists/*

# Unprivileged user with a fixed uid, matching SandboxConfig.user = "1000:1000".
# No sudo: the sandbox has no way to become root.
RUN useradd --uid 1000 --create-home --shell /bin/bash operator \
    && mkdir -p /work && chown operator:operator /work

USER operator
WORKDIR /work
