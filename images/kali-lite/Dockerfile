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

# Unprivileged user "yuzu" with uid/gid 1000, matching SandboxConfig.user = "1000:1000".
# Kali already ships a group called "operator", so don't reuse that name, and only
# create the group/user if uid/gid 1000 aren't taken. No sudo: the sandbox can't become root.
RUN if ! getent group 1000 >/dev/null; then groupadd --gid 1000 yuzu; fi \
    && if ! getent passwd 1000 >/dev/null; then \
         useradd --uid 1000 --gid 1000 --create-home --shell /bin/bash yuzu; fi \
    && mkdir -p /work && chown 1000:1000 /work

USER 1000:1000
WORKDIR /work
