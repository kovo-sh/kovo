#!/bin/sh
# Kovo: provisions the Kovo-owned `kovo` WSL distro (Alpine). Runs as root inside the distro, piped on stdin.
# Installs Docker + compose + buildx, pins the engine to its unix socket (NO TCP listener), and wires the idempotent
# `kovo-dockerd-up` launcher as the wsl.conf boot command. The CLI installs (and rewrites) that launcher from
# kovo-dockerd-up.sh before every use.
set -eu
apk update
apk add --no-cache docker docker-cli-compose docker-cli-buildx
mkdir -p /etc/docker /var/lib/kovo/apps
cat > /etc/docker/daemon.json <<'JSON'
{ "hosts": ["unix:///var/run/docker.sock"] }
JSON
cat > /etc/wsl.conf <<'CONF'
[boot]
command = /usr/local/bin/kovo-dockerd-up
[interop]
appendWindowsPath = false
CONF
echo KOVO_PROVISIONED
