#!/bin/sh
# Kovo: provisions the Kovo-owned `kovo` WSL distro (Alpine). Runs as root inside the distro, piped on stdin.
# Installs Docker + compose + buildx and pins the engine to its unix socket (NO TCP listener). Nothing here starts
# dockerd: only the CLI does, through kovo-dockerd-up.sh (which says why a wsl.conf boot command must not).
set -eu
apk update
# Setup shows how far this is: apk prints "<done>/<total>" lines on the given file descriptor.
apk add --no-cache --progress-fd 3 docker docker-cli-compose docker-cli-buildx 3>&1
mkdir -p /etc/docker /var/lib/kovo/apps
cat > /etc/docker/daemon.json <<'JSON'
{ "hosts": ["unix:///var/run/docker.sock"] }
JSON
cat > /etc/wsl.conf <<'CONF'
[interop]
appendWindowsPath = false
CONF
echo KOVO_PROVISIONED
