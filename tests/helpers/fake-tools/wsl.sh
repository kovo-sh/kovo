#!/bin/sh
# The `wsl` of `pathWithWsl` (tests/helpers/lab-copy-gate-rig.ts): it runs the command after `--exec` on this computer.
while [ "$1" != --exec ]; do shift; done
shift
exec "$@"
