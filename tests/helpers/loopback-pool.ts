/**
 * Loopback pool for `scripts/lib/pool-cassette-sync.mts`: `ssh` / `rsync` PATH-style shims that really execute. Each
 * "host" is a directory under `<root>/hosts`, used as `$HOME` by the remote script, so the sync's own shell (flock,
 * sha256sum, rename) runs for real and only the network is faked. Every call is appended to `<root>/calls.log`.
 *
 * Fault injection (env): `SHIM_RSYNC_TRUNCATE=1` delivers half of each file and exits 0; `SHIM_RSYNC_DIE=<host>`
 * delivers half of each file and exits 12.
 */
import { mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

export interface LoopbackPool {
  readonly env: Readonly<Record<string, string>>
  readonly callsLog: string
  /** The cassette dir on `host`. */
  dir(host: string): string
}

export function loopbackPool(root: string, hosts: readonly string[]): LoopbackPool {
  const bin = join(root, 'bin')
  const homes = join(root, 'hosts')
  const callsLog = join(root, 'calls.log')
  mkdirSync(bin, { recursive: true })
  for (const host of hosts) mkdirSync(join(homes, host), { recursive: true })
  const ssh = join(bin, 'ssh')
  const rsync = join(bin, 'rsync')
  writeFileSync(
    ssh,
    `#!/bin/sh
echo "ssh $*" >> '${callsLog}'
while [ $# -gt 2 ]; do shift; done
HOME='${homes}'/"$1"; export HOME; cd "$HOME" || exit 255
exec sh -c "$2"
`,
    { mode: 0o755 },
  )
  writeFileSync(
    rsync,
    `#!/bin/sh
echo "rsync $*" >> '${callsLog}'
for dest in "$@"; do :; done
host=\${dest%%:*}; to='${homes}'/"$host/\${dest#*:}"
mkdir "$to" || exit 11
for src in "$@"; do
  [ -f "$src" ] || continue
  if [ -n "$SHIM_RSYNC_TRUNCATE" ] || [ "$SHIM_RSYNC_DIE" = "$host" ]; then
    head -c $(( $(wc -c < "$src") / 2 )) "$src" > "$to/\${src##*/}"
  else cp "$src" "$to/" || exit 23; fi
done
if [ "$SHIM_RSYNC_DIE" = "$host" ]; then exit 12; fi
`,
    { mode: 0o755 },
  )
  const registry = join(root, 'compute-pool.json')
  writeFileSync(
    registry,
    JSON.stringify([{ name: 'local' }, ...hosts.map(host => ({ name: host, host }))]),
  )
  return {
    env: { KOVO_SSH_BIN: ssh, KOVO_RSYNC_BIN: rsync, KOVO_POOL_CONFIG: registry },
    callsLog,
    dir: host => join(homes, host, '.cache/kovo/proof-gt-cassettes'),
  }
}
