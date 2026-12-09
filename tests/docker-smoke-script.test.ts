/**
 * Real-process contract for `scripts/docker-smoke.sh`: spawns the actual script against a PATH-shim `docker`
 * (loopback boundary, < 5s) and pins that the UID 10001 readability probe only names files the worker image
 * still ships (`/opt/kovo-worker/{package.json,bridge.ts,shell-exec.ts}`) — no deleted rule-pack directory.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'

const DOCKER_SHIM = `#!/bin/sh
printf '%s\\n' "$*" >> "$DOCKER_SHIM_LOG"
case "$1" in
  info|image) exit 0 ;;
  run)
    for arg in "$@"; do
      if [ "$arg" = "--session" ]; then
        line="$(cat)"
        id="$(printf '%s' "$line" | sed -n 's/.*"id":"\\([^"]*\\)".*/\\1/p')"
        printf '{"id":"%s","ok":true}\\n' "$id"
        exit 0
      fi
    done
    exit 0 ;;
esac
exit 1
`

test('docker-smoke.sh passes against a shim docker and probes only shipped worker files', () => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-docker-smoke-'))
  try {
    const log = join(dir, 'docker.log')
    writeFileSync(log, '')
    const shim = join(dir, 'docker')
    writeFileSync(shim, DOCKER_SHIM)
    chmodSync(shim, 0o755)
    const res = spawnSync('bash', ['scripts/docker-smoke.sh'], {
      encoding: 'utf8',
      timeout: 5_000,
      env: {
        ...process.env,
        PATH: `${dir}:${process.env.PATH ?? ''}`,
        DOCKER_SHIM_LOG: log,
        KOVO_WORKER_IMAGE: 'kovo-worker:shim',
      },
    })
    assert.equal(res.status, 0, `stdout=${res.stdout}\nstderr=${res.stderr}`)
    assert.match(res.stdout, /docker-smoke: PASS \(kovo-worker:shim\)/)
    const calls = readFileSync(log, 'utf8')
    assert.match(
      calls,
      /test -r \/opt\/kovo-worker\/bridge\.ts && test -r \/opt\/kovo-worker\/shell-exec\.ts/,
    )
    assert.doesNotMatch(calls, /kovo-rules/)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
