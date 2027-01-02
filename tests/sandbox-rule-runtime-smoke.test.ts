/**
 * The runtime smoke's one container must pass the SANDBOX-RULE monitor: a `run` the monitor refuses fails every healthy
 * node, and fleet placement then admits none. Drives the real `kovo-runtime-smoke.mts` CLI; only the engine is a PATH
 * shim, which answers like a rootful Docker and records each argv it was spawned with.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { release, tmpdir } from 'node:os'
import { delimiter, join, resolve } from 'node:path'
import { test } from 'node:test'

const CLI = resolve(import.meta.dirname, '../scripts/kovo-runtime-smoke.mts')

/** A healthy engine: `run` writes the marker into the bind-mounted scratch and prints it, as the container would. */
const engineShim = (log: string): string => `#!${process.execPath}
const { appendFileSync, writeFileSync } = require('node:fs')
const argv = process.argv.slice(2)
appendFileSync(${JSON.stringify(log)}, JSON.stringify(argv) + '\\n')
if (argv[0] === 'info')
  console.log(JSON.stringify({ SecurityOptions: ['name=seccomp'], KernelVersion: ${JSON.stringify(release())} }))
else if (argv[0] === 'version') console.log(JSON.stringify({ Server: { Components: [{ Name: 'Engine' }] } }))
else if (argv[0] === 'image') console.log('[{}]')
else if (argv[0] === 'run') {
  const source = /(?:^|,)(?:src|source)=([^,]+)/.exec(argv[argv.indexOf('--mount') + 1])[1]
  writeFileSync(source + '/kovo-smoke', 'KOVO_SMOKE_OK\\n')
  console.log('KOVO_SMOKE_OK')
} else process.exit(64)
`

test('the runtime smoke passes on a healthy engine: its container argv is admitted and spawned unlogged', () => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-smoke-argv-'))
  try {
    const bin = join(root, 'bin')
    const log = join(root, 'argv.jsonl')
    mkdirSync(bin)
    writeFileSync(join(bin, 'docker'), engineShim(log), { mode: 0o755 })
    const env: NodeJS.ProcessEnv = {
      PATH: `${bin}${delimiter}${process.env.PATH ?? ''}`,
      HOME: root,
      TMPDIR: root,
      DOCKER_HOST: 'unix:///var/run/docker.sock',
    }
    const args = [CLI, '--host', 'local', '--runtime', 'docker', '--image', 'worker:test', '--json']
    const r = spawnSync(process.execPath, args, { env, encoding: 'utf8' })
    const verdict = JSON.parse(r.stdout) as { ok: boolean; reason?: string }
    assert.equal(verdict.ok, true, `${verdict.reason ?? ''}\n${r.stderr}`)
    assert.equal(r.status, 0)
    const spawned = readFileSync(log, 'utf8').trim().split('\n')
    const runs = spawned.map(l => JSON.parse(l) as string[]).filter(argv => argv[0] === 'run')
    assert.equal(runs.length, 1, 'exactly one container is booted')
    const run = runs[0]!
    assert.equal(run[run.indexOf('--log-driver') + 1], 'none')
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})
