/**
 * Real-process E2E for `scripts/sync-host-control-plane.mts` apply serialization (pending-file lost update).
 *
 * Run A's first `enable` fails after a 1s stall (PATH `systemctl` shim); run B starts during that stall. Unserialized,
 * B reads A's up-front intent (every unit), succeeds, and the last writer decides the pending file. Serialized, B
 * starts only after A recorded its failed unit, so B's plan activates exactly that retry and clears it.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { type TestContext, test } from 'node:test'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const SCRIPT = join(REPO_ROOT, 'scripts/sync-host-control-plane.mts')
const MANIFEST_REL = 'scripts/host-control-plane.json'

const SHIM = `#!/bin/sh
echo "$SHIM_TAG start $*" >> "$SHIM_LOG"
if [ "$2" = enable ] && [ -e "$SHIM_FAIL_ONCE" ]; then
  rm -f "$SHIM_FAIL_ONCE"
  sleep 1
  echo "$SHIM_TAG end $*" >> "$SHIM_LOG"
  echo "unit enable refused" >&2
  exit 1
fi
echo "$SHIM_TAG end $*" >> "$SHIM_LOG"
exit 0
`

interface Host {
  readonly home: string
  readonly repo: string
  readonly state: string
  readonly systemd: string
  readonly log: string
  readonly failOnce: string
  readonly env: NodeJS.ProcessEnv
}

function makeHost(t: TestContext): Host {
  const home = mkdtempSync(join(tmpdir(), 'sync-hcp-lock-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const repo = join(home, 'repo')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  copyFileSync(join(REPO_ROOT, MANIFEST_REL), join(repo, MANIFEST_REL))
  const manifest = JSON.parse(readFileSync(join(repo, MANIFEST_REL), 'utf8')) as {
    landingSubscribers: { script: string }[]
    guardianUnits: { script: string }[]
  }
  for (const { script } of [...manifest.landingSubscribers, ...manifest.guardianUnits]) {
    mkdirSync(join(repo, script, '..'), { recursive: true })
    writeFileSync(join(repo, script), '')
  }
  const bin = join(home, 'bin')
  mkdirSync(bin)
  writeFileSync(join(bin, 'systemctl'), SHIM)
  chmodSync(join(bin, 'systemctl'), 0o755)
  const log = join(home, 'systemctl.log')
  const failOnce = join(home, 'fail-once')
  return {
    home,
    repo,
    state: join(home, 'state'),
    systemd: join(home, 'systemd'),
    log,
    failOnce,
    env: {
      ...process.env,
      HOME: home,
      PATH: `${bin}:${process.env.PATH ?? ''}`,
      SHIM_LOG: log,
      SHIM_FAIL_ONCE: failOnce,
    },
  }
}

const argv = (h: Host): string[] => [
  SCRIPT,
  '--json',
  '--repo-dir',
  h.repo,
  '--state-dir',
  h.state,
  '--systemd-dir',
  h.systemd,
]

interface Report {
  status: string
  plan: { activate: string[]; reloadOnly: string[] }
  applied: { stillPending: string[] }
}

async function apply(
  t: TestContext,
  h: Host,
  tag: string,
): Promise<{ code: number | null; report: Report }> {
  const r = await spawnAsync(t, process.execPath, argv(h), {
    cwd: h.home,
    env: { ...h.env, SHIM_TAG: tag },
    signal: t.signal,
  })
  assert.ok(r.stdout.trim().startsWith('{'), `run ${tag} exited ${r.status}: ${r.stderr}`)
  return { code: r.status, report: JSON.parse(r.stdout) as Report }
}

const logLines = (h: Host): string[] =>
  existsSync(h.log) ? readFileSync(h.log, 'utf8').trim().split('\n') : []

test('concurrent applies serialize: the second run plans from the first run’s recorded retry', async t => {
  const h = makeHost(t)
  writeFileSync(h.failOnce, '')
  let aSettled = false
  const a = apply(t, h, 'A').finally(() => (aSettled = true))
  while (!aSettled && !logLines(h).some(l => l.startsWith('A start --user enable'))) await delay(10)
  assert.equal(aSettled, false, 'run A must still be stalled inside its failing enable')
  const [ra, rb] = await Promise.all([a, apply(t, h, 'B')])

  assert.equal(ra.code, 1)
  assert.equal(ra.report.status, 'activation_pending')
  assert.equal(ra.report.applied.stillPending.length, 1)
  assert.ok(ra.report.plan.activate.length > 1, 'run A activates every guardian unit')
  // B read A's final pending record (one retry), not A's up-front intent (every unit + cgroup files).
  assert.equal(rb.code, 0)
  assert.deepEqual(rb.report.plan.activate, ra.report.applied.stillPending)
  assert.deepEqual(rb.report.plan.reloadOnly, [])
  assert.equal(rb.report.status, 'applied')
  assert.equal(existsSync(join(h.state, 'host-control-plane-pending.json')), false)

  const tags = logLines(h).map(l => l.split(' ')[0])
  const firstB = tags.indexOf('B')
  assert.ok(firstB > 0, 'run B called systemctl')
  assert.ok(
    tags.slice(0, firstB).every(x => x === 'A') && tags.slice(firstB).every(x => x === 'B'),
    `systemctl calls interleaved: ${tags.join(',')}`,
  )
  assert.equal(existsSync(join(h.state, 'host-control-plane-sync.lock')), false)
})

test('a lock left by a dead holder is reclaimed and the apply proceeds', t => {
  const h = makeHost(t)
  const dead = spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))'], {
    encoding: 'utf8',
  })
  mkdirSync(h.state, { recursive: true })
  writeFileSync(join(h.state, 'host-control-plane-sync.lock'), `${dead.stdout}:deadbeef`)
  const r = spawnSync(process.execPath, argv(h), {
    env: { ...h.env, SHIM_TAG: 'C' },
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, r.stderr)
  assert.equal(JSON.parse(r.stdout).status, 'applied')
  assert.equal(existsSync(join(h.state, 'host-control-plane-sync.lock')), false)
})
