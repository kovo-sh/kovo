/**
 * Coordinator Autopilot V2-B: the repo-tracked host control plane (scripts/host-control-plane.json) reconciled by
 * scripts/sync-host-control-plane.mts. Pure-planner cases pin the fail-closed allowlist; real-process cases spawn the
 * actual CLI against a scratch HOME / state dir / systemd dir with a `systemctl` PATH shim that logs every call.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import {
  decodeHostControlPlaneManifest,
  planHostControlPlaneSync,
  type HostControlPlaneManifest,
  type HostControlPlaneState,
} from '../scripts/sync-host-control-plane.mts'

const ROOT = join(import.meta.dirname, '..')
const CLI = join(ROOT, 'scripts', 'sync-host-control-plane.mts')
const MANIFEST_TEXT = readFileSync(join(ROOT, 'scripts', 'host-control-plane.json'), 'utf8')
/** Scripts the scratch repo holds; every other manifest target is missing (a rollout in progress). */
const PRESENT = [
  'scripts/sync-fleet-velocity.mts',
  'scripts/fleet-saturation-check.mts',
  'scripts/coord-backlog-drainer.mts',
]
const FOREIGN_UNIT = 'kovo-cloud-api.service'
const FOREIGN_TEXT = '[Service]\nExecStart=/usr/bin/true\n'

function shippedManifest(): HostControlPlaneManifest {
  const decoded = decodeHostControlPlaneManifest(JSON.parse(MANIFEST_TEXT))
  assert.equal(decoded.kind, 'ok', decoded.kind === 'invalid' ? decoded.detail : '')
  return (decoded as Extract<typeof decoded, { kind: 'ok' }>).value
}

function state(manifest: HostControlPlaneManifest, over: Partial<HostControlPlaneState> = {}) {
  const base: HostControlPlaneState = {
    repoDir: '/srv/home/op/repo',
    homeDir: '/srv/home/op',
    hooks: { kind: 'missing' },
    scriptsPresent: new Set(PRESENT),
    units: new Map(manifest.guardianUnits.map(u => [u.name, { service: null, timer: null }])),
    dropIns: new Map(),
    cgroupFiles: new Map(),
    pending: { kind: 'none' },
  }
  return { ...base, ...over }
}

test('the shipped manifest decodes and holds no host home path', () => {
  const m = shippedManifest()
  assert.deepEqual(
    m.guardianUnits.map(u => u.name),
    [
      'kovo-fleet-saturation-check',
      'kovo-bl-baseline-daily-green',
      'kovo-recall-factory-watchdog',
      'kovo-coord-backlog-drainer',
      'kovo-c103-recall-fuzzer',
      'kovo-perf-telemetry-digest',
    ],
  )
  for (const id of ['sync-fleet-velocity', 'sync-north-star', 'wake-coord-backlog-drainer'])
    assert.ok(
      m.landingSubscribers.some(s => s.id === id),
      id,
    )
  for (const needle of ['/home/', '/Users/', homedir()])
    assert.ok(!MANIFEST_TEXT.includes(needle), needle)
})

test('allowlist: a non-Guardian unit name is refused at decode and at plan time', () => {
  const m = shippedManifest()
  const units = new Map(state(m).units)
  units.set('kovo-cloud-api', { service: FOREIGN_TEXT, timer: null })
  const refused = planHostControlPlaneSync(m, state(m, { units }))
  assert.equal(refused.kind, 'refused')
  assert.ok(refused.kind === 'refused' && refused.reasons.some(r => r.includes('kovo-cloud-api')))

  const pending = planHostControlPlaneSync(
    m,
    state(m, { pending: { kind: 'pending', units: ['kovo-cloud-worker'], restart: [] } }),
  )
  assert.equal(pending.kind, 'refused')
  const pendingRestart = planHostControlPlaneSync(
    m,
    state(m, { pending: { kind: 'pending', units: [], restart: ['kovo-priorities'] } }),
  )
  assert.equal(pendingRestart.kind, 'refused')

  const raw = JSON.parse(MANIFEST_TEXT)
  for (const name of ['nginx', 'kovo-cloud api', '../kovo-x']) {
    const bad = structuredClone(raw)
    bad.guardianUnits[0].name = name
    assert.equal(decodeHostControlPlaneManifest(bad).kind, 'invalid', name)
  }
  const foreignTimer = structuredClone(raw)
  foreignTimer.guardianUnits[0].timer.push('Unit=kovo-cloud-api.service')
  assert.equal(decodeHostControlPlaneManifest(foreignTimer).kind, 'invalid')
})

test('missing scripts: subscriber written disabled, unit skipped and never activated', () => {
  const m = shippedManifest()
  const plan = planHostControlPlaneSync(m, state(m))
  assert.equal(plan.kind, 'planned')
  if (plan.kind !== 'planned') return
  const sub = (id: string) => plan.subscribers.find(s => s.id === id)?.kind
  assert.equal(sub('sync-fleet-velocity'), 'enabled')
  assert.equal(sub('wake-coord-backlog-drainer'), 'disabled_script_missing')
  assert.equal(sub('post-land-orchestrator'), 'disabled_script_missing')
  const hooks = JSON.parse(plan.hooksWrite ?? '{}').subscribers as {
    id: string
    enabled: boolean
  }[]
  assert.equal(hooks.find(h => h.id === 'post-merge-kernel-fp-fuzz')?.enabled, false)
  const unit = (n: string) => plan.units.find(u => u.name === n)?.kind
  assert.equal(unit('kovo-recall-factory-watchdog'), 'skipped_script_missing')
  assert.equal(unit('kovo-bl-baseline-daily-green'), 'skipped_script_missing')
  assert.deepEqual(plan.activate, ['kovo-fleet-saturation-check', 'kovo-coord-backlog-drainer'])
  assert.ok(plan.unitWrites.every(w => !w.fileName.startsWith('kovo-recall-factory-watchdog')))
  // Units render the repo under %h, never the host home path.
  const svc = plan.unitWrites.find(w => w.fileName === 'kovo-fleet-saturation-check.service')
  assert.ok(
    svc?.content.includes('ExecStart=/usr/bin/env node %h/repo/scripts/fleet-saturation-check.mts'),
  )
  assert.ok(!svc?.content.includes('/srv/home/op'))
})

type Box = { home: string; repo: string; state: string; units: string; log: string; bin: string }

function box(t: { after: (fn: () => void) => void }): Box {
  const home = mkdtempSync(join(tmpdir(), 'kovo-host-cp-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const b: Box = {
    home,
    repo: join(home, 'repo'),
    state: join(home, 'state'),
    units: join(home, 'systemd'),
    log: join(home, 'systemctl.log'),
    bin: join(home, 'bin'),
  }
  mkdirSync(join(b.repo, 'scripts'), { recursive: true })
  writeFileSync(join(b.repo, 'scripts', 'host-control-plane.json'), MANIFEST_TEXT)
  for (const s of PRESENT) writeFileSync(join(b.repo, s), '// stub\n')
  mkdirSync(b.units, { recursive: true })
  writeFileSync(join(b.units, FOREIGN_UNIT), FOREIGN_TEXT)
  mkdirSync(b.bin)
  const shim = join(b.bin, 'systemctl')
  writeFileSync(
    shim,
    '#!/bin/sh\nprintf \'%s\\n\' "$*" >> "$SHIM_LOG"\n' +
      'if [ -n "$SHIM_FAIL" ]; then case "$*" in *"$SHIM_FAIL"*) echo "shim refused" >&2; exit 1;; esac; fi\n',
  )
  chmodSync(shim, 0o755)
  return b
}

function run(b: Box, extra: readonly string[] = [], fail = '') {
  const r = spawnSync(
    process.execPath,
    [
      CLI,
      '--json',
      '--repo-dir',
      b.repo,
      '--state-dir',
      b.state,
      '--systemd-dir',
      b.units,
      ...extra,
    ],
    {
      encoding: 'utf8',
      env: {
        PATH: `${b.bin}:${process.env.PATH}`,
        HOME: b.home,
        KOVO_STATE_DIR: b.state,
        SHIM_LOG: b.log,
        SHIM_FAIL: fail,
      },
      timeout: 10_000,
    },
  )
  return { code: r.status, out: r.stdout, err: r.stderr }
}

const calls = (b: Box) =>
  existsSync(b.log) ? readFileSync(b.log, 'utf8').split('\n').filter(Boolean) : []
const hooksPath = (b: Box) => join(b.state, 'main-landing-hooks.json')
const fingerprint = (paths: readonly string[]) =>
  paths.map(p => {
    const s = statSync(p)
    return `${p}:${s.ino}:${s.mtimeMs}:${s.mode}`
  })

test('real process: first run reconciles, second run makes zero writes and zero systemctl calls', t => {
  const b = box(t)
  const first = run(b)
  assert.equal(first.code, 0, first.err)
  assert.equal(JSON.parse(first.out).status, 'applied')
  assert.deepEqual(calls(b), [
    '--user daemon-reload',
    '--user enable --now kovo-fleet-saturation-check.timer',
    '--user enable --now kovo-coord-backlog-drainer.timer',
  ])
  assert.equal(statSync(hooksPath(b)).mode & 0o777, 0o600)
  const hooks = JSON.parse(readFileSync(hooksPath(b), 'utf8')).subscribers
  const velocity = hooks.find((h: { id: string }) => h.id === 'sync-fleet-velocity')
  assert.deepEqual(velocity.command, ['node', join(b.repo, 'scripts/sync-fleet-velocity.mts')])
  assert.equal(velocity.enabled, true)
  assert.equal(hooks.find((h: { id: string }) => h.id === 'sync-host-control-plane').enabled, false)
  assert.ok(!existsSync(join(b.units, 'kovo-recall-factory-watchdog.service')))
  assert.ok(
    readFileSync(join(b.units, 'kovo-coord-backlog-drainer.service'), 'utf8').includes('%h/repo'),
  )
  assert.ok(!existsSync(join(b.state, 'host-control-plane-pending.json')))

  const managed = [
    hooksPath(b),
    ...['kovo-fleet-saturation-check', 'kovo-coord-backlog-drainer'].flatMap(n =>
      ['service', 'timer'].map(f => join(b.units, `${n}.${f}`)),
    ),
  ]
  const before = fingerprint(managed)
  const second = run(b)
  assert.equal(second.code, 0, second.err)
  assert.equal(JSON.parse(second.out).status, 'in_sync')
  assert.deepEqual(fingerprint(managed), before)
  assert.equal(calls(b).length, 3, 'no systemctl call on an unchanged rerun')
  // The foreign (non-Guardian) unit is never read into a plan, rewritten or named to systemctl.
  assert.equal(readFileSync(join(b.units, FOREIGN_UNIT), 'utf8'), FOREIGN_TEXT)
  assert.ok(calls(b).every(c => !c.includes('kovo-cloud')))
  assert.equal(run(b, ['--check']).code, 0)
})

test('real process: a stale ExecStart drop-in (legacy --max-wip 2 cap.conf) is removed, reloaded and restarted', t => {
  const b = box(t)
  assert.equal(run(b).code, 0)
  const dropDir = join(b.units, 'kovo-coord-backlog-drainer.service.d')
  mkdirSync(dropDir)
  const cap = join(dropDir, 'cap.conf')
  const stale =
    '[Service]\nExecStart=\nExecStart=/usr/bin/env node scripts/coord-backlog-drainer.mts --daemon --max-wip 2\n'
  writeFileSync(cap, stale)
  const envConf = join(dropDir, 'env.conf')
  writeFileSync(envConf, '[Service]\nEnvironment=KOVO_CLUSTER_CORES=64\n')
  const check = run(b, ['--check'])
  assert.equal(check.code, 1, 'a stale ExecStart override is drift')
  assert.deepEqual(JSON.parse(check.out).plan.dropInRemovals, [
    'kovo-coord-backlog-drainer.service.d/cap.conf',
  ])
  assert.ok(existsSync(cap), '--check removes nothing')
  const before = calls(b).length
  const fixed = run(b)
  assert.equal(fixed.code, 0, fixed.err)
  const report = JSON.parse(fixed.out)
  assert.equal(report.status, 'applied')
  assert.deepEqual(report.applied.dropInsRemoved, ['kovo-coord-backlog-drainer.service.d/cap.conf'])
  assert.ok(!existsSync(cap))
  assert.equal(readFileSync(envConf, 'utf8'), '[Service]\nEnvironment=KOVO_CLUSTER_CORES=64\n')
  assert.deepEqual(calls(b).slice(before), [
    '--user daemon-reload',
    '--user enable --now kovo-coord-backlog-drainer.timer',
    '--user try-restart kovo-coord-backlog-drainer.service',
  ])
  const again = run(b)
  assert.equal(JSON.parse(again.out).status, 'in_sync')
  assert.equal(calls(b).length, before + 3, 'a kept non-ExecStart drop-in is never drift')
})

test('real process: operator subscribers are preserved and stale managed rules updated', t => {
  const b = box(t)
  const operator = {
    id: 'operator-custom',
    enabled: true,
    match: { priorities: ['p0'] },
    command: ['notify-send', 'landed'],
  }
  mkdirSync(b.state, { recursive: true })
  const stale = {
    id: 'sync-fleet-velocity',
    enabled: false,
    match: {},
    command: ['node', 'old.mts'],
  }
  writeFileSync(
    hooksPath(b),
    JSON.stringify({ subscribers: [operator, stale, { note: 'id-less' }] }),
  )
  const r = run(b)
  assert.equal(r.code, 0, r.err)
  const hooks = JSON.parse(readFileSync(hooksPath(b), 'utf8')).subscribers
  assert.deepEqual(hooks[0], operator)
  assert.equal(hooks[1].id, 'sync-fleet-velocity')
  assert.equal(hooks[1].enabled, true)
  assert.deepEqual(hooks[2], { note: 'id-less' })
  assert.deepEqual(JSON.parse(r.out).plan.preserved, ['operator-custom', '#2'])
})

test('real process: an unreadable hooks file is never clobbered', t => {
  const b = box(t)
  mkdirSync(b.state, { recursive: true })
  writeFileSync(hooksPath(b), '{ not json')
  const r = run(b)
  assert.equal(r.code, 1)
  assert.equal(JSON.parse(r.out).status, 'refused')
  assert.equal(readFileSync(hooksPath(b), 'utf8'), '{ not json')
  assert.deepEqual(calls(b), [])
})

test('real process: a failed enable stays pending and is retried by the next run', t => {
  const b = box(t)
  const failed = run(b, [], 'kovo-coord-backlog-drainer.timer')
  assert.equal(failed.code, 1)
  assert.equal(JSON.parse(failed.out).status, 'activation_pending')
  const pendingPath = join(b.state, 'host-control-plane-pending.json')
  assert.deepEqual(JSON.parse(readFileSync(pendingPath, 'utf8')).units, [
    'kovo-coord-backlog-drainer',
  ])
  assert.equal(run(b, ['--check']).code, 1, 'pending activation is drift')

  const retried = run(b)
  assert.equal(retried.code, 0, retried.err)
  assert.deepEqual(calls(b).slice(3), [
    '--user daemon-reload',
    '--user enable --now kovo-coord-backlog-drainer.timer',
  ])
  assert.ok(!existsSync(pendingPath))
  assert.equal(run(b).code, 0)
  assert.equal(calls(b).length, 5)
})

test('real process: activation intent is recorded before any unit write, so a crash cannot drop it', t => {
  if (process.getuid?.() === 0)
    return t.skip('root ignores the read-only state dir used to inject the crash')
  const b = box(t)
  assert.equal(run(b).code, 0)
  const timer = join(b.units, 'kovo-coord-backlog-drainer.timer')
  rmSync(timer)
  chmodSync(b.state, 0o500)
  let crashed: ReturnType<typeof run>
  try {
    crashed = run(b)
  } finally {
    chmodSync(b.state, 0o700)
  }
  assert.equal(crashed.code, 1)
  assert.match(crashed.err, /apply failed/)
  assert.ok(!existsSync(timer), 'no unit file lands before its activation intent is durable')
  assert.equal(calls(b).length, 3, 'no systemctl call after the crash')

  const retried = run(b)
  assert.equal(retried.code, 0, retried.err)
  assert.ok(existsSync(timer))
  assert.deepEqual(calls(b).slice(3), [
    '--user daemon-reload',
    '--user enable --now kovo-coord-backlog-drainer.timer',
  ])
  assert.ok(!existsSync(join(b.state, 'host-control-plane-pending.json')))
})

test('real process: --dry-run and --check write nothing and call no systemctl', t => {
  const b = box(t)
  const dry = run(b, ['--dry-run'])
  assert.equal(dry.code, 0, dry.err)
  assert.equal(JSON.parse(dry.out).status, 'drift')
  assert.equal(run(b, ['--check']).code, 1)
  assert.ok(!existsSync(hooksPath(b)))
  assert.ok(!existsSync(join(b.units, 'kovo-fleet-saturation-check.service')))
  assert.deepEqual(calls(b), [])
  assert.equal(run(b, ['--bogus']).code, 2)
})
