/**
 * Host cgroup firewall (scripts/host-control-plane.json -> scripts/sync-host-control-plane.mts): every Guardian unit
 * runs niced inside `kovo-ops.slice` (hard CPU / memory ceiling, zero swap) and Pino's `kovo-priorities.service`
 * stays outside it with a memory-protection + CPU-weight drop-in. Static manifest pins, fail-closed decoder cases,
 * and a real-process reconcile against a scratch systemd dir with a `systemctl` PATH shim.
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
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { decodeHostControlPlaneManifest } from '../scripts/sync-host-control-plane.mts'

const ROOT = join(import.meta.dirname, '..')
const CLI = join(ROOT, 'scripts', 'sync-host-control-plane.mts')
const MANIFEST_TEXT = readFileSync(join(ROOT, 'scripts', 'host-control-plane.json'), 'utf8')
const SLICE = 'kovo-ops.slice'
const PINO = 'kovo-priorities.service'
const PINO_DROP_IN = `${PINO}.d/10-pino-protect.conf`

const values = (lines: readonly string[], key: string): string[] =>
  lines.filter(l => l.split('=')[0]?.trim() === key).map(l => l.slice(l.indexOf('=') + 1))

function decoded() {
  const d = decodeHostControlPlaneManifest(JSON.parse(MANIFEST_TEXT))
  assert.equal(d.kind, 'ok', d.kind === 'invalid' ? d.detail : '')
  return (d as Extract<typeof d, { kind: 'ok' }>).value
}

test('every Guardian unit runs in kovo-ops.slice with Nice=15 and OOMPolicy=kill', () => {
  const m = decoded()
  assert.ok(m.guardianUnits.length >= 5)
  for (const u of m.guardianUnits) {
    assert.deepEqual(values(u.service, 'Slice'), [SLICE], u.name)
    assert.deepEqual(values(u.service, 'Nice'), ['15'], u.name)
    assert.deepEqual(values(u.service, 'OOMPolicy'), ['kill'], u.name)
  }
})

test('kovo-ops.slice caps CPU at 200%, memory at 8G high / 12G max, and swap at zero', () => {
  const { opsSlice } = decoded()
  assert.equal(opsSlice.name, SLICE)
  assert.deepEqual(values(opsSlice.slice, 'CPUQuota'), ['200%'])
  assert.deepEqual(values(opsSlice.slice, 'MemoryHigh'), ['8G'])
  assert.deepEqual(values(opsSlice.slice, 'MemoryMax'), ['12G'])
  assert.deepEqual(values(opsSlice.slice, 'MemorySwapMax'), ['0'])
})

test('Pino (kovo-priorities.service) is protected and never in kovo-ops.slice', () => {
  const m = decoded()
  assert.ok(!m.guardianUnits.some(u => `${u.name}.service` === PINO))
  const pino = m.protectedUnits.find(p => p.unit === PINO)
  assert.ok(pino, 'Pino has a protection drop-in')
  assert.equal(pino.dropIn, '10-pino-protect.conf')
  assert.deepEqual(values(pino.lines, 'Slice'), [])
  assert.deepEqual(values(pino.lines, 'MemoryMin'), ['4G'])
  assert.deepEqual(values(pino.lines, 'MemoryLow'), ['6G'])
  assert.deepEqual(values(pino.lines, 'CPUWeight'), ['1000'])
})

test('the decoder fails closed on any hole in the firewall', () => {
  const raw = JSON.parse(MANIFEST_TEXT)
  const svc = (lines: string[], key: string) => lines.findIndex(l => l.startsWith(`${key}=`))
  const mutations: [string, (m: typeof raw) => void][] = [
    [
      'guardian without Slice=',
      m => m.guardianUnits[0].service.splice(svc(m.guardianUnits[0].service, 'Slice'), 1),
    ],
    [
      'guardian in a foreign slice',
      m =>
        (m.guardianUnits[1].service[svc(m.guardianUnits[1].service, 'Slice')] = 'Slice=app.slice'),
    ],
    [
      'guardian Nice=0',
      m => (m.guardianUnits[2].service[svc(m.guardianUnits[2].service, 'Nice')] = 'Nice=0'),
    ],
    [
      'guardian without OOMPolicy=kill',
      m => m.guardianUnits[3].service.splice(svc(m.guardianUnits[3].service, 'OOMPolicy'), 1),
    ],
    [
      'slice without zero swap',
      m =>
        (m.opsSlice.slice = m.opsSlice.slice.filter(
          (l: string) => !l.startsWith('MemorySwapMax='),
        )),
    ],
    [
      'slice MemorySwapMax=1G',
      m => (m.opsSlice.slice[svc(m.opsSlice.slice, 'MemorySwapMax')] = 'MemorySwapMax=1G'),
    ],
    [
      'slice without MemoryMax',
      m => (m.opsSlice.slice = m.opsSlice.slice.filter((l: string) => !l.startsWith('MemoryMax='))),
    ],
    ['Pino in kovo-ops.slice', m => m.protectedUnits[0].lines.push(`Slice=${SLICE}`)],
    [
      'Pino negative Nice (201/NICE in a user manager)',
      m => m.protectedUnits[0].lines.push('Nice=-5'),
    ],
    [
      'protected unit that is also a guardian unit',
      m => (m.protectedUnits[0].unit = `${m.guardianUnits[0].name}.service`),
    ],
    ['protected drop-in path escape', m => (m.protectedUnits[0].dropIn = '../evil.conf')],
  ]
  for (const [label, mutate] of mutations) {
    const bad = structuredClone(raw)
    mutate(bad)
    assert.equal(decodeHostControlPlaneManifest(bad).kind, 'invalid', label)
  }
})

function box(t: { after: (fn: () => void) => void }) {
  const home = mkdtempSync(join(tmpdir(), 'kovo-cgroup-fw-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const b = {
    home,
    repo: join(home, 'repo'),
    state: join(home, 'state'),
    units: join(home, 'systemd'),
    log: join(home, 'systemctl.log'),
    bin: join(home, 'bin'),
  }
  mkdirSync(join(b.repo, 'scripts'), { recursive: true })
  writeFileSync(join(b.repo, 'scripts', 'host-control-plane.json'), MANIFEST_TEXT)
  writeFileSync(join(b.repo, 'scripts', 'coord-backlog-drainer.mts'), '// stub\n')
  mkdirSync(b.bin)
  const shim = join(b.bin, 'systemctl')
  writeFileSync(
    shim,
    '#!/bin/sh\nprintf \'%s\\n\' "$*" >> "$SHIM_LOG"\n' +
      'if [ "$SHIM_FAIL" = crash ] && [ "$*" = "--user daemon-reload" ]; then kill -KILL "$PPID"; exit; fi\n' +
      'if [ -n "$SHIM_FAIL" ]; then case "$*" in *"$SHIM_FAIL"*) echo "shim refused" >&2; exit 1;; esac; fi\n',
  )
  chmodSync(shim, 0o755)
  return b
}
type Box = ReturnType<typeof box>

function run(b: Box, fail = '') {
  const r = spawnSync(
    process.execPath,
    [CLI, '--json', '--repo-dir', b.repo, '--state-dir', b.state, '--systemd-dir', b.units],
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
  return {
    code: r.status,
    signal: r.signal,
    report: r.stdout ? JSON.parse(r.stdout) : null,
    err: r.stderr,
  }
}
const calls = (b: Box) =>
  existsSync(b.log) ? readFileSync(b.log, 'utf8').split('\n').filter(Boolean) : []

test('real process: slice + Pino drop-in are written and reloaded; Pino is never restarted', t => {
  const b = box(t)
  const first = run(b)
  assert.equal(first.code, 0, first.err)
  assert.deepEqual(first.report.plan.reloadOnly, [SLICE, PINO_DROP_IN])
  const slice = readFileSync(join(b.units, SLICE), 'utf8')
  assert.match(slice, /^MemorySwapMax=0$/m)
  assert.match(slice, /^CPUQuota=200%$/m)
  assert.match(readFileSync(join(b.units, PINO_DROP_IN), 'utf8'), /^MemoryMin=4G$/m)
  assert.match(
    readFileSync(join(b.units, 'kovo-coord-backlog-drainer.service'), 'utf8'),
    /^Slice=kovo-ops\.slice$/m,
  )
  assert.deepEqual(calls(b), [
    '--user daemon-reload',
    '--user enable --now kovo-coord-backlog-drainer.timer',
  ])

  // Operator drift on Pino's drop-in: rewritten + daemon-reload only, never a Pino restart.
  writeFileSync(join(b.units, PINO_DROP_IN), '[Service]\nCPUWeight=100\n')
  const healed = run(b)
  assert.equal(healed.code, 0, healed.err)
  assert.deepEqual(healed.report.plan.reloadOnly, [PINO_DROP_IN])
  assert.deepEqual(calls(b).slice(2), ['--user daemon-reload'])
  assert.ok(calls(b).every(c => !c.includes('kovo-priorities')))
  assert.equal(run(b).report.status, 'in_sync')
  assert.equal(calls(b).length, 3)
})

test('real process: a failed reload keeps the slice pending; an unsliced running daemon is restarted', t => {
  const b = box(t)
  const failed = run(b, 'daemon-reload')
  assert.equal(failed.code, 1)
  const pendingPath = join(b.state, 'host-control-plane-pending.json')
  assert.deepEqual(JSON.parse(readFileSync(pendingPath, 'utf8')).units, [
    'kovo-coord-backlog-drainer',
    SLICE,
    PINO_DROP_IN,
  ])
  const retried = run(b)
  assert.equal(retried.code, 0, retried.err)
  assert.deepEqual(retried.report.plan.reloadOnly, [SLICE, PINO_DROP_IN])
  assert.ok(!existsSync(pendingPath))

  // A pre-firewall service file (no Slice=) on disk: rewritten, and the running daemon restarted into the slice.
  const service = join(b.units, 'kovo-coord-backlog-drainer.service')
  writeFileSync(service, readFileSync(service, 'utf8').replace(`Slice=${SLICE}\n`, ''))
  const before = calls(b).length
  const moved = run(b)
  assert.equal(moved.code, 0, moved.err)
  assert.deepEqual(calls(b).slice(before), [
    '--user daemon-reload',
    '--user enable --now kovo-coord-backlog-drainer.timer',
    '--user try-restart kovo-coord-backlog-drainer.service',
  ])
})

for (const fail of ['daemon-reload', 'try-restart', 'crash']) {
  test(`real process: a pending service restart survives ${fail} after the unit is rewritten`, t => {
    const b = box(t)
    const initial = run(b)
    assert.equal(initial.code, 0, initial.err)
    const service = join(b.units, 'kovo-coord-backlog-drainer.service')
    const desired = readFileSync(service, 'utf8')
    writeFileSync(service, desired.replace(`Slice=${SLICE}\n`, ''))

    const failed = run(b, fail)
    if (fail === 'crash') assert.equal(failed.signal, 'SIGKILL')
    else {
      assert.equal(failed.code, 1)
      assert.equal(failed.report.status, 'activation_pending')
    }
    assert.equal(readFileSync(service, 'utf8'), desired)
    const beforeRetry = calls(b).length

    const retried = run(b)
    assert.equal(retried.code, 0, retried.err)
    assert.equal(retried.report.status, 'applied')
    assert.deepEqual(retried.report.plan.unitWrites, [])
    assert.deepEqual(calls(b).slice(beforeRetry), [
      '--user daemon-reload',
      ...(fail === 'try-restart' ? [] : ['--user enable --now kovo-coord-backlog-drainer.timer']),
      '--user try-restart kovo-coord-backlog-drainer.service',
    ])
    assert.ok(!existsSync(join(b.state, 'host-control-plane-pending.json')))
    assert.equal(run(b).report.status, 'in_sync')
  })
}

test('real process: a legacy pending record retries Guardian services and reloads cgroup files', t => {
  const b = box(t)
  const initial = run(b)
  assert.equal(initial.code, 0, initial.err)
  const pendingPath = join(b.state, 'host-control-plane-pending.json')
  writeFileSync(
    pendingPath,
    JSON.stringify({ units: ['kovo-coord-backlog-drainer', SLICE, PINO_DROP_IN] }),
  )
  const beforeRetry = calls(b).length

  const retried = run(b)
  assert.equal(retried.code, 0, retried.err)
  assert.deepEqual(retried.report.plan.reloadOnly, [SLICE, PINO_DROP_IN])
  assert.deepEqual(calls(b).slice(beforeRetry), [
    '--user daemon-reload',
    '--user enable --now kovo-coord-backlog-drainer.timer',
    '--user try-restart kovo-coord-backlog-drainer.service',
  ])
  assert.ok(!existsSync(pendingPath))
})
