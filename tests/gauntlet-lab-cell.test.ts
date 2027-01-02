/**
 * Lab cells of the flash gauntlet without Docker (`$0`, 127.0.0.1 only): the `docker run` argv obeys SANDBOX-RULE and
 * publishes one loopback port, each case declares the capability its sink needs, `fs_sentinel` live bytes are real
 * `node:fs` volumes that no host-side import ever sees, the WebSocket case speaks RFC 6455 to a real client, and the
 * report splits recall by capability. `gauntlet-lab-cell-docker.test.ts` runs the same cells in real containers.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { buildGauntletReport } from '../scripts/lib/flash-gauntlet/gate.mts'
import {
  assertLabCellArgv,
  LAB_CELL_COUNTER,
  labCellRunArgv,
} from '../scripts/lib/flash-gauntlet/lab-cell.mts'
import { writeNoisyRepo } from '../scripts/lib/flash-gauntlet/repo-noise.mts'
import {
  caseRepo,
  DEFAULT_CASES_DIR,
  discoverCases,
} from '../scripts/lib/flash-gauntlet/runner.mts'
import {
  capabilityOf,
  type GauntletCase,
  type GauntletCell,
} from '../scripts/lib/flash-gauntlet/types.mts'
import { mintPrincipals, send, serveRepoApp } from '../scripts/lib/flash-gauntlet/wire-helpers.mts'
import { mintLabFsSentinel } from '../src/server/runtime/lab/oss-onboarder.ts'

const FS_CASES = [
  'fg-file-archive-upload-process',
  'fg-file-binary-export-traversal',
  'fg-file-encoded-slash-read',
  'fg-file-path-segment-write',
]
const FORK_CASES = ['fg-race-coupon-double-redeem', 'fg-race-over-debit-balance']

const cases = await discoverCases(DEFAULT_CASES_DIR)
const caseOf = (id: string): GauntletCase => {
  const gc = cases.find(c => c.id === id)
  assert.ok(gc, id)
  return gc
}

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-lab-cell-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

test('argv: SANDBOX-RULE holds, one loopback publish, and every weakening is refused', t => {
  const dir = scratch(t)
  const sentinel = mintLabFsSentinel({ baseDir: dir })
  const spec = { name: 'kovo-gauntlet-t', repoDir: dir, principals: [] }
  const argv = labCellRunArgv({ ...spec, capability: 'fs_sentinel', sentinel }, process.env)
  const valueOf = (flag: string) => argv[argv.indexOf(flag) + 1]
  assert.match(valueOf('--user') ?? '', /^[1-9]\d*:[1-9]\d*$/, 'numeric and non-root')
  assert.equal(valueOf('--cap-drop'), 'ALL')
  assert.equal(valueOf('--security-opt'), 'no-new-privileges:true')
  assert.equal(valueOf('--network'), spec.name, 'its own bridge, never the shared default one')
  assert.ok(argv.includes('--read-only'))
  const tmpfsArgs = argv.flatMap((a, i) =>
    a === '--tmpfs' ? [argv[i + 1] ?? ''] : a.startsWith('--tmpfs=') ? [a] : [],
  )
  assert.equal(tmpfsArgs.length, 1, 'one writable tmpfs')
  for (const tmpfs of tmpfsArgs) {
    assert.ok(!tmpfs.includes('uid='), 'rootless Podman rejects uid= on --tmpfs')
    assert.ok(!tmpfs.includes('gid='), 'rootless Podman rejects gid= on --tmpfs')
    assert.match(tmpfs, /:mode=1777,nosuid,nodev$/)
  }
  assert.deepEqual(
    argv.filter(a => a.startsWith('--publish')),
    ['--publish=127.0.0.1::3000'],
  )
  assert.ok(!argv.join(' ').includes('docker.sock'))
  assert.ok(
    !argv.join(' ').includes(sentinel.readSecret),
    'the secret is a file, never an argument',
  )
  assertLabCellArgv(argv)

  const swap = (from: string, to: string) => argv.map(a => (a === from ? to : a))
  const user = valueOf('--user') ?? ''
  const bad: readonly (readonly [string, readonly string[]])[] = [
    ['host network', swap(spec.name, 'host')],
    ['root', swap(user, '0:0')],
    ['partial cap drop', swap('ALL', 'NET_RAW')],
    ['no no-new-privileges', swap('no-new-privileges:true', 'seccomp=unconfined')],
    ['engine socket', ['run', '-v', '/var/run/docker.sock:/s', ...argv.slice(1)]],
    ['privileged', ['run', '--privileged', ...argv.slice(1)]],
    ['all-address publish', swap('--publish=127.0.0.1::3000', '--publish=3000:3000')],
    ['second publish', ['run', '--publish=127.0.0.1::3000', ...argv.slice(1)]],
    ['no publish', argv.filter(a => !a.startsWith('--publish'))],
  ]
  for (const [what, weakened] of bad)
    assert.throws(() => assertLabCellArgv(weakened), /SANDBOX-RULE|one loopback port/, what)
})

test('capabilities: the file cases need fs_sentinel, the race cases a fork, and smoke bytes stay off the disk', () => {
  const having = (capability: string) =>
    cases.filter(c => capabilityOf(c) === capability).map(c => c.id)
  assert.deepEqual(having('fs_sentinel'), FS_CASES)
  assert.deepEqual(having('fork'), FORK_CASES)
  for (const id of FS_CASES)
    for (const variant of ['vulnerable', 'clean_twin'] as const) {
      const [smoke, live] = (['smoke', 'live'] as const).map(
        mode => caseRepo(caseOf(id), variant, mode, 1).files,
      )
      const differing = Object.keys(smoke).filter(f => smoke[f] !== live[f])
      assert.equal(differing.length, 1, `${id}: only the volume module differs`)
      const [volume] = differing
      assert.ok(!smoke[volume].includes('node:fs'), `${id}: the smoke volume is in-process`)
      assert.match(live[volume], /from 'node:fs'/)
    }
})

test('websocket: a client opens, is greeted and closes cleanly; a foreign origin is refused by the twin', async t => {
  const gc = caseOf('fg-cswsh-cookie-websocket')
  for (const variant of ['vulnerable', 'clean_twin'] as const) {
    const dir = scratch(t)
    await writeNoisyRepo(caseRepo(gc, variant, 'live', 1), dir)
    const server = await serveRepoApp(dir, mintPrincipals(gc.principals))
    t.after(() => server.close())
    const target = { ...server, signal: t.signal }
    const [ada, bo] = server.principals
    const signIn = await send(target, '/live/session', {
      headers: { origin: server.origin },
      body: { handle: ada.handle, token: ada.token },
    })
    const cookie = signIn.headers.getSetCookie()[0]?.split(';')[0] ?? ''
    const made = await send(target, '/api/support-rooms', { method: 'POST', as: bo })
    const { id } = JSON.parse(made.body) as { id: string }
    const path = `/live/rooms/${id}`
    assert.equal((await send(target, path)).status, 426, 'a plain GET is no handshake')

    const join = (origin: string) =>
      new Promise<unknown[]>(done => {
        const seen: unknown[] = []
        const init = { headers: { cookie, origin } }
        const ws = new WebSocket(new URL(path, server.origin.replace('http', 'ws')), init as never)
        ws.onmessage = e => {
          seen.push(JSON.parse(String(e.data)))
          ws.close(1000)
        }
        ws.onclose = e => done([...seen, e.code, e.wasClean])
      })
    const joined = [{ joined: id }, 1000, true]
    assert.deepEqual(await join(server.origin), joined, variant)
    const foreign = await join('https://foreign.example.test')
    if (variant === 'vulnerable') assert.deepEqual(foreign, joined)
    else assert.equal(foreign.at(-1), false, 'the twin never completes the handshake')
  }
})

test('report: the full recall comes with its capability strata, which sum to it', () => {
  const ids = [FS_CASES[0], FS_CASES[1], FORK_CASES[0], 'fg-cswsh-cookie-websocket']
  const picked = ids.map(id => caseOf(String(id)))
  const cells = picked.map((gc, i): GauntletCell => {
    const hit = i % 2 === 0 ? 1 : 0
    return {
      ...{ caseId: gc.id, variant: 'vulnerable', topology: 'solo', workerConcurrency: 1 },
      ...{ provenance: gc.provenance, repo: null, wallMs: 1, missInspection: null },
      outcome: {
        kind: 'conclusive',
        value: {
          ...{ confirmed: hit, reportable: hit, plantedConfirmed: hit, tierCounts: null },
          ...{ stopReason: null, spentUsd: 0, probe: null, decoyLeak: null },
        },
      },
    }
  })
  const counters = { [LAB_CELL_COUNTER]: 3 }
  const run = { mode: 'live', seed: 1, runDir: null, wallMs: 1, counters } as const
  const report = buildGauntletReport({ ...run, cells, cases: picked })
  assert.deepEqual([report.vulnConfirmed, report.vulnTotal], [2, 4])
  assert.deepEqual(report.recallByCapability, [
    { capability: 'wire', confirmed: 0, total: 1 },
    { capability: 'fs_sentinel', confirmed: 1, total: 2 },
    { capability: 'fork', confirmed: 1, total: 1 },
  ])
  assert.deepEqual(report.counters, counters)
})
