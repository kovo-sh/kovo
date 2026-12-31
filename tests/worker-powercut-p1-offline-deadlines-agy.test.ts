/**
 * Power-cut recovery P1 (G2 / G3 / G4): what happens when a pool node goes down.
 *
 *  - G2: a run-batch job whose every eligible node is OFFLINE fails after the deadline (POOL_NODES_OFFLINE, exit 69)
 *    instead of waiting forever. Real scripts/run-batch.mjs process; only the ssh probe is shimmed. Clean twin: a node
 *    that is up but busy (containers_saturated) keeps waiting past the same deadline, then runs the job.
 *  - G3: agy job start live-probes the placed nodes before any pin is written, refreshes the registry at once when one
 *    is offline, pins only the node that takes the job, and kovo-dispatch re-places a remote agy row lost to its node once.
 *  - G4: a codex spill caused by offline nodes logs `codex_nodes_offline`, never `codex_nodes_saturated`.
 */
import assert from 'node:assert/strict'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, it, test } from 'node:test'
import type { TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  AGY_NODES_FILE,
  AGY_PINNED_NODE_UNAVAILABLE,
  AGY_REMOTE,
  AGY_PINNED_REMOTE,
  type AgyNodeRecord,
  type AgyNodeStore,
  type AgyPlacement,
  type AgySessionPin,
} from '../scripts/lib/agy-node-registry.mts'
import { autoRefreshStaleAgyNodes } from '../scripts/lib/agy-node-registry-auto-refresh.mts'
import { AGY_NODE_LOST_RETRY, retryAgyNodeLost } from '../scripts/lib/agy-node-lost-retry.mts'
import {
  AGY_NODES_OFFLINE,
  AgyNodesOfflineError,
  startAgyBatch,
  startAgySession,
} from '../scripts/lib/agy-session-start.mts'
import {
  CODEX_NODES_OFFLINE,
  CODEX_NODES_SATURATED,
  spillLine,
} from '../scripts/lib/codex-headroom-spill.mts'
import {
  POOL_NODES_OFFLINE,
  POOL_NODES_OFFLINE_DEADLINE_ENV,
  POOL_NODES_OFFLINE_DEADLINE_MS,
  nodesOfflineRefusal,
  poolNodesOfflineDeadlineMs,
} from '../scripts/lib/pool-offline-deadline.mts'
import { offlineEligibleNodes } from '../scripts/lib/pool-headroom-limits.mts'
import { INFRA_FAULT_EXIT } from '../scripts/lib/merge-infra-verdict.mts'
import { spawnDisposable } from './helpers/disposable.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const RUN_BATCH = join(REPO_ROOT, 'scripts', 'run-batch.mjs')

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const tempDir = (tag: string) => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), `kovo-powercut-${tag}-`)))
  roots.push(dir)
  return dir
}

// ── G2: all-eligible-nodes-offline deadline ──

const wait = (rejected: { node: string; reason: string }[]) => ({
  action: 'wait',
  reason: 'nodes_unavailable',
  rejected,
})

test('G2 offlineEligibleNodes: only a wait where every eligible node is offline counts', () => {
  const offline = { node: 'w0', reason: 'offline' }
  assert.deepEqual(offlineEligibleNodes(wait([offline])), ['w0'])
  // A permanently refused node is not eligible: the lane's only eligible node is offline.
  assert.deepEqual(offlineEligibleNodes(wait([offline, { node: 'w1', reason: 'requires_kvm' }])), [
    'w0',
  ])
  // An eligible node that is up but busy clears on its own.
  assert.equal(offlineEligibleNodes(wait([offline, { node: 'w1', reason: 'disk_low' }])), null)
  assert.equal(offlineEligibleNodes(wait([{ node: 'w1', reason: 'requires_kvm' }])), null)
  assert.equal(
    offlineEligibleNodes({ action: 'wait', reason: 'pool_saturated', rejected: [offline] }),
    null,
  )
})

test('G2 nodesOfflineRefusal: the streak opens, holds until the deadline, and any other wait resets it', () => {
  const job: { name: string; kind: string; offlineSince?: number } = {
    name: 'j',
    kind: 'bench-scan',
  }
  const rejected = [{ node: 'w0', reason: 'offline' }]
  const off = { offline: ['w0'], rejected, eligible: ['w0'] }
  assert.equal(nodesOfflineRefusal(job, off, 1_000, 5_000), null)
  assert.equal(nodesOfflineRefusal(job, off, 5_999, 5_000), null)
  assert.equal(
    nodesOfflineRefusal(job, { offline: null, rejected, eligible: ['w0'] }, 6_000, 5_000),
    null,
    'a busy wait resets',
  )
  assert.equal(job.offlineSince, undefined)
  assert.equal(nodesOfflineRefusal(job, off, 7_000, 5_000), null)
  const r = nodesOfflineRefusal(job, off, 12_000, 5_000)
  assert.equal(r?.reason, POOL_NODES_OFFLINE)
  assert.match(
    r?.line ?? '',
    /^\[run-batch\] POOL_NODES_OFFLINE nodes=w0 job=j kind=bench-scan waited_sec=5 deadline_sec=5$/,
  )
  assert.equal(poolNodesOfflineDeadlineMs({}), POOL_NODES_OFFLINE_DEADLINE_MS)
  assert.equal(poolNodesOfflineDeadlineMs({ [POOL_NODES_OFFLINE_DEADLINE_ENV]: '1500' }), 1500)
  assert.equal(
    poolNodesOfflineDeadlineMs({ [POOL_NODES_OFFLINE_DEADLINE_ENV]: 'soon' }),
    POOL_NODES_OFFLINE_DEADLINE_MS,
  )
})

const NODE = 'headless-a'
const GB_KB = 1024 * 1024
/** `load1 load5 nproc memTotalKb memAvailKb hasClaude hasDocker hasKvm heavy diskKb containers rssKb standing`. */
const probe = (containers: number) =>
  `1 1 16 ${64 * GB_KB} ${48 * GB_KB} 1 1 0 0 ${500 * GB_KB} ${containers} 0 0`

/** One headless node whose ssh probe answers `blocked` (`offline` = ssh exits 255) until `<dir>/recovered` exists. */
function batchFixture(blocked: 'offline' | 'saturated') {
  const dir = tempDir('rb')
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  const ssh = join(bin, 'ssh')
  const before = blocked === 'offline' ? 'exit 255' : `echo "${probe(30)}"`
  writeFileSync(
    ssh,
    `#!/bin/sh\nif [ -f "${dir}/recovered" ]; then echo "${probe(0)}"; else ${before}; fi\n`,
  )
  chmodSync(ssh, 0o755)
  writeFileSync(
    join(dir, 'pool-leases.json'),
    JSON.stringify({ version: 2, leases: [], lastPlacedAt: {} }),
  )
  const env: Record<string, string> = {}
  for (const [k, v] of Object.entries(process.env))
    if (v !== undefined && !k.startsWith('NODE_TEST')) env[k] = v
  const mark = join(dir, 'started')
  Object.assign(env, {
    PATH: `${bin}:${process.env.PATH ?? ''}`,
    KOVO_SSH_BIN: ssh,
    KOVO_STATE_DIR: dir,
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    KOVO_POOL_EVENTS_PATH: join(dir, 'pool-events.jsonl'),
    KOVO_COMPUTE_POOL: JSON.stringify([{ name: NODE, host: NODE }]),
    KOVO_POOL_OFF: '',
    MARK: mark,
    [POOL_NODES_OFFLINE_DEADLINE_ENV]: '1500',
  })
  const jobs = join(dir, 'jobs.json')
  writeFileSync(
    jobs,
    JSON.stringify([
      { name: 'scan-job', kind: 'bench-scan', cmd: 'false', remoteCmd: ': > "$MARK"' },
    ]),
  )
  const args = [
    '--pool',
    'auto',
    '--pool-poll-sec',
    '1',
    '--jobs-file',
    jobs,
    '--log-dir',
    join(dir, 'logs'),
  ]
  return { dir, env, mark, args }
}

function spawnBatch(t: TestContext, f: ReturnType<typeof batchFixture>) {
  const { child } = spawnDisposable(t, process.execPath, [RUN_BATCH, ...f.args], {
    cwd: f.dir,
    env: f.env,
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  const killer = setTimeout(() => child.kill('SIGKILL'), 15_000)
  const run = { code: null as number | null, out: '' }
  const watchers: Array<{ re: RegExp; resolve: () => void }> = []
  const onData = (c: Buffer) => {
    run.out += c
    for (const w of [...watchers]) if (w.re.test(run.out)) w.resolve()
  }
  child.stderr?.on('data', onData)
  child.stdout?.on('data', onData)
  const waitFor = (re: RegExp) =>
    re.test(run.out) ? Promise.resolve() : new Promise<void>(r => watchers.push({ re, resolve: r }))
  const done = new Promise<void>(r =>
    child.on('close', code => {
      clearTimeout(killer)
      run.code = code
      for (const w of watchers) w.resolve()
      r()
    }),
  )
  return { run, waitFor, done }
}

describe(
  'G2 run-batch offline deadline (real process, ssh-shim probes)',
  { concurrency: true },
  () => {
    it('every eligible node offline past the deadline: POOL_NODES_OFFLINE nodes=<node>, exit 69, job never ran', async t => {
      const f = batchFixture('offline')
      const { run, done } = spawnBatch(t, f)
      await done
      assert.equal(run.code, 69, run.out)
      assert.match(
        run.out,
        new RegExp(
          `POOL_NODES_OFFLINE nodes=${NODE} job=scan-job kind=bench-scan waited_sec=\\d+ deadline_sec=2`,
        ),
      )
      assert.match(
        run.out,
        new RegExp(
          `POOL_REFUSED job=scan-job kind=bench-scan reason=POOL_NODES_OFFLINE nodes=${NODE}:offline`,
        ),
      )
      assert.match(
        run.out,
        /POOL_WAIT reason=nodes_unavailable/,
        'it waited first: offline is transient until the deadline',
      )
      assert.equal(existsSync(f.mark), false)
    })

    it('clean twin: a busy node (containers_saturated) keeps waiting past the deadline, then runs the job', async t => {
      const f = batchFixture('saturated')
      const { run, waitFor, done } = spawnBatch(t, f)
      await waitFor(/POOL_REPROBE job=scan-job probes=2 /)
      assert.doesNotMatch(run.out, /POOL_NODES_OFFLINE/)
      assert.equal(run.code, null, 'still alive and re-probing')
      writeFileSync(join(f.dir, 'recovered'), '')
      await done
      assert.equal(run.code, 0, run.out)
      assert.ok(existsSync(f.mark), 'the job ran once the node cleared')
    })
  },
)

// ── G3: agy live probe, immediate refresh, node_lost re-placement ──

function record(node: string, o: Partial<AgyNodeRecord> = {}): AgyNodeRecord {
  return {
    node,
    online: true,
    agyVersion: '1.0.0',
    signedIn: true,
    account: `acct-${node}`,
    accountMasked: null,
    geminiRemainingPct: 50,
    updatedAt: new Date().toISOString(),
    ...o,
  }
}

function remotePlacement(nodes: string[], pinned = false): AgyPlacement {
  return {
    kind: 'remote',
    code: pinned ? AGY_PINNED_REMOTE : AGY_REMOTE,
    key: 'stream-a',
    pinned,
    movedFrom: null,
    candidates: nodes.map((node, spendRank) => ({ node, account: `acct-${node}`, spendRank })),
    quotaPct: 50,
    reason: 'test',
  }
}

function harness(liveRoom: Record<string, number>) {
  const events: string[] = []
  const pins: AgySessionPin[] = []
  const store: AgyNodeStore = {
    nodes: () => Object.keys(liveRoom).map(n => record(n)),
    remotePoolNodes: () => Object.keys(liveRoom),
    localDisabled: () => false,
    quotaHistory: () => null,
    pin: () => null,
    pins: () => pins,
    writePin: pin => {
      events.push(`pin:${pin.node}`)
      pins.push(pin)
      return pin
    },
    removePin: () => false,
  }
  const lines: string[] = []
  const opts = {
    store,
    headroom: async (names: readonly string[]) => {
      events.push(`probe:${names.join(',')}`)
      return new Map(names.filter(n => n in liveRoom).map(n => [n, liveRoom[n]!]))
    },
    refreshOffline: async (nodes: readonly string[]) => {
      events.push(`refresh:${nodes.join(',')}`)
    },
    say: (l: string) => lines.push(l),
    registry: () => Object.keys(liveRoom).map(name => ({ name })),
  }
  return { events, pins, lines, opts }
}

test('G3 startAgySession: live probe before writePin; an offline candidate refreshes at once, and only the node that takes the job is pinned', async () => {
  // w0 sorts first by name and the cached registry says online, but the live probe finds it down.
  const h = harness({ w0: -1, w1: 0.2 })
  const s = await startAgySession(
    { stream: 'stream-a', placement: { agy: remotePlacement(['w0', 'w1']) } },
    h.opts,
  )
  assert.deepEqual(h.events, ['probe:w0,w1', 'refresh:w0'], 'no pin before a node takes the job')
  assert.ok(s.kind === 'remote')
  s.take('w1')
  assert.deepEqual(h.events, ['probe:w0,w1', 'refresh:w0', 'pin:w1'])
  assert.ok(
    h.lines.some(l =>
      /AGY_NODE_OFFLINE job=stream-a nodes=w0 pinned=false refresh=immediate/.test(l),
    ),
  )
})

test('G3 startAgySession clean twin: every candidate live -> no refresh, all of them wait for the job in spend order', async () => {
  const h = harness({ w0: 0.1, w1: 0.6 })
  const s = await startAgySession(
    { stream: 'stream-a', placement: { agy: remotePlacement(['w0', 'w1']) } },
    h.opts,
  )
  assert.ok(s.kind === 'remote')
  assert.deepEqual(s.nodes, [
    { name: 'w0', spendRank: 0 },
    { name: 'w1', spendRank: 1 },
  ])
  s.take('w1')
  assert.deepEqual(h.events, ['probe:w0,w1', 'pin:w1'])
})

test('G3 startAgySession: every candidate offline -> AGY_NODES_OFFLINE (infra), registry refreshed, no pin', async () => {
  const h = harness({ w0: -1 })
  const job = { stream: 'stream-a', placement: { agy: remotePlacement(['w0', 'w1']) } }
  await assert.rejects(startAgySession(job, h.opts), (e: Error) => {
    assert.ok(e instanceof AgyNodesOfflineError)
    assert.match(e.message, new RegExp(`^${AGY_NODES_OFFLINE}: stream-a: .*\\(w0,w1\\)`))
    return true
  })
  assert.deepEqual(h.events, ['probe:w0,w1', 'refresh:w0,w1'])
  assert.equal(h.pins.length, 0)
})

test('G3 startAgySession: a pinned node found offline fails at once (AGY_PINNED_NODE_UNAVAILABLE), never waits', async () => {
  const h = harness({ w0: -1 })
  const job = { stream: 'stream-a', placement: { agy: remotePlacement(['w0'], true) } }
  await assert.rejects(startAgySession(job, h.opts), (e: Error) => {
    assert.ok(!(e instanceof AgyNodesOfflineError), 'a pinned session is never re-placed silently')
    assert.match(
      e.message,
      new RegExp(`^${AGY_PINNED_NODE_UNAVAILABLE}: stream-a: .*node=w0 is offline`),
    )
    return true
  })
  assert.deepEqual(h.events, ['probe:w0', 'refresh:w0'])
})

test('G3 startAgyBatch: an offline placement is `nodes-offline` and immediately refreshes a FRESH registry', async () => {
  const dir = tempDir('agy')
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  const ssh = join(bin, 'ssh')
  writeFileSync(ssh, '#!/bin/sh\nexit 255\n') // the node is down
  chmodSync(ssh, 0o755)
  const path = join(dir, AGY_NODES_FILE)
  const at = new Date().toISOString() // fresh: the stale trigger would never re-probe it
  writeFileSync(path, JSON.stringify({ updatedAt: at, nodes: [record('w0', { updatedAt: at })] }))
  const env = {
    ...process.env,
    KOVO_STATE_DIR: dir,
    KOVO_SSH_BIN: ssh,
    KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'w0', host: 'w0' }]),
  }
  const lines: string[] = []
  const r = await startAgyBatch(
    [{ stream: 'stream-a', placement: { agy: remotePlacement(['w0']) } }],
    {
      env,
      say: l => lines.push(l),
      poolNodes: undefined,
      registry: () => [{ name: 'w0' }],
      probePool: async nodes => ({ nodes: nodes.map(n => ({ name: n.name, online: false })) }),
      computeHeadroom: () => ({ freeCpuRatio: 1, freeRamRatio: 1 }),
    },
  )
  assert.equal(r.ok, false)
  assert.equal(r.ok === false && r.kind, 'nodes-offline')
  const doc = JSON.parse(readFileSync(path, 'utf8')) as { nodes: AgyNodeRecord[] }
  assert.equal(
    doc.nodes.find(n => n.node === 'w0')?.online,
    false,
    'the registry now reads the node offline',
  )
  assert.ok(
    lines.some(l =>
      /AGY_REGISTRY_AUTO_REFRESH status=refreshed trigger=offline .* offline_nodes=w0/.test(l),
    ),
    lines.join('\n'),
  )
  assert.ok(
    !existsSync(join(dir, 'agy-session-pins', 'stream-a.json')),
    'no pin to an offline node',
  )
})

test('G3 autoRefreshStaleAgyNodes: the offline trigger skips the staleness check and the cooldown; stale keeps both', async () => {
  const dir = tempDir('agy-refresh')
  const at = new Date().toISOString()
  writeFileSync(join(dir, AGY_NODES_FILE), JSON.stringify({ updatedAt: at, nodes: [record('w0')] }))
  writeFileSync(join(dir, 'agy-nodes.refresh-attempt.json'), JSON.stringify({ attemptedAt: at })) // cooling down
  const env = {
    KOVO_STATE_DIR: dir,
    KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'w0', host: 'w0' }]),
  }
  const execCmd = async () => ({ code: 255, stdout: '', stderr: 'ssh: connect timed out' })
  const base = { env, now: () => new Date(), execCmd, timeoutMs: 5_000 }
  assert.equal((await autoRefreshStaleAgyNodes({ ...base, trigger: 'stale' })).status, 'fresh')
  const o = await autoRefreshStaleAgyNodes({ ...base, trigger: 'offline' })
  assert.equal(o.status, 'refreshed')
  const doc = JSON.parse(readFileSync(join(dir, AGY_NODES_FILE), 'utf8')) as {
    nodes: AgyNodeRecord[]
  }
  assert.equal(doc.nodes[0]?.online, false)
})

type Row = { stream: string; exit: number; node: string | null; retried?: string }

test('G3 retryAgyNodeLost: a remote agy row lost to its node (exit 75) refreshes, then re-places once with move-session', async () => {
  const calls: string[] = []
  const rows: Row[] = [
    { stream: 'agy-remote', exit: INFRA_FAULT_EXIT, node: 'w0' },
    { stream: 'agy-failed', exit: 1, node: 'w0' }, // a plain job failure: never retried
    { stream: 'agy-local', exit: INFRA_FAULT_EXIT, node: 'local' }, // not a remote agy placement
    { stream: 'claude', exit: INFRA_FAULT_EXIT, node: 'w2' }, // no agy placement (run-batch owns its retry)
  ]
  const local: AgyPlacement = {
    kind: 'local',
    code: 'AGY_LOCAL_ONLY',
    key: 'agy-local',
    pinned: false,
    movedFrom: null,
    reason: 'x',
  }
  const planJobs = [
    { stream: 'agy-remote', placement: { agy: remotePlacement(['w0']) } },
    { stream: 'agy-failed', placement: { agy: remotePlacement(['w0']) } },
    { stream: 'agy-local', placement: { agy: local } },
    { stream: 'claude', placement: {} },
  ]
  const opts = { jobs: rows.map(r => ({ stream: r.stream })), pool: 'auto' }
  const lines: string[] = []
  const r = await retryAgyNodeLost(rows, planJobs, opts, {
    rerun: async o => {
      calls.push(
        `rerun:${o.jobs.map(j => j.stream).join(',')}:move=${o.agyMoveSession}:pool=${o.pool}`,
      )
      return { kind: 'row', row: { stream: 'agy-remote', exit: 0, node: 'w1' } }
    },
    refreshOffline: async nodes => {
      calls.push(`refresh:${nodes.join(',')}`)
    },
    say: l => lines.push(l),
  })
  assert.deepEqual(calls, ['refresh:w0', 'rerun:agy-remote:move=true:pool=auto'])
  assert.equal(r.changed, true)
  assert.deepEqual(r.rows[0], {
    stream: 'agy-remote',
    exit: 0,
    node: 'w1',
    retried: 'agy-node-lost',
  })
  assert.deepEqual(r.rows.slice(1), rows.slice(1))
  assert.ok(
    lines.some(l => l.includes(`${AGY_NODE_LOST_RETRY} job=agy-remote from_node=w0 exit=75 (1/1)`)),
  )
  assert.ok(
    lines.some(l => l.includes(`${AGY_NODE_LOST_RETRY}_DONE job=agy-remote node=w1 exit=0`)),
  )
})

test('G3 retryAgyNodeLost: a refused re-plan keeps the infra row and says why', async () => {
  const rows: Row[] = [{ stream: 'agy-remote', exit: INFRA_FAULT_EXIT, node: null }]
  const lines: string[] = []
  const r = await retryAgyNodeLost(
    rows,
    [{ stream: 'agy-remote', placement: { agy: remotePlacement(['w0']) } }],
    { jobs: [{ stream: 'agy-remote' }] },
    {
      rerun: async () => ({ kind: 'refused', reason: 'AGY_LOCAL_DISABLED: parked' }),
      refreshOffline: async () =>
        assert.fail('no lost node to refresh: job start already refreshed'),
      say: l => lines.push(l),
    },
  )
  assert.equal(r.changed, false)
  assert.deepEqual(r.rows, rows)
  assert.ok(
    lines.some(l =>
      l.includes('AGY_NODE_LOST_RETRY_SKIPPED job=agy-remote reason="AGY_LOCAL_DISABLED: parked"'),
    ),
  )
})

// ── G4: codex_nodes_offline vs codex_nodes_saturated ──

test('G4 spillLine: offline own nodes report codex_nodes_offline, busy ones codex_nodes_saturated', () => {
  const spill = {
    afterMs: 60_000,
    cmd: 'x',
    kind: 'coding-worker',
    nodes: ['w1'],
    from: 'gpt-6',
    to: 'opus-medium',
  }
  const offline = spillLine(
    { name: 'j' },
    spill,
    61_000,
    'w1',
    offlineEligibleNodes(wait([{ node: 'w0', reason: 'offline' }])),
  )
  assert.match(
    offline,
    new RegExp(`node=w1 waited_sec=61 reason=${CODEX_NODES_OFFLINE} offline=w0$`),
  )
  assert.doesNotMatch(offline, new RegExp(CODEX_NODES_SATURATED))
  const busy = spillLine(
    { name: 'j' },
    spill,
    61_000,
    'w1',
    offlineEligibleNodes({ action: 'wait', reason: 'pool_saturated', rejected: [] }),
  )
  assert.match(busy, new RegExp(`reason=${CODEX_NODES_SATURATED}$`))
})
