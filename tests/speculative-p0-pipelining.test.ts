/**
 * Speculative P0 pipelining (scripts/lib/merge-train-speculative.mts `CriticalWaveDecision`): back-to-back queued
 * critical (P0) tickets gate speculatively on `main + Ticket #1` while Ticket #1 gates, whatever the expected-value
 * rule would say about the critical lane's first-try pass rate.
 *   - Ticket #2 gates on exactly C_1 (= main + #1) and records that base; when #1 lands on exactly C_1, #2's pass reuses
 *     the speculative verdict (zero re-gate) and still runs its own merge-batch pass (R3-05 kernel review, MAIN_RED);
 *   - a red #1, an unexpected main SHA, or a main-red lock discards #2's speculation, releases its claim uncharged,
 *     and the next rolling cycle re-gates #2 on the actual main;
 *   - an expected-value halt for a normal ticket keeps polling, so a P0 arriving later in the same head gate stacks;
 *   - a raced claim that also took a non-critical ticket rides the wave only when expected value allows it.
 * Hermetic: an in-memory queue / gates for the unit cases, and one real `merge-queue-daemon.mjs --once --queued-only`
 * over a temp repo + queue file + shell gate command. No network, no SSH, no worker-gate.
 */
import { DEFAULT_SHARD_REQUEST } from '../scripts/lib/merge-batch-shard-request.mts'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  runSpeculativeBatches,
  type GateRequest,
  type GateResult,
  type QueueClaim,
  type SpeculativeIo,
} from '../scripts/lib/merge-train-speculative.mts'
import type { PassRate, PassRateLane } from '../scripts/lib/merge-train-batch-size.mts'
import { spawnDisposable } from './helpers/disposable.ts'

const SCRIPTS = fileURLToPath(new URL('../scripts/', import.meta.url))
const q = await import(pathToFileURL(join(SCRIPTS, 'lib/merge-train-queue.mjs')).href)

const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})
const tmp = (prefix: string) => {
  const d = mkdtempSync(join(tmpdir(), prefix))
  roots.push(d)
  return d
}

async function waitFor(what: string, ok: () => boolean, logs: () => string, ms = 4000) {
  const end = Date.now() + ms
  while (!ok()) {
    if (Date.now() > end) throw new Error(`timed out waiting for ${what}\n${logs()}`)
    await new Promise(r => setTimeout(r, 5))
  }
}

interface Ticket extends QueueClaim {
  readonly priority: string
}
const ticket = (branch: string, priority = 'critical'): Ticket => ({
  branch: `agents/${branch}`,
  sha: Buffer.from(branch).toString('hex').padEnd(40, '0').slice(0, 40),
  priority,
})

interface GateCall {
  readonly kind: 'pass' | 'speculative'
  readonly base: string
  readonly tip: string
  readonly branches: readonly string[]
}
interface PassCall {
  readonly opts: Record<string, unknown>
  readonly reusedTip: string | null
}

/**
 * In-memory train. Each merge-batch pass builds its tip on the current main and gates it through `wrapGate(inner)`;
 * `passGates[i]` (default: pass) decides pass i's own gate. A tip's tree is `<base>:<branches>`, so a speculative
 * verdict is reusable exactly when the pass gates the same branches on the speculation's base. `claimMixed` makes the
 * queue claim every ready ticket even beside a critical one (a raced claim); by default a ready critical ticket is
 * claimed alone with its critical peers (P0-only batches, merge-train-priority.mts).
 */
function harness(o: {
  readonly passGates?: readonly ((req: GateRequest) => Promise<GateResult>)[]
  readonly rates?: Partial<Record<PassRateLane, number>>
  readonly afterPass?: (i: number) => void
  readonly claimMixed?: boolean
}) {
  const queue: Ticket[] = []
  const lines: string[] = []
  const gates: GateCall[] = []
  const passes: PassCall[] = []
  const trees = new Map<string, string>()
  const state = { main: 'f'.repeat(40) }
  const redLockPath = join(tmp('kovo-p0-spec-red-'), 'main-red.lock')
  let n = 0
  const build = (base: string, branches: readonly string[]) => {
    const tip = (++n).toString(16).padStart(40, '0')
    trees.set(tip, `${base}:${branches.join(',')}`)
    return tip
  }
  const take = (pick: (t: Ticket) => boolean, max = Infinity) => {
    const out = queue.filter(pick).slice(0, max)
    for (const c of out) queue.splice(queue.indexOf(c), 1)
    return out
  }
  const io: SpeculativeIo = {
    runMergeBatch: async (opts, deps) => {
      const i = passes.length
      const branches = opts.branches as string[]
      const pass: { opts: Record<string, unknown>; reusedTip: string | null } = {
        opts,
        reusedTip: null,
      }
      passes.push(pass)
      const own = o.passGates?.[i] ?? (async (): Promise<GateResult> => ({ ok: true }))
      const inner = async (req: GateRequest) => {
        gates.push({ kind: 'pass', base: req.baseSha, tip: req.tipSha, branches: req.branches })
        return own(req)
      }
      const wrap = deps.wrapGate as (g: typeof inner) => typeof inner
      const tip = build(state.main, branches)
      const req = {
        baseSha: state.main,
        tipSha: tip,
        label: 'pass',
        hint: 'any',
        branches,
        priorityLane: 'landing' as const,
        shardRequest: DEFAULT_SHARD_REQUEST,
      }
      const r = await wrap(inner)(req)
      pass.reusedTip = r.gatedTip ?? null
      const ok = !!r.ok && !r.unavailable
      if (ok) state.main = r.gatedTip ?? tip
      o.afterPass?.(i)
      const results = branches.map(branch => ({ branch, status: ok ? 'MERGED' : 'GATE_FAILED' }))
      return {
        base: 'main',
        baseSha: state.main,
        gateCalls: 1,
        landings: ok ? 1 : 0,
        elapsedMs: 1,
        results,
        merged: ok ? branches : [],
        failed: ok ? [] : branches,
      }
    },
    gate: async req => {
      gates.push({
        kind: 'speculative',
        base: req.baseSha,
        tip: req.tipSha,
        branches: req.branches,
      })
      return { ok: true }
    },
    buildTip: (_repo, base, branches) => ({
      tip: build(
        base,
        branches.map(b => b.name),
      ),
      included: branches,
    }),
    revParse: () => state.main,
    treeOf: (_repo, sha) => trees.get(sha) ?? `unknown-${sha}`,
    queue: {
      dequeueReadyBatch: qo => {
        if (qo.criticalOnly) return take(t => t.priority === 'critical', qo.max)
        const p0 = !o.claimMixed && queue.some(t => t.priority === 'critical')
        return take(t => !p0 || t.priority === 'critical')
      },
      claimableCount: () => queue.length,
      criticalClaimable: () => queue.some(t => t.priority === 'critical'),
      passRate: (lane): PassRate => {
        const p = o.rates?.[lane] ?? null
        return { lane, p, samples: p === null ? 0 : 10 }
      },
      releaseClaims: claims => queue.push(...(claims as Ticket[])),
      applyBatchResults: (claims, results) => ({
        landed: results.filter(r => r.status === 'MERGED').map(r => r.branch),
        requeued: [],
        failed: results.filter(r => r.status !== 'MERGED').map(r => r.branch),
        stale: [],
      }),
    },
    redLockPath,
    recordCriticalLane: () => {},
    pollMs: 5,
    log: line => lines.push(line),
  }
  const run = () =>
    runSpeculativeBatches({ repo: '/nonexistent', base: 'main', kernelReview: true }, {}, {}, io)
  const logs = () => lines.join('\n')
  const has = (re: RegExp) => lines.some(l => re.test(l))
  return { queue, lines, logs, has, gates, passes, state, redLockPath, run }
}

/** A head gate the test releases with `verdict`; `entered` resolves once the head pass is inside it. */
function heldGate() {
  let release!: (r: GateResult) => void
  let started!: () => void
  const verdict = new Promise<GateResult>(r => (release = r))
  const entered = new Promise<void>(r => (started = r))
  const gate = async () => {
    started()
    return verdict
  }
  return { gate, release, entered }
}

const RED_CRITICAL = { critical: 0.2 } // expected value alone: 0.2 * 1 <= 0.8 * 1 halts

test('a queued P0 gates on main + Ticket #1 while #1 gates, then promotes with zero re-gate', async () => {
  const head = heldGate()
  const h = harness({ passGates: [head.gate], rates: RED_CRITICAL })
  const main0 = h.state.main
  h.queue.push(ticket('p0-1'))
  const run = h.run()
  await head.entered
  const c1 = h.gates[0].tip // the head's candidate: main + Ticket #1
  h.queue.push(ticket('p0-2'))
  await waitFor('speculative P0 gate', () => h.gates.length === 2, h.logs)
  assert.deepEqual(h.gates[1], {
    kind: 'speculative',
    base: c1,
    tip: h.gates[1].tip,
    branches: ['agents/p0-2'],
  })
  assert.notEqual(c1, main0)
  assert.ok(
    h.has(new RegExp(`^SPECULATIVE_CRITICAL_WAVE gate=2 on=${c1} branches=agents/p0-2$`)),
    h.logs(),
  )
  assert.ok(h.has(new RegExp(`^SPECULATIVE gate=2 on=${c1} tip=${h.gates[1].tip} `)), h.logs())
  assert.ok(!h.has(/SPECULATIVE_HALT/), 'a P0 wave never consults expected value')

  head.release({ ok: true })
  const s = await run
  assert.deepEqual(s?.merged, ['agents/p0-1', 'agents/p0-2'])
  assert.equal(
    h.gates.length,
    2,
    'Ticket #2 never re-gates: its pass reuses the speculative verdict',
  )
  assert.ok(
    h.has(new RegExp(`^SPECULATIVE_REUSE gate=2 on=${c1} ok=true tip=${h.gates[1].tip}$`)),
    h.logs(),
  )
  assert.equal(h.passes[1].reusedTip, h.gates[1].tip, 'lands the exact gated commit')
  assert.equal(h.state.main, h.gates[1].tip)
  // The reused verdict still runs Ticket #2's own merge-batch pass (R3-05 kernel review, MAIN_RED, CAS landing).
  assert.equal(h.passes.length, 2)
  assert.equal(h.passes[1].opts.kernelReview, true)
  assert.deepEqual(h.passes[1].opts.pins, { 'agents/p0-2': ticket('p0-2').sha })
  assert.ok(!h.has(/SPECULATIVE_DISCARD/), h.logs())
})

test('a red Ticket #1 discards the speculative P0, releases it, and the same cycle re-gates it on main', async () => {
  const head = heldGate()
  const h = harness({ passGates: [head.gate], rates: RED_CRITICAL })
  const main0 = h.state.main
  h.queue.push(ticket('p0-1'))
  const run = h.run()
  await head.entered
  const c1 = h.gates[0].tip
  h.queue.push(ticket('p0-2'))
  await waitFor('speculative P0 gate', () => h.gates.length === 2, h.logs)
  head.release({ ok: false })
  const s = await run
  assert.deepEqual(s?.failed, ['agents/p0-1'])
  assert.ok(
    h.has(
      new RegExp(
        `^SPECULATIVE_DISCARD reason=head_not_landed gate=2 on=${c1} branches=agents/p0-2$`,
      ),
    ),
    h.logs(),
  )
  // Released uncharged, then the pipeline stays open: Ticket #2 is the next head of the SAME cycle on the actual main.
  assert.ok(
    h.has(new RegExp(`^PIPELINE_CONTINUE gate=2 on=${main0} branches=agents/p0-2$`)),
    h.logs(),
  )
  assert.deepEqual(s?.merged, ['agents/p0-2'])
  assert.deepEqual(h.queue, [])
  const regate = h.gates[2]
  assert.deepEqual([regate.kind, regate.base, regate.branches], ['pass', main0, ['agents/p0-2']])
  assert.notEqual(regate.base, c1)
  assert.equal(h.passes[1].reusedTip, null, 'a fresh gate, never the discarded verdict')
})

test('main moving to an unexpected SHA discards the speculation; the same cycle re-gates on that SHA', async () => {
  const head = heldGate()
  const foreign = 'e'.repeat(40)
  const h = harness({
    passGates: [head.gate],
    rates: RED_CRITICAL,
    afterPass: i => {
      if (i === 0) h.state.main = foreign // another writer advanced main past C_1
    },
  })
  h.queue.push(ticket('p0-1'))
  const run = h.run()
  await head.entered
  h.queue.push(ticket('p0-2'))
  await waitFor('speculative P0 gate', () => h.gates.length === 2, h.logs)
  head.release({ ok: true })
  const s = await run
  assert.ok(
    h.has(/^SPECULATIVE_DISCARD reason=base_mismatch:main=eeeeeeeeeeee gate=2 on=[0-9a-f]{40} /),
    h.logs(),
  )
  assert.ok(!h.has(/SPECULATIVE_REUSE/), h.logs())
  assert.deepEqual(s?.merged, ['agents/p0-1', 'agents/p0-2'])
  assert.deepEqual([h.gates[2].kind, h.gates[2].base], ['pass', foreign])
})

test('a main-red lock after Ticket #1 discards the speculative P0 (no promotion onto a red main)', async () => {
  const head = heldGate()
  const h = harness({ passGates: [head.gate], rates: RED_CRITICAL })
  h.queue.push(ticket('p0-1'))
  const run = h.run()
  await head.entered
  h.queue.push(ticket('p0-2'))
  await waitFor('speculative P0 gate', () => h.gates.length === 2, h.logs)
  writeFileSync(h.redLockPath, '')
  head.release({ ok: true })
  const s = await run
  assert.deepEqual(s?.merged, ['agents/p0-1'])
  assert.ok(h.has(/^SPECULATIVE_DISCARD reason=main_red_lock gate=2 /), h.logs())
  assert.equal(h.passes.length, 1)
  assert.deepEqual(
    h.queue.map(t => t.branch),
    ['agents/p0-2'],
  )
})

test('an expected-value halt keeps polling: a P0 arriving later in the head gate still stacks', async () => {
  const head = heldGate()
  const h = harness({ passGates: [head.gate], rates: RED_CRITICAL })
  h.queue.push(ticket('p0-1'))
  const run = h.run()
  await head.entered
  h.queue.push(ticket('n1', 'normal'))
  await waitFor('halt', () => h.has(/^SPECULATIVE_HALT /), h.logs)
  await new Promise(r => setTimeout(r, 40)) // several more polls on the same halted head
  assert.equal(h.lines.filter(l => l.startsWith('SPECULATIVE_HALT')).length, 1, 'logged once')
  assert.equal(h.gates.length, 1, 'the normal ticket never gates speculatively')
  h.queue.push(ticket('p0-2'))
  await waitFor('speculative P0 gate', () => h.gates.length === 2, h.logs)
  assert.deepEqual(h.gates[1].branches, ['agents/p0-2'])
  head.release({ ok: true })
  const s = await run
  // The halted normal ticket never gated speculatively: it gates as a later head (of the same cycle).
  assert.deepEqual(s?.merged, ['agents/p0-1', 'agents/p0-2', 'agents/n1'])
  assert.deepEqual(
    h.gates.filter(g => g.kind === 'speculative').map(g => g.branches),
    [['agents/p0-2']],
  )
  assert.deepEqual(h.queue, [])
})

test('normal tickets ride a raced P0 claim only when expected value allows it', async () => {
  const head = heldGate()
  const h = harness({ passGates: [head.gate], rates: RED_CRITICAL, claimMixed: true })
  h.queue.push(ticket('p0-1'))
  const run = h.run()
  await head.entered
  h.queue.push(ticket('p0-2'), ticket('n1', 'normal'))
  await waitFor('raced discard', () => h.has(/^SPECULATIVE_DISCARD /), h.logs)
  head.release({ ok: true })
  const s = await run
  assert.ok(
    h.has(/^SPECULATIVE_DISCARD reason=critical_wave_raced:agents\/n1 gate=2 on=[0-9a-f]{40} /),
    h.logs(),
  )
  const spec = h.gates.filter(g => g.kind === 'speculative')
  assert.equal(spec.length, 0, 'no speculative gate for the mixed claim')
  // Released, then claimed together as the next head of the same cycle (never re-claimed into the speculation).
  assert.deepEqual(s?.merged, ['agents/p0-1', 'agents/p0-2', 'agents/n1'])
  assert.deepEqual(h.queue, [])

  // A green critical lane: expected value allows the normal ticket to ride the same wave.
  const green = heldGate()
  const g = harness({ passGates: [green.gate], rates: { critical: 0.9 }, claimMixed: true })
  g.queue.push(ticket('p0-1'))
  const gRun = g.run()
  await green.entered
  g.queue.push(ticket('p0-2'), ticket('n1', 'normal'))
  await waitFor('speculative gate', () => g.gates.length === 2, g.logs)
  assert.deepEqual(g.gates[1].branches, ['agents/p0-2', 'agents/n1'])
  green.release({ ok: true })
  assert.deepEqual((await gRun)?.merged, ['agents/p0-1', 'agents/p0-2', 'agents/n1'])
})

// ------------------------------------------------------------------------------------------------
// Real process: merge-queue-daemon.mjs -> merge-batch.mjs -> the speculative train over a real queue file
// ------------------------------------------------------------------------------------------------

test('merge-queue-daemon: a P0 wave pipelines despite a red critical pass rate and lands with zero re-gate', async (t: TestContext) => {
  const root = tmp('kovo-p0-spec-e2e-')
  const repo = join(root, 'repo')
  const state = join(root, 'state')
  const trace = join(root, 'gates')
  const releaseFile = join(root, 'release-head')
  mkdirSync(repo)
  const env: Record<string, string | undefined> = {
    ...process.env,
    GIT_AUTHOR_NAME: 'p0-spec-test',
    GIT_AUTHOR_EMAIL: 'p0-spec@test.local',
    GIT_COMMITTER_NAME: 'p0-spec-test',
    GIT_COMMITTER_EMAIL: 'p0-spec@test.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_TMPDIR: join(root, 'tmp'),
    KOVO_POOL_LEASES_PATH: join(root, 'pool-leases.json'),
    KOVO_POOL_OFF: '1',
    KOVO_GATE_CACHE_BYPASS: '1',
    KOVO_MERGE_NO_PUSH: '1',
    KOVO_MERGE_AUTO_SYNC_FARM: '0',
    KOVO_MERGE_LOCK_DIR: join(state, 'merge.lock'),
    KOVO_MERGE_REMOTE_GATE: 'local',
    KOVO_NO_OPUS_REVIEW: '1',
    // The first (head) gate blocks until the test releases it; every later gate passes at once.
    KOVO_MERGE_BATCH_GATE_CMD: [
      `if [ ! -e "${trace}" ]; then echo head > "${trace}";`,
      `while [ ! -e "${releaseFile}" ]; do sleep 0.05; done;`,
      `else echo spec >> "${trace}"; fi`,
    ].join(' '),
  }
  delete env.KOVO_MERGE_COALESCE_MS
  const git = (args: string[], input?: string) => {
    const r = spawnSync('git', args, { cwd: repo, env, input, encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout.trim()
  }
  git(['init', '-q', '-b', 'main'])
  mkdirSync(join(repo, 'scripts'))
  writeFileSync(
    join(repo, 'scripts/kernel-manifest.json'),
    JSON.stringify({ version: 1, files: ['src/k.ts'] }),
  )
  git(['add', '-A'])
  const base = git(['commit-tree', git(['write-tree']), '-m', 'base'])
  git(['update-ref', 'refs/heads/main', base])
  const branch = (name: string) => {
    git(['read-tree', base])
    const blob = git(
      ['hash-object', '-w', '--stdin'],
      `export const ${name.replace('-', '_')} = 1\n`,
    )
    git(['update-index', '--add', '--cacheinfo', `100644,${blob},src/waves/${name}.ts`])
    const sha = git(['commit-tree', git(['write-tree']), '-p', base, '-m', name])
    git(['update-ref', `refs/heads/agents/${name}`, sha])
    git(['read-tree', base])
    return sha
  }
  const shas = Object.fromEntries(['p0-1', 'p0-2'].map(n => [n, branch(n)]))
  const queueFile = join(state, 'merge-train-queue.json')
  const enqueue = (name: string) =>
    q.enqueueBranch(
      {
        branch: `agents/${name}`,
        sha: shas[name],
        priority: 'p0',
        criticalReason: 'merge-infra',
        skipPreflightReview: true,
      },
      { file: queueFile },
    )
  enqueue('p0-1')
  // Settled critical first-try verdicts in the rolling window: 1 pass, 2 gate failures -> p(critical) = 1/3, which
  // the expected-value rule alone would halt (1/3 * 1 <= 2/3 * 1).
  const now = new Date().toISOString()
  const settled = (b: string, st: string, status: string) => ({
    branch: b,
    sha: Buffer.from(b).toString('hex').padEnd(40, '0').slice(0, 40),
    state: st,
    status,
    priority: 'critical',
    attempts: 1,
    updatedAt: now,
    failure: null,
  })
  q.withQueue(queueFile, (queue: { entries: unknown[] }) => {
    queue.entries.push(
      settled('agents/old-pass', 'landed', 'MERGED'),
      settled('agents/old-red-1', 'failed', 'GATE_FAILED'),
      settled('agents/old-red-2', 'failed', 'GATE_FAILED'),
    )
    return true
  })

  const { child } = spawnDisposable(
    t,
    process.execPath,
    [join(SCRIPTS, 'merge-queue-daemon.mjs'), '--once', '--queued-only', '--json'],
    { cwd: repo, env, stdio: ['ignore', 'pipe', 'pipe'] },
  )
  const out = { stdout: '', stderr: '', code: undefined as number | null | undefined }
  child.stdout?.on('data', c => (out.stdout += c))
  child.stderr?.on('data', c => (out.stderr += c))
  const exited = new Promise<void>(r =>
    child.on('close', c => {
      out.code = c
      r()
    }),
  )
  const until = (what: string, ok: () => boolean) =>
    waitFor(
      what,
      () => ok() || out.code !== undefined,
      () => `${out.stdout}\n${out.stderr}`,
      8000,
    )

  await until('head gate', () => existsSync(trace))
  enqueue('p0-2')
  await until('speculative P0 gate', () => /^SPECULATIVE gate=2 /m.test(out.stderr))
  assert.equal(out.code, undefined, `daemon exited early\n${out.stdout}\n${out.stderr}`)
  writeFileSync(releaseFile, '')
  await exited
  assert.equal(out.code, 0, `${out.stdout}\n${out.stderr}`)
  const wave = /^SPECULATIVE_CRITICAL_WAVE gate=2 on=([0-9a-f]{40}) branches=agents\/p0-2$/m.exec(
    out.stderr,
  )
  assert.ok(wave, out.stderr)
  const c1 = wave[1]
  assert.notEqual(c1, base, 'Ticket #2 gates on main + Ticket #1, not on main')
  assert.match(
    out.stderr,
    new RegExp(`^SPECULATIVE gate=2 on=${c1} tip=[0-9a-f]{40} branches=agents/p0-2$`, 'm'),
  )
  assert.match(out.stderr, new RegExp(`^SPECULATIVE_REUSE gate=2 on=${c1} ok=true `, 'm'))
  assert.doesNotMatch(out.stderr, /SPECULATIVE_HALT|SPECULATIVE_DISCARD/)
  assert.equal(readFileSync(trace, 'utf8'), 'head\nspec\n', 'two gate runs for two P0 tickets')
  for (const n of Object.keys(shas)) {
    const landed = spawnSync('git', ['merge-base', '--is-ancestor', `agents/${n}`, 'main'], {
      cwd: repo,
    })
    assert.equal(landed.status, 0, `${n} landed\n${out.stderr}`)
  }
})
