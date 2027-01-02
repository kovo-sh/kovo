/**
 * SMART-TRIAGE (a + b): a red (non-MAIN_RED) merge batch asks a triage model who caused the failure BEFORE blame /
 * solo fan-out. A named culprit leaves the batch and the rest re-gates together ONCE; only a passing gate ever lands
 * anything. A red re-gate falls back to today's path (blame -> binary split; <= 2 members solo). The culprits then gate on their own:
 * waiting tickets may join the rest's re-gate (merge-batch-top-up.mts; train side: merge-batch-top-up.test.ts).
 * the model's claim never fails a ticket, only a red gate the member rode in does;
 * a lone culprit first gates on just the failed test files (`short` below; merge-batch-culprit-short-run.test.ts);
 * a malformed reply, a timeout / spawn error, or no culprit takes today's path on the original batch.
 * Hermetic: real temp git repos + real runMergeBatch; injected fake model + fake gate; the default reviewer model is
 * exercised for real through its `KOVO_OPUS_REVIEW_CMD` bash stub. No network, no real LLM.
 * runMergeBatch drives git via spawnSync, which blocks its process: the end-to-end cases run in a few child processes
 * side by side (this file again, `KOVO_TEST_TRIAGE_BATCH` naming the batch), one after another inside each, so a batch
 * pays the merge-batch import once. A worker thread per case measured slower than running them one by one.
 */
import { type TestContext, describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { setImmediate } from 'node:timers/promises'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { inspect } from 'node:util'
import {
  type TriageModel,
  type TriageReply,
  askTriage,
  formatSmartTriageLine,
  newFailureIn,
  parseTriageReply,
  planTriage,
  reviewerTriageModel,
  runSmartTriage,
} from '../scripts/lib/merge-batch-smart-triage.mts'
import { claimOpts, NO_TOP_UP, type TopUp } from '../scripts/lib/merge-batch-top-up.mts'
import {
  BATCH_DECISION_LEDGER_FILE,
  type BatchDecisionRow,
} from '../scripts/lib/merge-batch-decision-ledger.mts'
import type { ShardRequest } from '../scripts/lib/merge-batch-shard-request.mts'
import { gitScript } from './helpers/git-script.ts'
import { spawnFromSmallParent } from './helpers/spawn-from-small-parent.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const MERGE_BATCH = pathToFileURL(join(REPO_ROOT, 'scripts', 'merge-batch.mjs')).href

const BATCH_ENV = 'KOVO_TEST_TRIAGE_BATCH'
/** Child processes the end-to-end cases are dealt to in turn. */
const BATCHES = 2
/** The batch of end-to-end cases this process runs; undefined in the process that registers the tests. */
const CHILD_BATCH = process.env[BATCH_ENV]
/** Starts the line a child prints once a case and its cleanups are through: exit 0 alone is no pass. */
const CASE_RECORD = 'triage-case: '
type CaseRecord = { name: string; error: string | null }
/** A batch child registers no tests: it only runs its cases. */
const suite: (name: string, fn: () => void) => void =
  CHILD_BATCH === undefined ? (name, fn) => void describe(name, fn) : () => {}

interface CaseContext {
  after(cleanup: () => void): void
}
type CaseFn = (t: CaseContext) => Promise<void>
/** Every end-to-end case in registration order, the same in parent and child: case `i` is in batch `i % BATCHES`. */
const cases = new Map<string, CaseFn>()

type BatchResult = { records: CaseRecord[]; output: string }
const batches = new Map<number, Promise<BatchResult>>()

/** The one run of `batch`, started (and torn down) by whichever of its tests asks first. */
function batchResult(t: TestContext, batch: number): Promise<BatchResult> {
  const started = batches.get(batch)
  if (started) return started
  const result = spawnAsync(t, process.execPath, [fileURLToPath(import.meta.url)], {
    cwd: process.cwd(),
    // `--test-isolation=none` sets no NODE_TEST_CONTEXT: without it the child would not count as a test run.
    env: { ...process.env, NODE_TEST_CONTEXT: 'child-v8', [BATCH_ENV]: String(batch) },
    signal: t.signal,
  }).then(r => ({
    records: r.stdout
      .split('\n')
      .filter(l => l.startsWith(CASE_RECORD))
      .map(l => JSON.parse(l.slice(CASE_RECORD.length)) as CaseRecord),
    output: `status=${r.status} signal=${r.signal}\n${r.stdout}${r.stderr}`,
  }))
  batches.set(batch, result)
  return result
}

/** Register an end-to-end case as a test that runs `fn` in its batch's process and fails with the error it threw there. */
function e2e(name: string, fn: CaseFn): void {
  assert.ok(!cases.has(name), `duplicate case: ${name}`)
  const batch = cases.size % BATCHES
  cases.set(name, fn)
  if (CHILD_BATCH !== undefined) return
  test(name, async t => {
    const { records, output } = await batchResult(t, batch)
    const record = records.find(r => r.name === name)
    assert.ok(record, `the process ended before its case did:\n${output}`)
    assert.equal(record.error, null, `the case failed in its process:\n${record.error}\n${output}`)
  })
}

/** Run one case and its cleanups; the error it failed with, if any. */
async function caseError(fn: CaseFn): Promise<string | null> {
  const cleanups: Array<() => void> = []
  try {
    try {
      await fn({ after: cleanup => void cleanups.push(cleanup) })
    } finally {
      for (const cleanup of cleanups) cleanup()
    }
    return null
  } catch (error) {
    return inspect(error)
  }
}

/** Batch child: run the batch's cases one by one and report each; a failed case never stops the next one. */
async function runChildBatch(batch: number): Promise<void> {
  const mine = [...cases].filter((_, i) => i % BATCHES === batch)
  assert.ok(mine.length > 0, `no such batch: ${batch}`)
  for (const [name, fn] of mine) {
    const record: CaseRecord = { name, error: await caseError(fn) }
    process.stdout.write(`\n${CASE_RECORD}${JSON.stringify(record)}\n`)
  }
}

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'triage-test',
  GIT_AUTHOR_EMAIL: 'triage@test.local',
  GIT_COMMITTER_NAME: 'triage-test',
  GIT_COMMITTER_EMAIL: 'triage@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
/** A failing test file no member touches: the blame step is `ambiguous`, so today's path is the solo fan-out. */
const FAILING = 'tests/shared.test.ts'

function setup(t: CaseContext, names: readonly string[]) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-triage-repo-'))
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-triage-state-'))
  t.after(() => {
    rmSync(repo, { recursive: true, force: true })
    rmSync(stateDir, { recursive: true, force: true })
  })
  const at = { cwd: repo, env: GIT_ENV }
  mkdirSync(join(repo, 'src'))
  mkdirSync(join(repo, 'tests'))
  writeFileSync(join(repo, 'src/lib.ts'), 'export const v = 1\n')
  writeFileSync(join(repo, FAILING), 'import "../src/lib.ts"\n')
  // One commit per branch off main, each adding `<name>.md`.
  const build = `git init -q -b main; git config maintenance.auto false; git add -A; git commit -q -m base
for b; do git checkout -q -b "$b" main; echo "$b" > "$b.md"; git add -A; git commit -q -m "$b"; done
git checkout -q main`
  gitScript(at, build, ...names)
  const members = (sha: string) => {
    const files = new Set(gitScript(at, 'exec git ls-tree --name-only "$1"', sha).split('\n'))
    return names.filter(n => files.has(`${n}.md`))
  }
  return {
    repo,
    stateDir,
    members,
    head: (name: string) => gitScript(at, 'exec git rev-parse "$1"', name),
  }
}
type Env = ReturnType<typeof setup>
type Row = { branch: string; status: string; note: string }

type GateReq = { tipSha: string; branches: string[]; shardRequest: ShardRequest }
/** The files of a lone culprit's short run; null for a whole gate. */
const shortFiles = (req: GateReq) =>
  req.shardRequest.kind === 'residual' ? req.shardRequest.files : null

/**
 * Gate: red whenever the tip holds `bad`; records the member list of every whole gate and every passing one, and the
 * branch of every short run (always on exactly the failed file). A green one is never in `passed`: it may land nothing.
 */
function gateOf(env: Env, bad: string) {
  const gated: string[][] = []
  const passed: string[][] = []
  const short: string[][] = []
  const gate = async (req: GateReq) => {
    const { tipSha, branches } = req
    const files = shortFiles(req)
    if (files) assert.deepEqual(files, [FAILING])
    ;(files ? short : gated).push(branches)
    if (!env.members(tipSha).includes(bad)) {
      if (!files) passed.push(branches)
      return { ok: true }
    }
    const logPath = join(env.stateDir, `gate-${gated.length}-${short.length}.log`)
    writeFileSync(logPath, `FAIL ${FAILING}\n  AssertionError: expected 1 got 2\n`)
    return { ok: false, logPath }
  }
  return { gate, gated, passed, short }
}
/**
 * `gate`, but the whole gate of `rest` ends only once `culprit`'s whole gate has begun beside it (its short run had to
 * end without a verdict first).
 */
function restWaitsFor<R>(gate: (req: GateReq) => Promise<R>, rest: string, culprit: string) {
  const { promise: begun, resolve: begin } = Promise.withResolvers<void>()
  return async (req: GateReq) => {
    if (shortFiles(req)) return gate(req)
    const r = await gate(req)
    if (req.branches.join() === culprit) begin()
    if (req.branches.join() === rest) await begun
    return r
  }
}

const reply = (members: Array<[string, string]>) =>
  JSON.stringify({
    members: members.map(([branch, verdict]) => ({
      branch,
      verdict,
      confidence: 'high',
      evidence: verdict === 'culprit' ? `${FAILING} fails on ${branch}.md` : '',
    })),
  })

/** The stderr `fn` writes. The patch stays in the batch's process, which runs one case at a time: no other case writes there. */
async function withStderr<T>(fn: () => Promise<T>): Promise<{ value: T; stderr: string }> {
  assert.ok(CHILD_BATCH !== undefined, 'stderr is only captured in a batch process')
  const lines: string[] = []
  const realWrite = process.stderr.write
  process.stderr.write = ((chunk: string | Uint8Array) => {
    lines.push(String(chunk))
    return true
  }) as typeof process.stderr.write
  try {
    return { value: await fn(), stderr: lines.join('') }
  } finally {
    process.stderr.write = realWrite
  }
}

async function run(
  env: Env,
  model: TriageModel,
  branches: string[],
  gate: unknown,
  lanes: {
    priorities?: Record<string, string>
    drumLeads?: string[]
    clearRedLock?: boolean
  } = {},
  topUp: TopUp = NO_TOP_UP,
) {
  const prompts: string[] = []
  const mb = await import(MERGE_BATCH)
  const { value: s, stderr } = await withStderr<any>(() =>
    mb.runMergeBatch(
      {
        repo: env.repo,
        branches,
        base: 'main',
        remoteGate: 'off',
        stateDir: env.stateDir,
        opusReview: false,
        ...lanes,
      },
      {
        gate,
        topUp,
        kernelReview: () => ({ ok: true }),
        skipSync: true,
        rerunOnBase: async () => ({ kind: 'conclusive', value: {} }), // branch-caused: never MAIN_RED / FLAKY
        rerunChecksOnBase: async () => ({ kind: 'conclusive', value: { failing: new Map() } }), // static: green on base
        smartTriageModel: (req: Parameters<TriageModel>[0]) => {
          prompts.push(req.prompt)
          return model(req)
        },
      },
    ),
  )
  const row = (b: string): Row => s.results.find((r: Row) => r.branch === b)
  const file = join(env.stateDir, BATCH_DECISION_LEDGER_FILE)
  // The smart-triage rows of the shared decision ledger (blame / solo / batch_fail rows ride the same file).
  const ledger: BatchDecisionRow[] = existsSync(file)
    ? readFileSync(file, 'utf8')
        .trim()
        .split('\n')
        .map(l => JSON.parse(l) as BatchDecisionRow)
        .filter(r => r.kind.startsWith('triage_'))
    : []
  return { s, row, stderr, prompts, ledger }
}

/** Every merged branch rode a passing gate (the model never lands anything). */
function assertLandedOnlyOnPass(merged: readonly string[], passed: readonly string[][]) {
  for (const b of merged)
    assert.ok(
      passed.some(g => g.includes(b)),
      `${b} landed without a passing gate`,
    )
}

const endToEndCases = () => {
  e2e(
    'a named culprit leaves, the rest re-gates ONCE and lands, the culprit fails on its own gate',
    async t => {
      const env = setup(t, ['b1', 'b2', 'b3'])
      const { gate, gated, passed, short } = gateOf(env, 'b2')
      const model: TriageModel = async () => ({
        ok: true,
        text: reply([
          ['b1', 'safe'],
          ['b2', 'culprit'],
          ['b3', 'unsure'],
        ]),
      })
      const { s, row, stderr, prompts, ledger } = await run(env, model, ['b1', 'b2', 'b3'], gate)
      assert.deepEqual(gated, [
        ['b1', 'b2', 'b3'],
        ['b1', 'b3'],
      ])
      assert.deepEqual(short, [['b2']])
      assert.deepEqual(s.merged, ['b1', 'b3'])
      assertLandedOnlyOnPass(s.merged, passed)
      assert.equal(row('b2').status, 'GATE_FAILED')
      assert.match(
        row('b2').note,
        /^gate failed/,
        'the verdict rests on its own short run, not on model text',
      )
      assert.doesNotMatch(row('b2').note, /smart triage/)
      assert.match(stderr, /SMART_TRIAGE batch=[0-9a-f]{12} culprits=b2 regate=b1,b3\n/)
      assert.equal(prompts.length, 1)
      assert.match(prompts[0], /tests\/shared\.test\.ts/)
      assert.match(prompts[0], /AssertionError: expected 1 got 2/)
      assert.match(prompts[0], /### branch b2 @ [0-9a-f]{40}[\s\S]*\+b2/)
      assert.deepEqual(
        ledger.slice(0, 4).map(r => r.kind),
        ['triage_verdict', 'triage_verdict', 'triage_verdict', 'triage_eject'],
      )
      // The rest's gate and the short run end in either order.
      const [rest, culprit] = ledger.slice(4).sort((a, b) => (a.kind < b.kind ? -1 : 1))
      assert.equal(ledger.length, 6)
      assert.deepEqual(rest, {
        ...rest,
        kind: 'triage_regate',
        branches: ['b1', 'b3'],
        outcome: 'pass',
      })
      assert.deepEqual(culprit, {
        ...culprit,
        kind: 'triage_short_run',
        branch: 'b2',
        files: [FAILING],
        outcome: 'failed_alone',
      })
    },
  )

  /** The train's port: `waiting` joins the first retest that asks. */
  const waitingTickets = (env: Env, waiting: readonly string[]) => {
    const asked: string[][] = []
    const topUp: TopUp = async kept => {
      asked.push([...kept])
      return asked.length > 1
        ? null
        : claimOpts(waiting.map(branch => ({ branch, sha: env.head(branch), priority: 'high' })))
    }
    return { asked, topUp }
  }
  const culpritB2: TriageModel = async () => ({
    ok: true,
    text: reply([
      ['b1', 'safe'],
      ['b2', 'culprit'],
      ['b3', 'safe'],
    ]),
  })

  e2e('a red topped-up retest splits as usual: only the bad joined ticket fails', async t => {
    const env = setup(t, ['b1', 'b2', 'b3', 'w1', 'w2'])
    const { gate, gated, passed } = gateOf(env, 'w1')
    const w = waitingTickets(env, ['w1', 'w2'])
    // The first gate is red without `w1` (a wrongly named or real culprit alike); every later one only with it.
    const firstRed = async (req: GateReq) => {
      if (gated.length) return gate(req)
      gated.push(req.branches)
      const logPath = join(env.stateDir, 'gate-first.log')
      writeFileSync(logPath, `FAIL ${FAILING}\n  AssertionError: expected 1 got 2\n`)
      return { ok: false, logPath }
    }
    const { s, row } = await run(env, culpritB2, ['b1', 'b2', 'b3'], firstRed, {}, w.topUp)
    assert.deepEqual(gated[1], ['b1', 'b3', 'w1', 'w2'])
    assert.equal(row('w1').status, 'GATE_FAILED')
    assert.deepEqual([...s.merged].sort(), ['b1', 'b2', 'b3', 'w2'])
    assertLandedOnlyOnPass(s.merged, passed)
    assert.equal(w.asked.length, 1, 'the split halves are never topped up again')
  })

  e2e(
    'a retest red on a new test asks again: two culprits leave one by one, nothing splits',
    async t => {
      const names = ['b1', 'b2', 'b3', 'b4']
      const env = setup(t, names)
      const gated: string[][] = []
      const passed: string[][] = []
      // b2 breaks the first test and hides b4, which breaks another one (2026-12-26 07:38Z).
      const short: string[][] = []
      const gate = async (req: GateReq) => {
        const { tipSha, branches } = req
        ;(shortFiles(req) ? short : gated).push(branches)
        const inTip = env.members(tipSha)
        const failing = inTip.includes('b2')
          ? FAILING
          : inTip.includes('b4')
            ? 'tests/b4.test.ts'
            : ''
        if (!failing) return (passed.push(branches), { ok: true })
        const logPath = join(env.stateDir, `gate-${gated.length}-${short.length}.log`)
        writeFileSync(logPath, `FAIL ${failing}\n  AssertionError: expected 1 got 2\n`)
        return { ok: false, logPath }
      }
      let ask = 0
      const model: TriageModel = async () => ({
        ok: true,
        text: reply([[ask++ === 0 ? 'b2' : 'b4', 'culprit']]),
      })
      const { s, row, stderr, prompts } = await run(env, model, names, gate, { drumLeads: ['b1'] })
      assert.equal(prompts.length, 2)
      // b4's failing file is on no branch here, so nothing is there for a short run: its whole gate decides.
      assert.deepEqual(gated, [names, ['b1', 'b3', 'b4'], ['b1', 'b3'], ['b4']])
      assert.deepEqual(short, [['b2']])
      assert.deepEqual(s.merged, ['b1', 'b3'])
      assertLandedOnlyOnPass(s.merged, passed)
      assert.deepEqual([row('b2').status, row('b4').status], ['GATE_FAILED', 'GATE_FAILED'])
      assert.doesNotMatch(stderr, /PIGGYBACK_EJECT|BINARY_SPLIT/)
    },
  )

  e2e(
    'a red mixed batch asks the model before it splits by priority, a critical one included',
    async t => {
      const names = ['b1', 'b2', 'b3']
      const model: TriageModel = async () => ({ ok: true, text: reply([['b3', 'culprit']]) })
      // No culprit named: the priority split runs exactly as before.
      const unsure = setup(t, names)
      const u = gateOf(unsure, 'b3')
      const none: TriageModel = async () => ({ ok: true, text: reply([['b3', 'unsure']]) })
      const n = await run(unsure, none, names, u.gate, { drumLeads: ['b1'] })
      assert.match(n.stderr, /SMART_TRIAGE .*fallback="no culprit named"/)
      assert.match(n.stderr, /PIGGYBACK_EJECT drum=b1 piggybacked=b2,b3 /)
      assert.deepEqual([...n.s.merged].sort(), ['b1', 'b2'])
      const critical = setup(t, names)
      const c = gateOf(critical, 'b3')
      const k = await run(critical, model, names, c.gate, { priorities: { b1: 'critical' } })
      assert.deepEqual(c.gated, [names, ['b1', 'b2']], 'a critical batch asks first too')
      assert.deepEqual(c.short, [['b3']])
      assert.doesNotMatch(k.stderr, /PIGGYBACK_EJECT/)
      assert.deepEqual(k.s.merged, ['b1', 'b2'])
      assert.equal(k.row('b3').status, 'GATE_FAILED')
      // Main is red: the emergency fix never waits for the model.
      const red = setup(t, names)
      writeFileSync(join(red.stateDir, 'main-red.lock'), 'source=merge_batch_main_red\n')
      const lanes = { priorities: { b1: 'critical' }, clearRedLock: true }
      const e = await run(red, model, names, gateOf(red, 'b3').gate, lanes)
      assert.match(e.stderr, /PIGGYBACK_EJECT critical=b1 /)
      assert.ok(e.s.merged.includes('b1'))
    },
  )

  e2e(
    'a crash on one side of a priority split surfaces only after the other side has settled',
    async t => {
      const names = ['b1', 'b2', 'b3']
      const env = setup(t, names)
      const none: TriageModel = async () => ({ ok: true, text: reply([['b3', 'unsure']]) })
      let first = true
      let inFlight = 0
      // The lead's own gate crashes at once; the riders' gates pass a little later and land.
      const gate = async ({ branches }: { branches: string[] }) => {
        if (first) {
          first = false
          const logPath = join(env.stateDir, 'gate-first.log')
          writeFileSync(logPath, `FAIL ${FAILING}\n  AssertionError: expected 1 got 2\n`)
          return { ok: false, logPath }
        }
        if (branches.join() === 'b1') throw new Error('gate crashed')
        inFlight++
        await new Promise(r => setTimeout(r, 200))
        inFlight--
        return { ok: true }
      }
      const main = () =>
        spawnSync('git', ['rev-parse', 'main'], { cwd: env.repo, encoding: 'utf8' }).stdout.trim()
      await assert.rejects(run(env, none, names, gate, { drumLeads: ['b1'] }), /gate crashed/)
      assert.equal(inFlight, 0, 'no rider gate outlives the batch')
      assert.deepEqual(
        env.members(main()),
        ['b2', 'b3'],
        'the riders landed before the batch ended',
      )
    },
  )

  e2e(
    'a model-named culprit whose own gate passes lands: a claim alone never fails a ticket',
    async t => {
      const env = setup(t, ['b1', 'b2', 'b3'])
      // The batch red is a fresh flake: only the first gate fails. The model still names b2.
      const gated: string[][] = []
      const passed: string[][] = []
      const gate = async (req: GateReq) => {
        const { branches } = req
        if (shortFiles(req)) return { ok: true }
        gated.push(branches)
        if (gated.length > 1) return (passed.push(branches), { ok: true })
        const logPath = join(env.stateDir, 'gate-1.log')
        writeFileSync(logPath, `FAIL ${FAILING}\n  AssertionError: expected 1 got 2\n`)
        return { ok: false, logPath }
      }
      const model: TriageModel = async () => ({ ok: true, text: reply([['b2', 'culprit']]) })
      const held = restWaitsFor(gate, 'b1,b3', 'b2')
      const { s, row } = await run(env, model, ['b1', 'b2', 'b3'], held)
      // Its pass beside the rest's gate is on the old base: it lands only on a gate over what the rest landed.
      assert.deepEqual(gated, [['b1', 'b2', 'b3'], ['b1', 'b3'], ['b2'], ['b2']])
      assert.deepEqual([...s.merged].sort(), ['b1', 'b2', 'b3'])
      assertLandedOnlyOnPass(s.merged, passed)
      assert.notEqual(row('b2').status, 'GATE_FAILED')
    },
  )

  e2e(
    'a red re-gate falls back to the solo fan-out; a wrongly named culprit is never blamed',
    async t => {
      const env = setup(t, ['b1', 'b2', 'b3'])
      const { gate, gated, passed } = gateOf(env, 'b2')
      // Wrong culprit: b1 leaves and passes its own gate beside the re-gate (b2 + b3), which is red on the known test ->
      // blame is ambiguous -> solo fan-out of b2, b3; b3 lands first, so b1 lands on one more gate over the new base.
      const model: TriageModel = async () => ({ ok: true, text: reply([['b1', 'culprit']]) })
      const held = restWaitsFor(gate, 'b2,b3', 'b1')
      const { s, row, stderr, prompts, ledger } = await run(env, model, ['b1', 'b2', 'b3'], held)
      assert.deepEqual(gated.slice(0, 3), [['b1', 'b2', 'b3'], ['b2', 'b3'], ['b1']])
      assert.deepEqual(
        gated.slice(3, 5).sort(),
        [['b2'], ['b3']],
        'solo fan-out over the re-gated members only',
      )
      assert.deepEqual(gated.slice(5), [['b1']], 'the named culprit re-gates on what landed')
      assert.deepEqual([...s.merged].sort(), ['b1', 'b3'])
      assertLandedOnlyOnPass(s.merged, passed)
      assert.notEqual(row('b1').status, 'GATE_FAILED', 'the innocent model-named b1 is not blamed')
      assert.equal(row('b2').status, 'GATE_FAILED')
      assert.match(stderr, /SMART_TRIAGE batch=\w+ culprits=b1 regate=b2,b3\n/)
      assert.equal(
        prompts.length,
        1,
        'triage runs once: a re-gate red on the same test never re-triages',
      )
      const regates = ledger.filter(r => r.kind === 'triage_regate')
      assert.deepEqual(
        regates.map(r => [r.branches, r.outcome]),
        [
          [['b2', 'b3'], 'fail'],
          [['b1'], 'pass'],
        ],
      )
    },
  )

  e2e('a static-only red gate never asks the model: line blame ejects the cited owner', async t => {
    const env = setup(t, ['b1', 'b2', 'b3'])
    const gated: string[][] = []
    const passed: string[][] = []
    const gate = async ({ tipSha, branches }: { tipSha: string; branches: string[] }) => {
      gated.push(branches)
      if (!env.members(tipSha).includes('b2')) return (passed.push(branches), { ok: true })
      const logPath = join(env.stateDir, `gate-${gated.length}.log`)
      const log = ['== md lint', 'FAIL b2.md:1 bad heading', '', '== phase summary']
      writeFileSync(logPath, [...log, 'worker-gate: FAILED_PHASES=static: md lint', ''].join('\n'))
      return { ok: false, logPath }
    }
    // A wrong culprit: were the model asked, b1 would be ejected instead of b2.
    const model: TriageModel = async () => ({ ok: true, text: reply([['b1', 'culprit']]) })
    const { s, row, stderr, prompts, ledger } = await run(env, model, ['b1', 'b2', 'b3'], gate)
    assert.equal(prompts.length, 0, 'the model is never asked about a static-only red gate')
    assert.deepEqual(gated, [
      ['b1', 'b2', 'b3'],
      ['b1', 'b3'],
    ])
    assert.deepEqual(s.merged, ['b1', 'b3'])
    assertLandedOnlyOnPass(s.merged, passed)
    assert.equal(row('b2').status, 'GATE_FAILED')
    assert.match(row('b2').note, /^ejected: static: md lint errors in b2\.md merged with /)
    assert.doesNotMatch(row('b2').note, /smart triage/)
    assert.notEqual(row('b1').status, 'GATE_FAILED', 'the model-named clean b1 is NOT ejected')
    assert.match(stderr, /SMART_TRIAGE batch=\w+ culprits=- regate=- fallback="static_only: /)
    assert.deepEqual(
      ledger.map(r => r.kind),
      ['triage_fallback'],
    )
  })

  e2e("malformed JSON takes today's path (binary split of the whole batch)", async t => {
    const env = setup(t, ['b1', 'b2', 'b3'])
    const { gate, gated, passed } = gateOf(env, 'b2')
    const model: TriageModel = async () => ({ ok: true, text: 'b2 is the culprit, probably' })
    const { s, row, stderr, ledger } = await run(env, model, ['b1', 'b2', 'b3'], gate)
    assert.deepEqual(gated[0], ['b1', 'b2', 'b3'])
    const later = new Set(gated.slice(1).map(g => g.join(',')))
    assert.deepEqual(
      [...later].sort(),
      ['b1', 'b1,b2', 'b2', 'b3'],
      'no triage re-gate: halves [b1,b2] / [b3], then the red half splits to singles',
    )
    assert.match(stderr, /BINARY_SPLIT depth=0 sizes=2\/1 results=fail\/pass/)
    assert.deepEqual([...s.merged].sort(), ['b1', 'b3'])
    assertLandedOnlyOnPass(s.merged, passed)
    assert.equal(row('b2').status, 'GATE_FAILED')
    assert.doesNotMatch(row('b2').note, /smart triage/)
    assert.match(stderr, /SMART_TRIAGE batch=\w+ culprits=- regate=- fallback="malformed: not JSON/)
    assert.deepEqual(
      ledger.map(r => r.kind),
      ['triage_fallback'],
    )
  })
}
if (CHILD_BATCH === undefined)
  describe(
    'merge-batch smart triage (runMergeBatch, fake model + fake gate)',
    { concurrency: true },
    endToEndCases,
  )
else {
  endToEndCases()
  // merge-batch starts ~500 git children per batch from this process.
  const stop = spawnFromSmallParent()
  await runChildBatch(Number(CHILD_BATCH)).finally(stop)
}

suite('runSmartTriage (pure orchestration)', () => {
  const group = [
    { name: 'a', sha: '1' },
    { name: 'b', sha: '2' },
  ]
  const io = (r: TriageReply, regatePass: boolean) => {
    const calls: string[] = []
    return {
      calls,
      io: {
        batch: 'tip',
        triage: async () => r,
        topUp: async () => [],
        regate: async (rest: readonly { name: string }[]) => {
          calls.push(`regate:${rest.map(m => m.name).join(',')}`)
          return { pass: regatePass }
        },
        isPass: (x: { pass: boolean }) => x.pass,
        land: async () => void calls.push('land'),
        failing: [] as string[],
        shortRun: async () => assert.fail('no failing test file: no short run'),
        settleLanded: (members: readonly { name: string; sha: string }[]) => members,
        roomBeside: async () => false,
        restFailed: async () => void calls.push('restFailed'),
        culpritsFailed: async () => void calls.push('culpritsFailed'),
        fallback: async () => void calls.push('fallback'),
        record: () => {},
        say: () => {},
      },
    }
  }
  const verdicts = (v: Array<[string, 'culprit' | 'safe' | 'unsure']>): TriageReply => ({
    kind: 'verdicts',
    members: v.map(([branch, verdict]) => ({ branch, verdict, confidence: 'high', evidence: 'x' })),
  })

  test('waiting tickets join the re-gate of the rest, never the culprits own gate', async () => {
    const x = io(verdicts([['a', 'culprit']]), true)
    const asked: string[][] = []
    await runSmartTriage(group, {
      ...x.io,
      topUp: async rest => {
        asked.push(rest.map(m => m.name))
        return [{ name: 'w', sha: '3' }]
      },
    })
    assert.deepEqual(x.calls, ['regate:b,w', 'land', 'regate:a', 'land'])
    assert.deepEqual(asked, [['b']])
  })

  test('with room the culprits gate beside the rest and settle after it, whichever gate ends first', async () => {
    const x = io(verdicts([['a', 'culprit']]), true)
    let restDone: (r: { pass: boolean }) => void = () => {}
    const run = runSmartTriage(group, {
      ...x.io,
      roomBeside: async () => true,
      regate: async rest => {
        const name = rest.map(m => m.name).join(',')
        x.calls.push(`regate:${name}`)
        if (name === 'b') return new Promise<{ pass: boolean }>(res => (restDone = res))
        return { pass: false }
      },
    })
    await setImmediate()
    assert.deepEqual(x.calls, ['regate:b', 'regate:a'], 'both gate at once, neither settled yet')
    restDone({ pass: true })
    await run
    assert.deepEqual(x.calls, ['regate:b', 'regate:a', 'land', 'culpritsFailed'])
  })

  test('only a failing test no earlier gate failed on is a new failure', () => {
    const log = (...files: string[]) => files.map(f => `FAIL ${f}\n`).join('')
    const first = newFailureIn(log('tests/a.test.ts'), [])
    assert.deepEqual(first, { isNew: true, seen: ['tests/a.test.ts'] })
    assert.equal(newFailureIn(log('tests/a.test.ts'), first.seen).isNew, false)
    assert.equal(newFailureIn('== typecheck\nboom\n', first.seen).isNew, false)
    const second = newFailureIn(log('tests/a.test.ts', 'tests/b.test.ts'), first.seen)
    assert.deepEqual(second, { isNew: true, seen: ['tests/a.test.ts', 'tests/b.test.ts'] })
  })

  test('rest re-gates once, then the culprits gate on their own; each lands only on its own pass', async () => {
    const ok = io(verdicts([['a', 'culprit']]), true)
    await runSmartTriage(group, ok.io)
    assert.deepEqual(ok.calls, ['regate:b', 'land', 'regate:a', 'land'])
    const red = io(verdicts([['a', 'culprit']]), false)
    await runSmartTriage(group, red.io)
    assert.deepEqual(red.calls, ['regate:b', 'restFailed', 'regate:a', 'culpritsFailed'])
  })

  for (const [label, model] of [
    [
      'a timeout',
      (async () => ({ ok: false, reason: 'reviewer exceeded ceiling 900s' })) as TriageModel,
    ],
    [
      'a spawn error',
      (async () => {
        throw new Error('spawn claude ENOENT')
      }) as TriageModel,
    ],
    [
      'no culprit',
      (async () => ({
        ok: true,
        text: '{"members":[{"branch":"a","verdict":"unsure","confidence":"low","evidence":""}]}',
      })) as TriageModel,
    ],
  ] as const) {
    test(`${label} takes today's path: no eject, no re-gate`, async () => {
      const r = await askTriage(model, { repo: '.', baseSha: 'b', tip: 't', prompt: 'p' }, [
        'a',
        'b',
      ])
      const x = io(r, true)
      await runSmartTriage(group, x.io)
      assert.deepEqual(x.calls, ['fallback'])
    })
  }

  test('every member a culprit is no decision: today path, nobody ejected', async () => {
    const all = io(
      verdicts([
        ['a', 'culprit'],
        ['b', 'culprit'],
      ]),
      true,
    )
    await runSmartTriage(group, all.io)
    assert.deepEqual(all.calls, ['fallback'])
  })

  test('parseTriageReply is strict', () => {
    const names = ['a', 'b']
    const ok = parseTriageReply(
      '```json\n{"members":[{"branch":"a","verdict":"culprit","confidence":"med","evidence":"t:1"}]}\n```',
      names,
    )
    assert.equal(ok.kind, 'verdicts')
    for (const bad of [
      'nope',
      '{}',
      '{"members":[{"branch":"zz","verdict":"safe","confidence":"high","evidence":""}]}',
      '{"members":[{"branch":"a","verdict":"guilty","confidence":"high","evidence":"x"}]}',
      '{"members":[{"branch":"a","verdict":"culprit","confidence":"high","evidence":"  "}]}',
      '{"members":[{"branch":"a","verdict":"safe","confidence":"sure","evidence":""}]}',
      '{"members":[{"branch":"a","verdict":"safe","confidence":"low","evidence":""},' +
        '{"branch":"a","verdict":"safe","confidence":"low","evidence":""}]}',
    ])
      assert.equal(parseTriageReply(bad, names).kind, 'malformed', bad)
    assert.equal(planTriage(group, { kind: 'malformed', reason: 'x' }).kind, 'fallback')
    assert.equal(
      formatSmartTriageLine({ batch: 'abc', culprits: ['a'], regate: ['b', 'c'] }),
      'SMART_TRIAGE batch=abc culprits=a regate=b,c',
    )
  })
})

suite('reviewerTriageModel (the post-merge reviewer invocation, real bash stub)', () => {
  test('runs the reviewer command with the prompt file and returns its stdout', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-triage-stub-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const seen = join(dir, 'seen.md')
    const model = reviewerTriageModel({
      ...process.env,
      KOVO_TMPDIR: dir,
      KOVO_OPUS_REVIEW_CMD: `cp "$KOVO_REVIEW_PROMPT_FILE" ${JSON.stringify(seen)}; printf '{"members":[]}'`,
    })
    assert.ok(model)
    const r = await model({
      repo: REPO_ROOT,
      baseSha: 'HEAD',
      tip: 'HEAD',
      prompt: 'TRIAGE PROMPT',
    })
    assert.deepEqual(r, { ok: true, text: '{"members":[]}' })
    assert.equal(readFileSync(seen, 'utf8'), 'TRIAGE PROMPT')
    const failing = reviewerTriageModel({
      ...process.env,
      KOVO_TMPDIR: dir,
      KOVO_OPUS_REVIEW_CMD: 'exit 3',
    })
    const f = await failing!({ repo: REPO_ROOT, baseSha: 'HEAD', tip: 'HEAD', prompt: 'p' })
    assert.equal(f.ok, false)
  })

  test('a hermetic test run (no stub) never calls a model, even with a gate-issued state dir', () => {
    const env = {
      ...process.env,
      NODE_TEST_CONTEXT: 'child',
      KOVO_STATE_DIR: join(tmpdir(), 'kovo-gate-suite-state'),
      KOVO_OPUS_REVIEW_CMD: '',
    }
    assert.equal(reviewerTriageModel(env), null)
  })
})
