/**
 * SMART-TRIAGE empty re-gate: after the triage model ejects a culprit, the rest can compose to an EMPTY group (every
 * rest member conflicts on base, the train's regen setup faults, or the rest is a NOOP). test() then returns a bare
 * `{ group: [], pass: false }` with no `outcome`; its members are already settled. The run must finish with those
 * verdicts (rest CONFLICT_DEFERRED, culprit GATE_FAILED on its own solo gate) instead of dying in settleFail on
 * `res.outcome.kind`. The culprit's own gate after a GREEN rest landing hits the same empty result (pmr-d1483bbfc122):
 * it conflicts with the landed rest (CONFLICT_DEFERRED) or is already in the new base (NOOP), never GATE_FAILED.
 * Hermetic: real temp git repo + real runMergeBatch; injected fake model + fake gate. No network, no real LLM.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const mb = await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'merge-batch.mjs')).href)

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'triage-test',
  GIT_AUTHOR_EMAIL: 'triage@test.local',
  GIT_COMMITTER_NAME: 'triage-test',
  GIT_COMMITTER_EMAIL: 'triage@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const FAILING = 'tests/shared.test.ts'

type Git = (...args: string[]) => string
type Commit = (files: Record<string, string>, msg: string) => void
type GateReq = { branches: string[]; shardRequest: { kind: string } }
type GateFn = (req: GateReq) => Promise<Record<string, unknown>>
/** The culprit's gate on just the failed test file. Where it is green, its whole gate decides. */
const isShort = (req: GateReq) => req.shardRequest.kind === 'residual'
type Row = { branch: string; status: string }

/** Temp repo on `main` (root commit: src/lib.ts + the failing test) + a state dir, both removed after the test. */
function scratchRepo(t: { after: (fn: () => void) => void }) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-triage-empty-repo-'))
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-triage-empty-state-'))
  t.after(() => {
    rmSync(repo, { recursive: true, force: true })
    rmSync(stateDir, { recursive: true, force: true })
  })
  const git: Git = (...args) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit: Commit = (files, msg) => {
    for (const [f, text] of Object.entries(files)) {
      mkdirSync(dirname(join(repo, f)), { recursive: true })
      writeFileSync(join(repo, f), text)
    }
    git('add', '-A')
    git('commit', '-q', '-m', msg)
  }
  git('init', '-q', '-b', 'main')
  commit({ 'src/lib.ts': 'export const v = 1\n', [FAILING]: 'import "../src/lib.ts"\n' }, 'root')
  return { repo, stateDir, git, commit }
}

/** A red gate log naming FAILING (the model's evidence) at `stateDir/gate-<n>.log`. */
const redLog = (stateDir: string, n: number) => {
  const logPath = join(stateDir, `gate-${n}.log`)
  writeFileSync(logPath, `FAIL ${FAILING}\n  AssertionError: expected 1 got 2\n`)
  return logPath
}

/** The triage model's reply: `culprit` named culprit (high confidence), `rest` safe. */
const culpritModel = async () => ({
  ok: true,
  text: JSON.stringify({
    members: [
      {
        branch: 'culprit',
        verdict: 'culprit',
        confidence: 'high',
        evidence: `${FAILING} fails on culprit`,
      },
      { branch: 'rest', verdict: 'safe', confidence: 'high', evidence: '' },
    ],
  }),
})

/** Real runMergeBatch over [culprit, rest] with the injected gate + model; stderr muted. */
async function runBatch(
  repo: string,
  stateDir: string,
  gate: GateFn,
  pool: 'busy' | 'room' = 'busy',
  more: object = {},
) {
  const realWrite = process.stderr.write
  process.stderr.write = (() => true) as typeof process.stderr.write
  try {
    const s = await mb.runMergeBatch(
      {
        repo,
        branches: ['culprit', 'rest'],
        base: 'main',
        remoteGate: 'off',
        stateDir,
        opusReview: false,
      },
      {
        gate,
        poolBusy: { read: async () => ({ kind: pool, free: null }) },
        kernelReview: () => ({ ok: true }),
        landingChecks: async () => ({ ok: true, reason: '' }),
        skipSync: true,
        rerunOnBase: async () => ({ kind: 'conclusive', value: {} }),
        rerunChecksOnBase: async () => ({ kind: 'conclusive', value: { failing: new Map() } }),
        smartTriageModel: culpritModel,
        ...more,
      },
    )
    return { s, status: (b: string) => s.results.find((r: Row) => r.branch === b)?.status }
  } finally {
    process.stderr.write = realWrite
  }
}

test('an empty smart-triage re-gate (rest conflicts on base) settles instead of crashing the run', async t => {
  const { repo, stateDir, git, commit } = scratchRepo(t)
  // `rest` edits the line main later edits too: it conflicts with main on its own.
  git('checkout', '-q', '-b', 'rest')
  commit({ 'src/lib.ts': 'export const v = 2\n' }, 'rest')
  git('checkout', '-q', 'main')
  commit({ 'src/lib.ts': 'export const v = 3\n' }, 'main moves')
  // `culprit` merges main + rest with a resolution: composed first, `rest` rides along as its ancestor.
  git('checkout', '-q', '-b', 'culprit', 'main')
  spawnSync('git', ['merge', '-q', '--no-edit', 'rest'], { cwd: repo, env: GIT_ENV })
  commit(
    { 'src/lib.ts': 'export const v = 4\n', 'culprit.md': 'culprit\n' },
    'culprit resolves rest',
  )
  git('checkout', '-q', 'main')

  const gated: string[][] = []
  const short: string[][] = []
  const gate: GateFn = async req => {
    ;(isShort(req) ? short : gated).push(req.branches)
    return { ok: false, logPath: redLog(stateDir, gated.length + short.length) }
  }
  const { s, status } = await runBatch(repo, stateDir, gate)
  // The empty rest re-gate never reaches the gate; the culprit then gates on its own (a verdict from a gate it rode).
  assert.deepEqual(gated, [['culprit', 'rest']], 'the empty rest re-gate never reaches the gate')
  assert.deepEqual(short, [['culprit']])
  assert.deepEqual(s.merged, [])
  assert.equal(status('culprit'), 'GATE_FAILED')
  assert.equal(status('rest'), 'CONFLICT_DEFERRED')
})

test('rest lands green, then the culprit conflicts with the landed base: CONFLICT_DEFERRED, no crash', async t => {
  const { repo, stateDir, git, commit } = scratchRepo(t)
  // `culprit` and `rest` touch disjoint files: they compose cleanly on main for the first (red) gate.
  git('checkout', '-q', '-b', 'culprit')
  commit({ 'src/culprit.ts': 'export const c = 1\n' }, 'culprit')
  git('checkout', '-q', '-b', 'rest', 'main')
  commit({ 'src/rest.ts': 'export const r = 1\n' }, 'rest')
  // The rest's green gate lands its exact gated tip (`gatedTip`), here one that also rewrites the culprit's file,
  // so the culprit's own compose on the new base conflicts.
  commit({ 'src/culprit.ts': 'export const c = 2\n' }, 'landed tip rewrites culprit.ts')
  const landedTip = git('rev-parse', 'HEAD')
  git('reset', '-q', '--hard', 'HEAD~1')
  git('checkout', '-q', 'main')

  const gated: string[][] = []
  const gate: GateFn = async req => {
    const { branches } = req
    if (isShort(req)) return { ok: true }
    gated.push(branches)
    const logPath = redLog(stateDir, gated.length)
    return branches.join(',') === 'rest'
      ? { ok: true, logPath, gatedTip: landedTip }
      : { ok: false, logPath }
  }
  // That tip holds a commit of no member, which the real member reviews never let land: they are not what this is about.
  const pass = async () => ({ kind: 'pass', ok: true, note: '' })
  const memberReviews = { member: pass, tip: pass }
  const { s, status } = await runBatch(repo, stateDir, gate, 'busy', { memberReviews })
  assert.deepEqual(
    gated,
    [['culprit', 'rest'], ['rest']],
    'the conflicting culprit never reaches its own gate',
  )
  assert.deepEqual(s.merged, ['rest'])
  assert.equal(git('rev-parse', 'main'), landedTip)
  assert.equal(status('rest'), 'MERGED')
  assert.equal(status('culprit'), 'CONFLICT_DEFERRED')
})

test('rest lands green, then the culprit is already in the landed base: NOOP, no crash', async t => {
  const { repo, stateDir, git, commit } = scratchRepo(t)
  // `rest` builds on `culprit`: landing the rest lands the culprit's commits too.
  git('checkout', '-q', '-b', 'culprit')
  commit({ 'src/culprit.ts': 'export const c = 1\n' }, 'culprit')
  git('checkout', '-q', '-b', 'rest')
  commit({ 'src/rest.ts': 'export const r = 1\n' }, 'rest')
  git('checkout', '-q', 'main')

  const gated: string[][] = []
  const gate: GateFn = async req => {
    const { branches } = req
    if (isShort(req)) return { ok: true }
    gated.push(branches)
    return { ok: branches.join(',') === 'rest', logPath: redLog(stateDir, gated.length) }
  }
  const { s, status } = await runBatch(repo, stateDir, gate)
  assert.deepEqual(
    gated,
    [['culprit', 'rest'], ['rest']],
    'the already-landed culprit never reaches its own gate',
  )
  assert.deepEqual(s.merged, ['rest'])
  assert.equal(git('rev-parse', 'main'), git('rev-parse', 'rest'))
  assert.equal(status('rest'), 'MERGED')
  assert.equal(status('culprit'), 'NOOP')
})

test('gated beside the rest, a culprit whose commits the rest landed is NOOP, never failed', async t => {
  const { repo, stateDir, git, commit } = scratchRepo(t)
  git('checkout', '-q', '-b', 'culprit')
  commit({ 'src/culprit.ts': 'export const c = 1\n' }, 'culprit')
  git('checkout', '-q', '-b', 'rest')
  commit({ 'src/rest.ts': 'export const r = 1\n' }, 'rest')
  git('checkout', '-q', 'main')
  const gated: string[][] = []
  const { promise: culpritGates, resolve: culpritBegins } = Promise.withResolvers<void>()
  const gate: GateFn = async req => {
    const { branches } = req
    if (isShort(req)) return { ok: true }
    gated.push(branches)
    const logPath = redLog(stateDir, gated.length)
    if (branches.join(',') === 'culprit') culpritBegins()
    if (branches.join(',') === 'rest') await culpritGates
    return { ok: branches.join(',') === 'rest', logPath }
  }
  const { s, status } = await runBatch(repo, stateDir, gate, 'room')
  assert.deepEqual(gated, [['culprit', 'rest'], ['rest'], ['culprit']])
  assert.deepEqual(s.merged, ['rest'])
  assert.equal(status('culprit'), 'NOOP')
})
