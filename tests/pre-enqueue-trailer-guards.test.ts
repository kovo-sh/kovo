/**
 * Pre-enqueue commit-trailer step (scripts/lib/pre-enqueue-trailer-guards.mts): the merge gate's
 * commit-message guards (`check-contract-change.ts`, `check-fix-provenance.ts`, `check-verdict-flip.ts`) fail a
 * branch at enqueue, rendered
 * with the gate's `static: <label>` phase so --auto-repair classifies it like a gate bounce. Real guard scripts
 * (the fixture's `scripts/` links this checkout) over a throwaway git repo, plus a real-process
 * `merge-train-queue.mjs enqueue`.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync } from 'node:fs'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { preEnqueueRepo, REPO_ROOT } from './helpers/pre-enqueue-fixture.ts'

type Rec = Record<string, any>
const load = async (rel: string) => (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as Rec
const pre = await load('scripts/lib/pre-enqueue-check.mts')
const guards = await load('scripts/lib/pre-enqueue-trailer-guards.mts')
const phases = await load('scripts/lib/merge-gate-phases.mts')
const results = await load('scripts/lib/kovo-dispatch-results.mjs')
const QUEUE_SCRIPT = join(REPO_ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')
const CORPUS = 'tests/parity/corpus/trailer-fixture.json'
const corpusCase = (confirmed: boolean) =>
  `${JSON.stringify({ id: 'trailer-fixture', expected: { confirmed } }, null, 2)}\n`

const repo = preEnqueueRepo()
repo.commit({ [CORPUS]: corpusCase(true) }, 'test: seed parity corpus case')
after(() => repo.dispose())
const mainSha = repo.git('rev-parse', 'main')

/** `agents/<stream>` forked from main with one commit (main stays checked out); returns the branch + tip. */
function fixture(stream: string, files: Record<string, string>, msg: string) {
  const branch = `agents/${stream}`
  repo.git('checkout', '-q', '-b', branch, 'main')
  const tip = repo.commit(files, msg)
  repo.git('checkout', '-q', 'main')
  return { branch, tip }
}

const check = (branch: string) =>
  pre.runPreEnqueueCheck({ repoRoot: repo.repo, branch, skip: false }, { env: process.env })

describe('pre-enqueue commit-trailer guards', () => {
  it('fails an audit-ID subject without Fixes: under the gate provenance phase, sha in the tail', () => {
    const { branch, tip } = fixture('prov', { 'docs/p.md': 'p\n' }, 'fix(docs): close R3-77 note')
    const r = check(branch)
    assert.equal(r.ok, false, JSON.stringify(r))
    assert.equal(r.reason, 'fix-provenance')
    assert.equal(r.selection, 'commit-trailers')
    assert.equal(r.selected, 0)
    const text = pre.formatPreEnqueueFailure('prov', r)
    assert.match(text, /^worker-gate: FAILED_PHASES=static: fix provenance trailer guard$/m)
    assert.ok(text.includes(tip.slice(0, 8)), text)
    assert.match(text, /Fixes/)
    assert.match(text, /PRE_ENQUEUE_FAIL job=prov reason=fix-provenance selected=0 elapsed_ms=\d+/)
    const [phase] = phases.parseFailedPhases(text)
    assert.equal(phase.label, 'static: fix provenance trailer guard')
    assert.ok(
      phase.tail.some((l: string) => l.includes(tip.slice(0, 8))),
      phase.tail.join('\n'),
    )
    // Same verdict as the gate's own bounce text, and the structured pre-enqueue route agrees.
    const gate = phases.classifyGatePhases(text, { touchesKernel: false })
    assert.deepEqual(gate, { repairable: true, reason: 'static-other' })
    assert.deepEqual(phases.preEnqueueVerdict(r.reason), gate)
    const merge = { preEnqueueReason: r.reason, summary: text }
    assert.deepEqual(results.classifyMergeResult(merge, { touchesKernel: false }), gate)
  })

  it('fails a parity-corpus verdict edit without Verdict-flip: under the gate verdict-flip phase', () => {
    const { branch, tip } = fixture('flip', { [CORPUS]: corpusCase(false) }, 'test: retune case')
    const r = check(branch)
    assert.equal(r.ok, false, JSON.stringify(r))
    assert.equal(r.reason, 'verdict-flip')
    const text = pre.formatPreEnqueueFailure('flip', r)
    assert.match(text, /^worker-gate: FAILED_PHASES=static: verdict-flip & gate-repair guard$/m)
    assert.ok(text.includes(tip.slice(0, 8)), text)
    assert.match(r.firstError, /Verdict-flip/)
  })

  it('fails an un-trailered tunable edit under the gate contract-change phase, missing ID in the error', () => {
    const TUNABLE = 'src/server/trailer-fixture-tunables.ts'
    const tunable = (n: number) => `export const MAX_TRAILER_FIXTURE_HOPS = ${n}\n`
    repo.commit({ [TUNABLE]: tunable(12) }, 'test: seed tunable')
    const base = repo.git('rev-parse', 'main')
    const { branch } = fixture('cc', { [TUNABLE]: tunable(13) }, 'refactor: raise hop ceiling')
    const r = check(branch)
    assert.equal(r.ok, false, JSON.stringify(r))
    assert.equal(r.reason, 'contract-change')
    const text = pre.formatPreEnqueueFailure('cc', r)
    assert.match(text, /^worker-gate: FAILED_PHASES=static: contract-change trailer lint$/m)
    assert.match(r.firstError, /MAX_TRAILER_FIXTURE_HOPS/)
    assert.deepEqual(phases.preEnqueueVerdict(r.reason), {
      repairable: true,
      reason: 'static-other',
    })
    const ok = fixture(
      'cc-ok',
      { [TUNABLE]: tunable(13) },
      'refactor: raise hop ceiling\n\nContract-change: MAX_TRAILER_FIXTURE_HOPS benign fixture retune',
    )
    const deps = { git: results.defaultGit, env: process.env }
    assert.equal(
      guards.runCommitTrailerGuards({ repoRoot: repo.repo, main: base, merged: ok.tip }, deps),
      null,
    )
  })

  it('passes a clean branch (trailered or ID-free commits) and skips guards the tree does not ship', () => {
    const plain = fixture('plain', { 'docs/c.md': 'c\n' }, 'docs: add c')
    const flip = fixture(
      'flip-ok',
      { [CORPUS]: corpusCase(false) },
      'test: retune case\n\nVerdict-flip: trailer-fixture benign canary retune',
    )
    const deps = { git: results.defaultGit, env: process.env }
    for (const { tip } of [plain, flip]) {
      const merged = tip // forked from the current main: the tip is its own merged commit
      assert.equal(
        guards.runCommitTrailerGuards({ repoRoot: repo.repo, main: mainSha, merged }, deps),
        null,
      )
    }
    const bare = preEnqueueRepo()
    try {
      bare.git('rm', '-q', 'scripts') // the fixture's scripts/ link: no guard scripts to run
      bare.commit({}, 'drop gate')
      const base = bare.git('rev-parse', 'HEAD')
      bare.git('checkout', '-q', '-b', 'agents/x')
      const tip = bare.commit({ 'docs/x.md': 'x\n' }, 'fix: R3-78 no trailer')
      const r = guards.runCommitTrailerGuards(
        { repoRoot: bare.repo, main: base, merged: tip },
        deps,
      )
      assert.equal(r, null)
    } finally {
      bare.dispose()
    }
  })

  it('merge-train-queue.mjs enqueue (real process) rejects a missing trailer; --skip-check still skips', () => {
    const { branch } = fixture('enq', { 'docs/e.md': 'e\n' }, 'fix(docs): close R3-79 note')
    const state = join(repo.root, 'state')
    const tmp = join(repo.root, 'tmp')
    mkdirSync(tmp, { recursive: true })
    const env: NodeJS.ProcessEnv = { ...process.env, KOVO_STATE_DIR: state, KOVO_TMPDIR: tmp }
    Object.assign(env, {
      KOVO_POOL_OFF: '1',
      GIT_CONFIG_GLOBAL: '/dev/null',
      GIT_CONFIG_NOSYSTEM: '1',
    })
    for (const k of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'NODE_TEST_CONTEXT'])
      delete env[k]
    const enqueue = (...extra: string[]) =>
      spawnSync(
        process.execPath,
        [QUEUE_SCRIPT, 'enqueue', '--repo', repo.repo, '--branch', branch, ...extra],
        { encoding: 'utf8', env, timeout: 20_000 },
      )
    const rejected = enqueue()
    const out = `${rejected.stdout}\n${rejected.stderr}`
    assert.notEqual(rejected.status, 0, out)
    assert.match(
      out,
      /PRE_ENQUEUE_FAIL branch=agents\/enq sha=\w{12} reason=fix-provenance selected=0/,
    )
    assert.match(out, /worker-gate: FAILED_PHASES=static: fix provenance trailer guard/)
    const skipped = enqueue('--skip-check')
    assert.equal(skipped.status, 0, skipped.stderr)
    assert.match(skipped.stderr, /skipped=--skip-check/)
  })
})
