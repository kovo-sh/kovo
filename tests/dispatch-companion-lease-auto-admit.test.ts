// Companion-file lease admission (COORD-AUTOMATION-UPGRADES a): a leased implement node's unheld companion
// artifacts (plan docs, parity corpus / pins, added tests, unwired baseline, kernel manifest under a kernel opt-in)
// land outside its lease at the one landing gate, even without PRE_ENQUEUE_CHECK; a companion another DAG node or
// active registry worker holds, and every `src/**` file, stay a fail-closed DAG_LEASE_VIOLATION.

import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { appendFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  classifyCompanionAdmission,
  createDagLeaseLedger,
  isCompanionPath,
} from '../scripts/lib/dispatch-lease-overrun.mts'
import { recordReviewerSession } from '../scripts/lib/kernel-reviewer-sessions.mts'

type Rec = Record<string, any> // eslint-disable-line @typescript-eslint/no-explicit-any
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const leaseLib = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'kovo-dispatch-dag-lease.mjs')).href
)) as Rec

const tmp = mkdtempSync(join(tmpdir(), 'kovo-companion-lease-test-'))
after(() => rmSync(tmp, { recursive: true, force: true }))
let seq = 0

const LEASE = ['src/mine/**']
const COMPANIONS = [
  'plans/fx-plan.md',
  'scripts/unwired-baseline.json',
  'tests/fx-new.test.ts',
  'tests/parity/corpus/fx-case.json',
]

/** Temp repo: `main` with a kernel manifest + unwired baseline; `agents/fx` commits `files` on top. */
function fixture(files: readonly string[]) {
  const dir = join(tmp, `r${seq++}`)
  mkdirSync(join(dir, 'scripts'), { recursive: true })
  const git = (...a: string[]) =>
    execFileSync('git', ['-C', dir, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a], {
      encoding: 'utf8',
    }).trim()
  git('init', '-q', '-b', 'main')
  const manifest = { version: 1, files: ['src/server/core/listed.ts'] }
  writeFileSync(join(dir, 'scripts', 'kernel-manifest.json'), JSON.stringify(manifest))
  writeFileSync(join(dir, 'scripts', 'unwired-baseline.json'), '{}\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  const baseSha = git('rev-parse', 'HEAD')
  git('checkout', '-q', '-b', 'agents/fx')
  for (const f of ['src/mine/a.ts', ...files]) {
    mkdirSync(dirname(join(dir, f)), { recursive: true })
    writeFileSync(join(dir, f), `// ${f}\n`)
  }
  git('add', '-A')
  git('commit', '-q', '-m', 'fx work')
  git('checkout', '-q', 'main')
  const stateDir = join(dir, '.state')
  mkdirSync(stateDir)
  return { dir, git, baseSha, stateDir }
}

type Fx = ReturnType<typeof fixture>

function writeRegistry(fx: Fx, workers: Rec | string) {
  const body = typeof workers === 'string' ? workers : JSON.stringify({ version: 1, workers })
  writeFileSync(join(fx.stateDir, 'worker-registry.json'), body)
}

/** A running sibling worker in its own worktree of the same repo, holding `untracked` (uncommitted) files. */
function runningWorker(fx: Fx, stream: string, untracked: readonly string[]) {
  const wt = join(fx.dir, '.wt', stream)
  fx.git('worktree', 'add', '-q', '-b', `agents/${stream}`, wt, 'main')
  for (const f of untracked) {
    mkdirSync(dirname(join(wt, f)), { recursive: true })
    writeFileSync(join(wt, f), 'sibling\n')
  }
  const row = { stream, worktree: wt, branch: `agents/${stream}`, mode: 'implement' }
  return { ...row, pid: process.pid, status: 'running', startedAt: new Date().toISOString() }
}

interface LandOpts {
  sibling?: string[]
  planJob?: Rec
  checked?: boolean
  lease?: string[]
  /** Files the sibling DAG node `sb` was already observed touching this run. */
  observed?: string[]
}

/** Run the one landing gate for `agents/fx` (DAG known, PRE_ENQUEUE_CHECK skipped unless `checked`). */
async function land(fx: Pick<Fx, 'dir' | 'baseSha' | 'stateDir'>, o: LandOpts = {}) {
  const lease = o.lease ?? LEASE
  const planJob = {
    stream: 'fx',
    branch: 'agents/fx',
    mode: 'implement',
    lease,
    ...o.planJob,
  }
  const dag = [
    { id: 'fx', job: planJob, lease },
    { id: 'sb', job: { stream: 'sb', mode: 'implement' }, lease: o.sibling ?? ['src/sib/**'] },
  ]
  const plan = { repoRoot: fx.dir, baseSha: fx.baseSha, targetBranch: null, jobs: [planJob] }
  const ledger = createDagLeaseLedger()
  if (o.observed) ledger.observe('sb', o.observed)
  const overrun = leaseLib.landingOverrun({ dag, noPreEnqueueCheck: !o.checked }, ledger)
  const lines: string[] = []
  const env = { ...process.env, KOVO_STATE_DIR: fx.stateDir }
  const gate = { say: (l: string) => lines.push(l), env, overrun }
  let landed = 0
  const row = { stream: 'fx', branch: 'agents/fx', exit: 0 }
  const r = await leaseLib.landWithLeaseGate(row, planJob, plan, gate, () => {
    landed++
    return { ...row, merge: { exit: 0 } }
  })
  const audit = leaseLib.auditNodeLease({ lease, job: planJob }, plan, undefined, ledger)
  return { r, landed, log: lines.join('\n'), audit }
}

describe('companion lease auto-admission at the landing gate', () => {
  it('(a) unleased, unheld companion files land without PRE_ENQUEUE_CHECK', async () => {
    const fx = fixture(COMPANIONS)
    const self = { stream: 'fx', worktree: fx.dir, branch: 'agents/fx', mode: 'implement' }
    const other = runningWorker(fx, 'sb', ['src/sib/b.ts'])
    writeRegistry(fx, { fx: { ...self, pid: process.pid, status: 'running' }, sb: other })
    const h = await land(fx)
    assert.equal(h.landed, 1, h.log)
    assert.equal(h.r.exit, 0)
    assert.match(
      h.log,
      new RegExp(`COMPANION_LEASE_AUTO_ADMITTED job=fx count=4 files=${COMPANIONS.join(',')}`),
    )
    assert.doesNotMatch(h.log, /DAG_LEASE_VIOLATION|DAG_LEASE_OVERRUN_AUTO_ENQUEUED/)
    assert.equal(h.audit.ok, true, 'the post-run audit honors the admitted companions')
  })

  it('(b) a companion a sibling DAG node leases by name fails closed', async () => {
    const fx = fixture(['plans/fx-plan.md'])
    const h = await land(fx, { sibling: ['src/sib/**', 'plans/fx-plan.md'], checked: true })
    assert.equal(h.landed, 0)
    assert.equal(h.r.exit, 1)
    assert.match(h.log, /COMPANION_LEASE_HELD job=fx held=plans\/fx-plan\.md:sb/)
    assert.match(h.log, /DAG_LEASE_VIOLATION job=fx .*reason=sibling_collision/)
    assert.doesNotMatch(h.log, /COMPANION_LEASE_AUTO_ADMITTED/)
  })

  it('(b) a companion an active registry worker holds fails closed', async () => {
    const fx = fixture(['tests/parity/corpus/fx-case.json', 'plans/fx-plan.md'])
    writeRegistry(fx, { rw: runningWorker(fx, 'rw', ['tests/parity/corpus/fx-case.json']) })
    for (const checked of [false, true]) {
      const h = await land(fx, { checked }) // a passed PRE_ENQUEUE_CHECK's overrun rule is no bypass
      assert.equal(h.landed, 0, h.log)
      assert.match(
        h.log,
        /COMPANION_LEASE_HELD job=fx held=tests\/parity\/corpus\/fx-case\.json:rw/,
      )
      assert.match(h.log, /DAG_LEASE_VIOLATION job=fx .*reason=sibling_collision/)
      assert.doesNotMatch(h.log, /COMPANION_LEASE_AUTO_ADMITTED|DAG_LEASE_OVERRUN_AUTO_ENQUEUED/)
      assert.equal(h.audit.ok, false)
    }
  })

  it('an unreadable registry or an unknown DAG admits no companion', async () => {
    const fx = fixture(['plans/fx-plan.md'])
    writeRegistry(fx, '{not json')
    const h = await land(fx)
    assert.equal(h.landed, 0)
    assert.match(
      h.log,
      /COMPANION_LEASE_ADMISSION_BLOCKED job=fx reason=active_registry_unreadable/,
    )
    const r = classifyCompanionAdmission({ ...pure, siblings: null, outOfLease: ['plans/x.md'] })
    assert.deepEqual(r.blocked, 'dag_siblings_unknown')
    assert.deepEqual(r.admitted, [])
  })

  it('(c) an unleased src/** file still fails closed with lease-violation', async () => {
    const fx = fixture(['plans/fx-plan.md', 'src/server/x.ts'])
    const h = await land(fx)
    assert.equal(h.landed, 0)
    assert.equal(h.r.exit, 1)
    assert.match(
      h.log,
      /DAG_LEASE_VIOLATION job=fx .*lease-violation \(2 file\(s\) outside lease\)/,
    )
    assert.match(h.r.detail, /src\/server\/x\.ts/)
    assert.doesNotMatch(h.log, /COMPANION_LEASE_AUTO_ADMITTED|DAG_LEASE_OVERRUN_AUTO_ENQUEUED/)
  })

  it('the kernel manifest is a companion only under a kernel opt-in', async () => {
    const plain = await land(fixture(['scripts/kernel-manifest.json']))
    assert.equal(plain.landed, 0)
    const optIn = await land(fixture(['scripts/kernel-manifest.json']), {
      planJob: { allowKernel: true },
    })
    assert.equal(optIn.landed, 1, optIn.log)
    assert.match(optIn.log, /COMPANION_LEASE_AUTO_ADMITTED job=fx count=1 .*kernel-manifest\.json/)
  })
})

const KERNEL_FILE = 'src/server/core/listed.ts'
const PIN_REGISTRY = 'tests/kernel-parity-pin.test.ts'
const REVIEW_ID = 'r305-review-fx-1'
const REVIEWER = 'claude-opus-5-5'
const KERNEL_LEASE = ['src/mine/**', KERNEL_FILE, 'tests/parity/corpus/r305-fx-*.json']
const REVIEWER_FILES = [
  KERNEL_FILE,
  PIN_REGISTRY,
  `tests/parity/corpus/${REVIEW_ID}.json`,
  `tests/parity/pin-signatures/${REVIEW_ID}.json`,
]
const reviewerTrailers = (extra = '') => `Author-model: ${REVIEWER}${extra}`

/**
 * Kernel-lane temp repo: `main` holds a manifest listing KERNEL_FILE plus the append-only PIN_REGISTRY; `agents/fx`
 * gets the worker's commit, then each `commit()` call appends one more commit (message + file writes / appends).
 */
function kernelFixture() {
  const dir = join(tmp, `k${seq++}`)
  const git = (...a: string[]) =>
    execFileSync('git', ['-C', dir, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a], {
      encoding: 'utf8',
    }).trim()
  const write = (files: Record<string, string>, append: boolean) => {
    for (const [f, body] of Object.entries(files)) {
      mkdirSync(dirname(join(dir, f)), { recursive: true })
      if (append) appendFileSync(join(dir, f), body)
      else writeFileSync(join(dir, f), body)
    }
  }
  mkdirSync(dir, { recursive: true })
  git('init', '-q', '-b', 'main')
  write(
    {
      'scripts/kernel-manifest.json': JSON.stringify({ version: 1, files: [KERNEL_FILE] }),
      [KERNEL_FILE]: 'export const k = 1\n',
      [PIN_REGISTRY]: "test('pin a', () => {})\ntest('pin b', () => {})\n",
    },
    false,
  )
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  const baseSha = git('rev-parse', 'HEAD')
  git('checkout', '-q', '-b', 'agents/fx')
  /** One commit on agents/fx: `writes` replace files, `appends` append to them. */
  const commit = (
    msg: string,
    writes: Record<string, string>,
    appends: Record<string, string> = {},
  ) => {
    write(writes, false)
    write(appends, true)
    git('add', '-A')
    git('commit', '-q', '--allow-empty', '-m', msg)
  }
  commit('worker: tighten the kernel predicate', {
    'src/mine/a.ts': 'export const a = 1\n',
    [KERNEL_FILE]: 'export const k = 2\n',
  })
  const stateDir = join(dir, '.state')
  mkdirSync(stateDir)
  const done = () => git('checkout', '-q', 'main')
  return { dir, git, baseSha, stateDir, commit, done }
}

/**
 * The independent R3-05 review pass: the reviewer's pin commit, then the host's `Reviewed-by:` trailer commit; the
 * host records the session range (kovo-dispatch-kernel-review.mjs `runReviewPass`) unless `record: false`.
 */
function reviewPass(
  kx: ReturnType<typeof kernelFixture>,
  opts: { pinTrailers?: string; record?: boolean } = {},
) {
  const from = kx.git('rev-parse', 'HEAD')
  const pin = JSON.stringify({ id: REVIEW_ID, side: 'fp', expected: { confirmed: false } })
  kx.commit(
    `test(parity): rejecting FP pin ${REVIEW_ID}\n\n${opts.pinTrailers ?? reviewerTrailers()}`,
    {
      [`tests/parity/corpus/${REVIEW_ID}.json`]: pin,
      [`tests/parity/pin-signatures/${REVIEW_ID}.json`]: JSON.stringify({ id: REVIEW_ID }),
      [KERNEL_FILE]: 'export const k = 3 // reviewer tightened\n',
    },
    { [PIN_REGISTRY]: `test('${REVIEW_ID}', () => {})\n` },
  )
  kx.commit(
    `review: R3-05 pass\n\nReviewed-by: ${REVIEWER} ${REVIEW_ID}\n${reviewerTrailers()}`,
    {},
  )
  if (opts.record === false) return
  const session = { branch: 'agents/fx', from, to: kx.git('rev-parse', 'HEAD') }
  recordReviewerSession({ ...process.env, KOVO_STATE_DIR: kx.stateDir }, session, () => {})
}

describe('R3-05 reviewer commits and the append-only pin registry at the landing gate', () => {
  const kernelJob = { kernelReview: true, allowKernel: true }

  it('(a) reviewer-only pins + the pin registry are auto-admitted beside a sibling registry claim', async () => {
    const kx = kernelFixture()
    reviewPass(kx)
    kx.done()
    // The worker's lease names its own kernel file and r305-fx-* pins, never the reviewer's r305-review-* case.
    const sibling = ['src/sib/**', PIN_REGISTRY]
    const h = await land(kx, { lease: KERNEL_LEASE, planJob: kernelJob, sibling })
    assert.equal(h.landed, 1, h.log)
    assert.equal(h.r.exit, 0)
    const admitted = REVIEWER_FILES.filter(f => f !== KERNEL_FILE).sort()
    const line = `R3_05_REVIEWER_LEASE_AUTO_ADMITTED job=fx count=3 files=${admitted.join(',')}`
    assert.ok(h.log.includes(line), h.log)
    assert.doesNotMatch(
      h.log,
      /DAG_LEASE_VIOLATION|DAG_LEASE_OVERRUN_AUTO_ENQUEUED|COMPANION_LEASE/,
    )
    assert.equal(h.audit.ok, true, 'the post-run audit honors the admitted reviewer output')
  })

  it('(a) a kernel file only the reviewer tightened lands outside a narrow worker lease', async () => {
    const kx = kernelFixture()
    reviewPass(kx)
    kx.done()
    // The worker touched KERNEL_FILE too: it is NOT reviewer-only, so a lease without it stays strict.
    const narrow = await land(kx, { lease: ['src/mine/**'], planJob: kernelJob })
    assert.equal(narrow.landed, 0, narrow.log)
    assert.match(narrow.log, /DAG_LEASE_VIOLATION job=fx .*src\/server\/core\/listed\.ts/)
    const ky = kernelFixture()
    ky.git('reset', '-q', '--hard', 'HEAD~1') // drop the worker commit: only the reviewer edits the kernel file
    ky.commit('worker: in-lease change', { 'src/mine/a.ts': 'export const a = 1\n' })
    reviewPass(ky)
    ky.done()
    const h = await land(ky, { lease: ['src/mine/**'], planJob: kernelJob })
    assert.equal(h.landed, 1, h.log)
    assert.match(h.log, /R3_05_REVIEWER_LEASE_AUTO_ADMITTED job=fx count=4 /)
    assert.match(h.log, /files=[^\n]*src\/server\/core\/listed\.ts/)
  })

  it('the same files from commits without a valid reviewer attestation keep the strict rule', async () => {
    for (const forged of ['Author-model: gpt-5', '']) {
      const kx = kernelFixture()
      kx.git('reset', '-q', '--hard', 'HEAD~1')
      kx.commit('worker: in-lease change', { 'src/mine/a.ts': 'export const a = 1\n' })
      reviewPass(kx, { pinTrailers: forged })
      kx.done()
      const h = await land(kx, { lease: ['src/mine/**'], planJob: kernelJob })
      assert.equal(h.landed, 0, `${forged}: ${h.log}`)
      assert.match(h.log, /DAG_LEASE_VIOLATION job=fx /)
      assert.doesNotMatch(h.log, /R3_05_REVIEWER_LEASE_AUTO_ADMITTED/)
    }
  })

  it('an --allow-kernel-only job runs no review: its reviewer-attested kernel edits stay strict', async () => {
    const kx = kernelFixture()
    kx.git('reset', '-q', '--hard', 'HEAD~1')
    kx.commit('worker: in-lease change', { 'src/mine/a.ts': 'export const a = 1\n' })
    reviewPass(kx)
    kx.done()
    for (const planJob of [{ allowKernel: true }, { kernelReview: true }]) {
      const h = await land(kx, { lease: ['src/mine/**'], planJob })
      assert.equal(h.landed, 0, `${JSON.stringify(planJob)}: ${h.log}`)
      assert.match(h.log, /DAG_LEASE_VIOLATION job=fx .*src\/server\/core\/listed\.ts/)
      assert.doesNotMatch(h.log, /R3_05_REVIEWER_LEASE_AUTO_ADMITTED/)
    }
  })

  it('a same-model worker commit below the recorded reviewer session is never reviewer output', async () => {
    const kx = kernelFixture()
    kx.git('reset', '-q', '--hard', 'HEAD~1')
    // The worker carries the sanctioned `Author-model: claude-opus-5-5` (Opus reviewing Opus) directly below the pin.
    kx.commit(`worker: edit the kernel file\n\n${reviewerTrailers()}`, {
      'src/mine/a.ts': 'export const a = 1\n',
      [KERNEL_FILE]: 'export const k = 2 // worker\n',
    })
    reviewPass(kx)
    kx.done()
    const h = await land(kx, { lease: ['src/mine/**'], planJob: kernelJob })
    assert.equal(h.landed, 0, h.log)
    assert.match(h.log, /DAG_LEASE_VIOLATION job=fx .*src\/server\/core\/listed\.ts/)
  })

  it('reviewer trailers without a host-recorded session admit nothing', async () => {
    const kx = kernelFixture()
    kx.git('reset', '-q', '--hard', 'HEAD~1')
    kx.commit('worker: in-lease change', { 'src/mine/a.ts': 'export const a = 1\n' })
    reviewPass(kx, { record: false })
    kx.done()
    const h = await land(kx, { lease: ['src/mine/**'], planJob: kernelJob })
    assert.equal(h.landed, 0, h.log)
    assert.doesNotMatch(h.log, /R3_05_REVIEWER_LEASE_AUTO_ADMITTED/)
  })

  it('(b) two sibling kernel jobs appending distinct pins to the registry never sibling_collide', async () => {
    const kx = kernelFixture()
    kx.commit('worker: register my pin', {}, { [PIN_REGISTRY]: "test('pin fx', () => {})\n" })
    const sb = runningWorker(kx as unknown as Fx, 'sb', [])
    appendFileSync(join(sb.worktree, PIN_REGISTRY), "test('pin sb', () => {})\n")
    writeRegistry(kx as unknown as Fx, { sb })
    kx.done()
    const h = await land(kx, {
      lease: KERNEL_LEASE,
      planJob: kernelJob,
      sibling: ['src/sib/**', PIN_REGISTRY],
      observed: [PIN_REGISTRY],
    })
    assert.equal(h.landed, 1, h.log)
    assert.match(
      h.log,
      /COMPANION_LEASE_AUTO_ADMITTED job=fx count=1 files=tests\/kernel-parity-pin/,
    )
    assert.doesNotMatch(h.log, /sibling_collision|COMPANION_LEASE_HELD/)
  })

  it('(b) a branch that rewrites registry lines is not append-only: a sibling claim still holds it', async () => {
    const kx = kernelFixture()
    kx.commit('worker: rewrite a pin', { [PIN_REGISTRY]: "test('pin a', () => {})\n" })
    kx.done()
    const h = await land(kx, { lease: KERNEL_LEASE, planJob: kernelJob, observed: [PIN_REGISTRY] })
    assert.equal(h.landed, 0, h.log)
    assert.match(
      h.log,
      /COMPANION_LEASE_HELD job=fx held=tests\/kernel-parity-pin\.test\.ts:dag-observed/,
    )
    assert.match(h.log, /DAG_LEASE_VIOLATION job=fx .*reason=sibling_collision/)
  })

  it('(c) a Reviewed-by worker commit touching an out-of-lease src/server file still fails closed', async () => {
    const kx = kernelFixture()
    reviewPass(kx)
    kx.commit(
      `worker: sneak a source edit\n\nReviewed-by: ${REVIEWER} ${REVIEW_ID}\n${reviewerTrailers()}`,
      { 'src/server/x.ts': 'export const x = 1\n' },
    )
    kx.done()
    const h = await land(kx, { lease: KERNEL_LEASE, planJob: kernelJob })
    assert.equal(h.landed, 0, h.log)
    assert.equal(h.r.exit, 1)
    assert.match(h.log, /DAG_LEASE_VIOLATION job=fx .*src\/server\/x\.ts/)
    assert.equal(h.audit.ok, false)
  })
})

const pure = {
  stream: 'fx',
  outOfLease: [] as string[],
  siblings: [{ stream: 'sb', lease: ['tests/**'] }] as { stream: string; lease: string[] }[] | null,
  observedByOthers: new Set<string>(),
  activeHolds: new Map<string, string[]>(),
  kernelFiles: [] as string[],
  kernelOptIn: false,
  added: new Set<string>(),
  appendOnly: new Set<string>(),
  inLease: (f: string, lease: readonly string[]) =>
    lease.some(g => f === g || f.startsWith(g.replace('**', ''))),
}

describe('classifyCompanionAdmission', () => {
  it('admits only listed companions; modified tests and source keep the strict rule', () => {
    const added = new Set(['tests/new.test.ts'])
    assert.equal(isCompanionPath('tests/new.test.ts', { added, kernelOptIn: false }), true)
    assert.equal(isCompanionPath('tests/old.test.ts', { added, kernelOptIn: false }), false)
    assert.equal(isCompanionPath('src/server/a.ts', { added, kernelOptIn: true }), false)
    assert.equal(
      isCompanionPath('tests/kernel-parity-pin.test.ts', { added, kernelOptIn: false }),
      true,
    )
    const outOfLease = ['tests/new.test.ts', 'tests/parity/pin-signatures/p.json', 'src/a.ts']
    const r = classifyCompanionAdmission({ ...pure, outOfLease, added })
    assert.deepEqual(r.admitted, ['tests/new.test.ts'])
    assert.deepEqual(r.held, [{ file: 'tests/parity/pin-signatures/p.json', holders: ['sb'] }])
    assert.deepEqual(r.rest, ['tests/parity/pin-signatures/p.json', 'src/a.ts'])
  })

  it('a DAG-observed or registry-held companion is held; a kernel-lane companion needs the opt-in', () => {
    const r = classifyCompanionAdmission({
      ...pure,
      siblings: [],
      outOfLease: ['plans/a.md', 'plans/b.md', 'tests/kernel-parity-pin.test.ts'],
      observedByOthers: new Set(['plans/a.md']),
      activeHolds: new Map([['plans/b.md', ['w1']]]),
      kernelFiles: ['tests/kernel-parity-pin.test.ts'],
    })
    assert.deepEqual(r.admitted, [])
    assert.deepEqual(
      r.held.map(h => h.holders),
      [['dag-observed'], ['w1']],
    )
    const kernel = ['scripts/kernel-manifest.json']
    const optIn = {
      ...pure,
      siblings: [],
      outOfLease: kernel,
      kernelFiles: kernel,
      kernelOptIn: true,
    }
    assert.deepEqual(classifyCompanionAdmission(optIn).admitted, kernel)
    const unread = classifyCompanionAdmission({ ...optIn, kernelFiles: null })
    assert.equal(unread.blocked, 'kernel_manifest_unreadable')
  })
})
