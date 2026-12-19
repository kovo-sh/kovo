/**
 * RECALL-GT-TURBO d: the rep12 Proof-GT cohort (`~/runs/proof-gt-rep12-latest.json`) feeds the value-stream DBR view,
 * the cluster-to-backlog default input, and the drainer's buffer auto-feed, always labelled so the rep12 ceiling is
 * never conflated with the stale 45-app one. Hermetic: every HOME / state dir is a tmp dir.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, utimesSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { autoFeedProofGt } from '../scripts/lib/coord-backlog-drainer-autofeed.mts'
import { readBacklog, writeFileAtomic, type BacklogItem } from '../scripts/lib/coord-backlog.mts'
import {
  cohortOfInput,
  proofGtBufferStarved,
  proofGtFeedInput,
} from '../scripts/lib/value-stream-dbr-cohort.mts'

const REPO = fileURLToPath(new URL('..', import.meta.url))
const DBR = join(REPO, 'scripts', 'value-stream-dbr.mts')
const CLUSTER = join(REPO, 'scripts', 'proof-gt-cluster-to-backlog.mts')
const BINDING = 'src/server/verify/coding-prove/prove-object-binding-facts.ts'
const CHOREO = 'src/server/verify/coding-prove/prove-tenant-choreography.ts'

const miss = (id: string, app: string, rejectedBy: string) => ({
  id,
  app,
  verdict: 'BLOCKED_KERNEL_OR_SDK',
  rejectedBy,
})
/** rep12: 20/110 = 18.2%, three mapped miss clusters (two share one owning module). */
const REP12 = {
  provable0fp: 20,
  totalFindings: 110,
  ceilingPct: (100 * 20) / 110,
  fpP0: 0,
  appCount: 12,
  cases: [
    miss('r1', 'app-a', 'victim_object_binding_missing'),
    miss('r2', 'app-b', 'victim_object_binding_missing'),
    miss('r3', 'app-a', 'setup_rejected_non2xx'),
    miss('r4', 'app-b', 'setup_rejected_non2xx'),
    miss('r5', 'app-c', 'setup_rejected_non2xx'),
    miss('r6', 'app-c', 'missing_host_victim_canary'),
    { id: 'r7', app: 'app-a', verdict: 'PROVABLE_0FP' },
  ],
}
/** The stale 45-app snapshot: 9/111 = 8.1%. */
const LEGACY = {
  provable0fp: 9,
  totalFindings: 111,
  ceilingPct: (100 * 9) / 111,
  fpP0: 0,
  appCount: 45,
  cases: [miss('l1', 'app-z', 'xss_no_sink_witness'), miss('l2', 'app-y', 'xss_no_sink_witness')],
}

const row = (id: string, o: Partial<BacklogItem>): BacklogItem => ({
  id,
  source: 'defensive-qa',
  track: 'recall',
  priority: 'p0',
  urgency: 'pull',
  summary: 'Fixture row.',
  files: [`notes/${id}.md`],
  status: 'open',
  createdAt: '2026-12-01T00:00:00.000Z',
  updatedAt: '2026-12-01T00:00:00.000Z',
  ...o,
})

function home(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'dbr-rep12-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  mkdirSync(join(dir, 'runs'))
  const state = join(dir, 'state')
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: dir,
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: join(dir, 'gate'),
    KOVO_PROOF_GT_REP12_LATEST: '',
    KOVO_PROOF_GT_LATEST: '',
  }
  const rep12 = join(dir, 'runs', 'proof-gt-rep12-latest.json')
  const legacy = join(dir, 'runs', 'proof-gt-latest.json')
  const put = (path: string, doc: unknown, mtimeSec: number) => {
    writeFileSync(path, typeof doc === 'string' ? doc : JSON.stringify(doc))
    utimesSync(path, mtimeSec, mtimeSec)
  }
  const backlog = join(state, 'coord-backlog.jsonl')
  const rows = (items: BacklogItem[]) =>
    writeFileAtomic(backlog, items.map(r => `${JSON.stringify(r)}\n`).join(''))
  const spawn = (script: string, ...args: string[]) =>
    spawnSync(process.execPath, [script, ...args], { encoding: 'utf8', env, cwd: REPO })
  return { dir, env, rep12, legacy, put, backlog, rows, spawn }
}

test('cohort resolver: rep12 preferred when present, legacy otherwise; buffer starvation over ready rows', t => {
  const { env, rep12, legacy, put } = home(t)
  assert.deepEqual(proofGtFeedInput(env), { cohort: 'legacy', path: legacy })
  put(rep12, REP12, 1_000)
  assert.deepEqual(proofGtFeedInput(env), { cohort: 'rep12', path: rep12 })
  assert.equal(cohortOfInput(rep12, env), 'rep12')
  assert.equal(cohortOfInput(legacy, env), 'legacy')
  assert.equal(cohortOfInput(join(env.HOME ?? '', 'other.json'), env), 'explicit')
  const moved = join(env.HOME ?? '', 'moved-rep12.json')
  assert.equal(proofGtFeedInput({ ...env, KOVO_PROOF_GT_REP12_LATEST: moved }).cohort, 'legacy')

  assert.equal(proofGtBufferStarved([]), true)
  assert.equal(proofGtBufferStarved([row('qa', { track: 'qa' })]), true)
  assert.equal(proofGtBufferStarved([row('done', { status: 'done' })]), true)
  assert.equal(proofGtBufferStarved([row('ready', {})]), false)
  // A ready row whose lease a claim already holds is not buffer.
  const held = row('held', { files: [BINDING] })
  assert.equal(
    proofGtBufferStarved([held, row('claim', { status: 'claimed', files: [BINDING] })]),
    true,
  )
})

test('value-stream-dbr (real process): rep12 ceiling is labelled and never conflated with the 45-app one', t => {
  const { env, rep12, legacy, put, spawn } = home(t)
  put(legacy, LEGACY, 2_000) // the stale snapshot is even newer on disk: rep12 still wins
  put(rep12, REP12, 1_000)
  const r = spawn(DBR, '--json')
  assert.equal(r.status, 0, r.stderr)
  const dbr = JSON.parse(r.stdout)
  assert.equal(dbr.proofGtCohort.cohort, 'rep12')
  assert.match(
    dbr.proofGtCohort.label,
    /^rep12 20\/110=18\.2% 12 apps `proof-gt-rep12-latest\.json`$/,
  )
  const stage = dbr.stageLeverage.find((s: { stage: string }) => s.stage === 'proof_gt_ceiling')
  assert.equal(stage.rate.value, 20 / 110)
  assert.match(stage.rate.source, /\[cohort=rep12\]$/)

  const md = spawn(DBR)
  assert.equal(md.status, 0, md.stderr)
  const facts = md.stdout.split('\n')[0]
  assert.match(facts, / · proof_gt_cohort=rep12 20\/110=18\.2% 12 apps /)
  assert.ok(!md.stdout.includes('8.1%'), 'the stale 45-app ceiling never renders beside rep12')
  assert.match(md.stdout, /^- Proof-GT cohort: rep12 /m)

  rmSync(rep12)
  const old = JSON.parse(spawn(DBR, '--json').stdout)
  assert.equal(old.proofGtCohort.cohort, 'legacy')
  assert.match(old.proofGtCohort.label, /^legacy 9\/111=8\.1% 45 apps /)

  put(rep12, '{not json', 3_000)
  const bad = spawn(DBR, '--json')
  assert.equal(bad.status, 1)
  assert.match(bad.stderr, /proof-gt-rep12-latest\.json` \(cohort rep12\): not JSON/)
})

test('cluster-to-backlog (real process): rep12 default input, no duplicate of in-flight module leases', t => {
  const { dir, rep12, legacy, put, backlog, rows, spawn } = home(t)
  put(legacy, LEGACY, 1_000)
  put(rep12, REP12, 1_000)
  // A running C105 stream already holds the object-binding module.
  rows([row('c105-w1-binding', { status: 'claimed', claimedBy: 'n1', files: [BINDING] })])
  const out = join(dir, 'briefs')
  const r = spawn(CLUSTER, '--json', '--out-dir', out)
  assert.equal(r.status, 0, r.stderr)
  const report = JSON.parse(r.stdout)
  assert.equal(report.cohort, 'rep12')
  const outcome = (id: string) =>
    report.clusters.find((c: { id: string }) => c.id === id)?.outcome as Record<string, unknown>
  assert.deepEqual(outcome('pgt-blocked-victim_object_binding_missing'), {
    kind: 'skipped',
    reason: 'lease_in_flight',
    detail: 'c105-w1-binding',
  })
  assert.deepEqual(outcome('pgt-blocked-setup_rejected_non2xx'), {
    kind: 'direct',
    action: 'added',
    module: CHOREO,
  })
  // The lower-ranked cluster on the same owning module is not filed twice in one run.
  assert.deepEqual(outcome('pgt-blocked-missing_host_victim_canary'), {
    kind: 'skipped',
    reason: 'lease_in_flight',
    detail: 'pgt-blocked-setup_rejected_non2xx',
  })
  assert.ok(!r.stdout.includes('xss_no_sink_witness'), 'the legacy cohort is not read')
  assert.deepEqual(
    readBacklog(backlog).map(i => [i.id, i.track, i.status]),
    [
      ['c105-w1-binding', 'recall', 'claimed'],
      ['pgt-blocked-setup_rejected_non2xx', 'recall', 'open'],
    ],
  )
  // Idempotent re-run.
  const again = JSON.parse(spawn(CLUSTER, '--json', '--out-dir', out).stdout)
  assert.equal(again.added, 0)
  const text = spawn(CLUSTER, '--dry-run', '--out-dir', out)
  assert.match(text.stdout, /^proof-gt-cluster: cohort=rep12 7 cases, /)
})

test('drainer auto-feed: per-cohort cursors; a newer rep12 refeeds, the legacy cursor survives', t => {
  const { rep12, legacy, put, backlog, env } = home(t)
  const statePath = join(env.KOVO_STATE_DIR ?? '', 'drainer-state.json')
  put(legacy, LEGACY, 1_000)
  const first = autoFeedProofGt(env, { dryRun: false })
  assert.deepEqual([first.kind, first.cohort], ['fed', 'legacy'])

  put(rep12, REP12, 500) // older than the legacy cursor: a different cohort, so it still feeds
  const fed = autoFeedProofGt(env, { dryRun: false })
  assert.deepEqual([fed.kind, fed.cohort, fed.kind === 'fed' && fed.added], ['fed', 'rep12', 2])
  const doc = JSON.parse(readFileSync(statePath, 'utf8'))
  assert.equal(doc.proofGtLatestMtimeMs, 1_000_000)
  assert.equal(doc.proofGtRep12MtimeMs, 500_000)
  assert.equal(autoFeedProofGt(env, { dryRun: false }).kind, 'current')

  put(rep12, REP12, 4_000)
  const refed = autoFeedProofGt(env, { dryRun: false })
  assert.deepEqual([refed.kind, refed.kind === 'fed' && refed.added], ['fed', 0])
  assert.equal(
    readBacklog(backlog).filter(i => i.id.startsWith('pgt-')).length,
    3,
    'legacy xss row + two rep12 rows (one per owning module), no duplicates',
  )
})
