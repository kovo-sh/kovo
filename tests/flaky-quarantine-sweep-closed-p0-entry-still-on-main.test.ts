/**
 * QA ee3c5c827: a QUARANTINE-EXPIRY P0 closed while its tests/QUARANTINE.json entries were still on main — landing
 * closed it by owner branch / trailer, the sweep then saw a non-open P0 and only logged, and the ledger fold kept it
 * closed — so the 24h expiry turned the gates red. Every close / classify decision routes through ONE predicate,
 * quarantineResolvedOnMain: landing skips the close while an entry is on main, a close row carries the predicate's
 * verdict, and a closed P0 whose entries are still on main re-opens as a fresh attempt.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { type FlakyRow, appendFlakyRows, flakyStream } from '../scripts/lib/flaky-test-ledger.mts'
import {
  type QuarantineGen,
  classifyQuarantineGen,
  flakyEscalationP0Id,
  quarantineResolvedOnMain,
  runQuarantineSweep,
} from '../scripts/lib/flaky-quarantine-sweep.mts'
import { closeLandedFixes, p0Stream } from '../scripts/lib/post-merge-p0-dispatch.mts'
import * as ledger from '../scripts/lib/post-merge-review-ledger.mts'
import { quarantineDocOf } from './helpers/quarantine-doc.ts'

const T = 'tests/patch-repair-loop-gate6.test.ts'
const H = 3_600_000
const T0 = Date.parse('2026-12-15T13:15:00.000Z')
const EXPIRES = new Date(T0 + 24 * H).toISOString()
const MAIN = 'a'.repeat(40)
const GEN: QuarantineGen = {
  test: T,
  quarantinedAt: new Date(T0).toISOString(),
  expiresAt: EXPIRES,
  cases: ['gate6 race'],
}
const ID = flakyEscalationP0Id(T, EXPIRES)
const ON_MAIN = quarantineDocOf([GEN])
const LEFT_MAIN = quarantineDocOf([])
const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@example.invalid',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@example.invalid',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

const finding = (ruleId: string, id = ID): ledger.FindingRecord => ({
  kind: 'finding',
  id,
  reviewId: `flaky-quarantine-${flakyStream(T)}`,
  severity: 'P0',
  ruleId,
  file: T,
  line: null,
  edge: null,
  proof: 'auto-quarantine entries expire',
  branch: null,
  blame: `auto-quarantine ${T} expires ${EXPIRES}`,
  landed: [],
  base: MAIN,
  head: MAIN,
  status: 'open',
  ts: new Date(T0).toISOString(),
})
const fold = (file: string) => ledger.foldLedger(ledger.readLedger(file).records).findings

function state(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-flaky-closed-p0-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

test('the predicate: resolved only when none of the generation entries remain on main', () => {
  const f = finding(ledger.QUARANTINE_EXPIRY_RULE)
  assert.equal(quarantineResolvedOnMain(f, ON_MAIN), false)
  assert.equal(quarantineResolvedOnMain(f, LEFT_MAIN), true)
  const later = { ...GEN, expiresAt: new Date(T0 + 30 * H).toISOString() }
  assert.equal(
    quarantineResolvedOnMain(f, quarantineDocOf([later])),
    true,
    'a later generation is its own P0',
  )
})

test('classify: a closed P0 whose entries are still on main re-opens (never escalated-filed / fixed)', () => {
  const st = classifyQuarantineGen({
    key: { test: T, expiresAt: EXPIRES },
    mainQuarantine: ON_MAIN,
    rows: [],
    p0: 'closed',
    nowMs: T0 + H,
    ownerLive: () => false,
  })
  assert.equal(st.kind, 'escalated')
  assert.deepEqual(st.kind === 'escalated' && st.filed, { kind: 'due', reason: 'reopened' })
})

test('sweep: a legacy-closed P0 with its entries on main is re-filed, the fold re-opens it, then it closes', async t => {
  const stateDir = state(t)
  const file = ledger.ledgerPath(stateDir)
  ledger.appendLedger(file, [finding(ledger.QUARANTINE_EXPIRY_RULE)])
  // The pre-predicate close (no verdict on disk): landing closed it while the entries were still on main.
  writeFileSync(
    file,
    `${JSON.stringify({ kind: 'close', id: ID, by: 'f'.repeat(40), ts: EXPIRES })}\n`,
    {
      flag: 'a',
    },
  )
  const rows: FlakyRow[] = [
    {
      kind: 'flaky_escalated',
      test: T,
      expiresAt: EXPIRES,
      p0Id: ID,
      reason: 'deadline',
      ts: EXPIRES,
    },
  ]
  appendFlakyRows(stateDir, rows)
  assert.deepEqual(
    fold(file).map(f => f.status),
    ['closed'],
  )
  const world = { doc: ON_MAIN }
  const said: string[] = []
  const p0: string[] = []
  const sweep = () =>
    runQuarantineSweep({
      repo: stateDir,
      stateDir,
      now: () => T0 + 23 * H,
      say: l => said.push(l),
      baseSha: () => MAIN,
      readQuarantine: () => world.doc,
      ownerLive: () => false,
      ownerVerdict: () => '[kovo-dispatch] DONE exit=0',
      redispatch: async () => assert.fail('a re-opened P0 is owned by the P0 dispatcher'),
      dispatchP0: async f => {
        p0.push(f.id)
        return []
      },
    })
  assert.deepEqual(
    (await sweep()).map(s => s.kind),
    ['escalated'],
  )
  assert.deepEqual(p0, [ID], 'a fresh attempt is handed to the P0 dispatcher')
  assert.deepEqual(
    fold(file).map(f => f.status),
    ['open'],
  )
  assert.match(said.join('\n'), /FLAKY_SWEEP_ESCALATED .*reason=reopened/)
  assert.doesNotMatch(said.join('\n'), /FLAKY_SWEEP_FIXED/)
  await sweep()
  assert.deepEqual(p0, [ID], 'an open re-filed P0 is never re-filed again')

  world.doc = LEFT_MAIN
  assert.deepEqual(
    (await sweep()).map(s => s.kind),
    ['fixed'],
  )
  const closes = ledger.readLedger(file).records.filter(r => r.kind === 'close')
  assert.deepEqual(
    closes.map(r => r.kind === 'close' && r.verdict),
    [{ kind: 'legacy' }, { kind: 'quarantine_left_main', mainSha: MAIN }],
  )
  assert.deepEqual(
    fold(file).map(f => f.status),
    ['closed'],
  )
})

test('ledger: a quarantine finding never closes on a fix verdict; other findings stay closed on re-filing', t => {
  const file = ledger.ledgerPath(state(t))
  ledger.appendLedger(file, [finding(ledger.QUARANTINE_EXPIRY_RULE)])
  assert.throws(
    () => ledger.closeFinding(file, ID, 'f'.repeat(40), { kind: 'fix' }),
    /quarantineResolvedOnMain/,
  )
  const ts = EXPIRES
  ledger.appendLedger(file, [
    { kind: 'close', id: ID, by: 'f'.repeat(40), verdict: { kind: 'fix' }, ts },
  ])
  assert.deepEqual(
    fold(file).map(f => f.status),
    ['open'],
    'the fold ignores a close without the predicate verdict',
  )
  const other = 'pmr-0123456789ab'
  ledger.appendLedger(file, [finding('R6', other)])
  assert.throws(
    () =>
      ledger.closeFinding(file, other, 'f'.repeat(40), {
        kind: 'quarantine_left_main',
        mainSha: MAIN,
      }),
    /cannot close/,
  )
  ledger.closeFinding(file, other, 'f'.repeat(40), { kind: 'fix' })
  ledger.appendLedger(file, [finding('R6', other)])
  assert.deepEqual(
    fold(file).map(f => [f.id, f.status]),
    [
      [ID, 'open'],
      [other, 'closed'],
    ],
  )
})

test('landing: the owner branch of a quarantine P0 does not close it while its entry is on main', t => {
  const stateDir = state(t)
  const repo = state(t)
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (doc: typeof ON_MAIN, msg: string) => {
    writeFileSync(join(repo, 'tests', 'QUARANTINE.json'), `${JSON.stringify(doc, null, 2)}\n`)
    git('add', '-A')
    git('commit', '-q', '-m', msg)
    return git('rev-parse', 'HEAD')
  }
  git('init', '-q', '-b', 'main')
  mkdirSync(join(repo, 'tests'))
  const base = commit(ON_MAIN, 'quarantine')
  const file = ledger.ledgerPath(stateDir)
  ledger.appendLedger(file, [finding(ledger.QUARANTINE_EXPIRY_RULE)])
  const said: string[] = []
  writeFileSync(join(repo, 'fix.txt'), 'deterministic\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'fix: deterministic gate6 (entry kept)')
  const kept = git('rev-parse', 'HEAD')
  const branch = { name: `agents/${p0Stream(ID)}`, sha: kept }
  const range = (b: string, h: string) => ({
    repo,
    baseSha: b,
    headSha: h,
    branches: [branch],
    stateDir,
  })
  assert.deepEqual(
    closeLandedFixes(range(base, kept), l => said.push(l)),
    [],
  )
  assert.match(
    said.join('\n'),
    new RegExp(`POST_MERGE_P0_CLOSE_SKIPPED id=${ID} .*reason=quarantine_on_main`),
  )
  assert.deepEqual(
    fold(file).map(f => f.status),
    ['open'],
  )

  const gone = commit(LEFT_MAIN, 'fix: drop the auto-quarantine entry')
  const done = closeLandedFixes(range(kept, gone), l => said.push(l))
  assert.deepEqual(done, [{ id: ID, by: kept }])
  const close = ledger.readLedger(file).records.find(r => r.kind === 'close')
  assert.deepEqual(close?.kind === 'close' && close.verdict, {
    kind: 'quarantine_left_main',
    mainSha: gone,
  })
})
