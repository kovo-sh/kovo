/**
 * `scripts/check-kis-flips.mts` real-process contract: persisted `kernel_input_snapshots` rows replayed against the
 * current kernel report flips (recorded reject -> replay confirm), fail-closed regressions (recorded confirm -> replay
 * reject, exit 1 under `--fail-on-regression`), the remaining veto code, and a clean zero-snapshot run. A round the host
 * refused is counted apart from one whose kernel input was lost, and only `--require-complete` turns an incomplete replay
 * into exit 2. One run per exit code (0, 1, 2) is a real process (`cli`); the others call the same `main` here (`cliHere`).
 */
import assert from 'node:assert/strict'
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, utimesSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { main } from '../scripts/check-kis-flips.mts'
import { exactEnv, runCliInProcess } from './helpers/run-cli-in-process.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import {
  type KernelInputSnapshotV1,
  sanitizeKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  captureHostGapSnapshot,
  captureKernelCapsuleLostSnapshot,
  type HostGapRound,
} from '../src/server/verify/replay/kis-host-gap-capsule.ts'
import { MEMBER_FP, OWNER_FP, roleCapsule, roleRound } from './helpers/proof-gt-rbac-cassette.ts'
import { judgeRecordedRoleRound } from './helpers/recorded-role-round.ts'
import { asRetiredRoleMutation } from './helpers/retired-role-mutation-capsule.ts'

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))
const CLI = join(REPO_ROOT, 'scripts', 'check-kis-flips.mts')
/** Persisted capsule whose RECORDED verdict is overridden (simulates a kernel change since capture). */
function recorded(superiorFp: string, verdict: 'confirmed' | string): KernelInputSnapshotV1 {
  const s = sanitizeKernelInputSnapshot(roleCapsule(superiorFp, 'GET /api/reports/{id}'))
  assert.ok(s.custody === undefined, 'an RBAC kernel capsule carries no custody tag')
  const confirmed = verdict === 'confirmed'
  const code = confirmed ? null : verdict
  return {
    ...s,
    outcome: confirmed ? 'confirmed' : 'rejected',
    reasonCode: code,
    verdict: { confirmed, reasonCode: code, rejectedBy: code, reason: confirmed ? 'ok' : code! },
  }
}

function runsDir(
  t: TestContext,
  apps: Record<string, readonly KernelInputSnapshotV1[] | null>,
  cell: readonly string[] = ['white_box', 'agentic'],
): string {
  const root = mkdtempSync(join(tmpdir(), 'kis-flips-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const [app, snapshots] of Object.entries(apps)) {
    const path = join(root, app, ...cell, 'data', 'kovo.sqlite')
    mkdirSync(dirname(path), { recursive: true })
    using db = new DatabaseSync(path)
    if (snapshots === null) continue
    db.exec(`CREATE TABLE kernel_input_snapshots (id TEXT PRIMARY KEY, run_id TEXT NOT NULL,
      attempt_index INTEGER NOT NULL, oracle TEXT NOT NULL, op_id TEXT, outcome TEXT NOT NULL, reason_code TEXT,
      snapshot_json TEXT NOT NULL, created_at TEXT NOT NULL)`)
    const insert = db.prepare(
      'INSERT INTO kernel_input_snapshots VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
    )
    snapshots.forEach((s, i) =>
      insert.run(
        `kis-${i}`,
        'run-1',
        i,
        s.oracle,
        s.opId,
        s.outcome,
        s.reasonCode,
        JSON.stringify(s),
        'now',
      ),
    )
  }
  return root
}

const cli = (t: TestContext, args: readonly string[], env?: NodeJS.ProcessEnv) =>
  spawnAsync(t, process.execPath, [CLI, ...args], { cwd: REPO_ROOT, signal: t.signal, env })
const cliHere = (args: readonly string[], env: NodeJS.ProcessEnv = process.env) =>
  runCliInProcess(main, args, { cwd: REPO_ROOT, env: exactEnv(env), script: CLI })

interface Report {
  outcome: string
  gaps: string[]
  cohorts: { cohort: string; cleanTwinSnapshotsEvaluated: number; cleanTwinFPs: number }[]
  apps: {
    app: string
    snapshots: number
    flips: number
    regressions: number
    topRemainingVeto: string | null
  }[]
  totals: {
    snapshots: number
    replayed: number
    beforeConfirmed: number
    afterConfirmed: number
    integrityRejected: number
    unsupportedOracle: number
    hostGap: number
    capsuleLost: number
    cleanTwinSnapshotsEvaluated: number
    cleanTwinFPs: number
  }
  changes: {
    kind: string
    app: string
    beforeRejectCode: string | null
    afterRejectCode: string | null
  }[]
}

test('flip, regression, and remaining veto are reported per app; --fail-on-regression exits 1', async t => {
  const [confirming, rejecting] = [OWNER_FP, MEMBER_FP]
  const liveReject = judgeRecordedRoleRound(roleRound(rejecting))
  const live = judgeRecordedRoleRound(roleRound(confirming))
  assert.equal(live.confirmed, true, 'fixture confirms on the current kernel')
  assert.equal(liveReject.confirmed, false)
  const root = runsDir(t, {
    flipapp: [
      recorded(confirming, 'missing_role_restriction_premise'),
      recorded(rejecting, liveReject.outcome),
    ],
    regressapp: [recorded(rejecting, 'confirmed')],
  })
  const flipDb = join(root, 'flipapp', 'white_box', 'agentic', 'data', 'kovo.sqlite')
  const [json, gated, onlyFlips] = await Promise.all([
    cli(t, ['--runs-dir', root, '--json']),
    cli(t, ['--runs-dir', root, '--fail-on-regression']),
    cliHere(['--sqlite', flipDb, '--fail-on-regression', '--json']),
  ])
  assert.equal(json.status, 0, json.stderr)
  const report = JSON.parse(json.stdout) as Report
  const flip = report.apps.find(a => a.app.startsWith('flipapp'))!
  const regress = report.apps.find(a => a.app.startsWith('regressapp'))!
  assert.deepEqual([flip.snapshots, flip.flips, flip.regressions], [2, 1, 0])
  assert.equal(flip.topRemainingVeto, liveReject.outcome)
  assert.deepEqual([regress.flips, regress.regressions], [0, 1])
  assert.deepEqual(
    [
      report.totals.snapshots,
      report.totals.replayed,
      report.totals.beforeConfirmed,
      report.totals.afterConfirmed,
    ],
    [3, 3, 1, 1],
  )
  assert.deepEqual(
    report.changes.map(c => [c.kind, c.beforeRejectCode, c.afterRejectCode]).sort(),
    [
      ['flip', 'missing_role_restriction_premise', null],
      ['regression', null, liveReject.outcome],
    ],
  )

  assert.equal(gated.status, 1, gated.stderr)
  assert.ok(
    /^APP\s+SNAPSHOTS\s+BEFORE_CONFIRMED\s+AFTER_CONFIRMED\s+FLIPPED\s+REGRESSIONS\s+TOP_REMAINING_VETO/m.test(
      gated.stdout,
    ),
  )
  assert.ok(/^REGRESSION regressapp/m.test(gated.stdout), gated.stdout)

  assert.equal(onlyFlips.status, 0, onlyFlips.stderr)
  assert.equal((JSON.parse(onlyFlips.stdout) as Report).totals.snapshots, 2)
})

test('recorded capsules of the retired role-defining mutation claim all replay, and none confirms', async t => {
  const live = roleCapsule(OWNER_FP, 'PATCH /api/members/{id}')
  const retired = [true, false].map(confirmed =>
    sanitizeKernelInputSnapshot(
      asRetiredRoleMutation(
        live,
        {
          ...{ assigned: 'superior', refused: 'denied_before' },
          ...{ unlocked: 'denied_after', superior: 'superior' },
        },
        { principal: 'org-a:member', id: 'mem_a1' },
        confirmed,
      ),
    ),
  )
  const r = await cliHere(['--runs-dir', runsDir(t, { retiredapp: retired }), '--json'])
  assert.equal(r.status, 0, r.stderr)
  const { totals, changes } = JSON.parse(r.stdout) as Report
  assert.deepEqual(
    [totals.snapshots, totals.replayed, totals.integrityRejected, totals.unsupportedOracle],
    [2, 2, 0, 0],
  )
  assert.deepEqual([totals.beforeConfirmed, totals.afterConfirmed], [1, 0])
  assert.deepEqual(changes.map(c => [c.kind, c.afterRejectCode]).sort(), [
    ['regression', 'effect_policy_open'],
    ['veto_shift', 'effect_policy_open'],
  ])
})

test('zero snapshots (missing table or empty runs dir) is a clean exit 0', async t => {
  const root = runsDir(t, { emptyapp: null, notable: [] })
  const [r, json] = await Promise.all([
    cliHere(['--runs-dir', root, '--fail-on-regression']),
    cliHere(['--runs-dir', root, '--json']),
  ])
  assert.equal(r.status, 0, r.stderr)
  assert.ok(r.stdout.includes('No kernel_input_snapshots rows found'), r.stdout)
  const j = JSON.parse(json.stdout) as Report
  assert.equal(j.totals.snapshots, 0)
  assert.deepEqual(j.changes, [])
})

test('default input is the newest canary dir of either root that kept a kovo.sqlite; none present fails with exit 2', async t => {
  const home = mkdtempSync(join(tmpdir(), 'kis-flips-home-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const env = { ...process.env, HOME: home }
  const missing = await cli(t, [], env)
  assert.equal(missing.status, 2)
  assert.ok(missing.stderr.includes('no --sqlite/--runs-dir given'), missing.stderr)

  const bench = join(home, 'runs', 'org-bench')
  const old = join(bench, 'app-canary1')
  const fresh = join(bench, 'app-canary2')
  for (const [dir, verdict] of [
    [old, 'confirmed'],
    [fresh, 'missing_role_restriction_premise'],
  ] as const) {
    const path = join(dir, 'app', 'data', 'kovo.sqlite')
    mkdirSync(dirname(path), { recursive: true })
    using db = new DatabaseSync(path)
    db.exec(`CREATE TABLE kernel_input_snapshots (id TEXT PRIMARY KEY, run_id TEXT, attempt_index INTEGER,
      oracle TEXT, outcome TEXT, snapshot_json TEXT)`)
    const s = recorded(OWNER_FP, verdict)
    db.prepare('INSERT INTO kernel_input_snapshots VALUES (?, ?, ?, ?, ?, ?)').run(
      'k',
      'r',
      0,
      s.oracle,
      s.outcome,
      JSON.stringify(s),
    )
  }
  utimesSync(old, new Date(1_000_000), new Date(1_000_000))
  const r = await cliHere(['--json'], env)
  assert.equal(r.status, 0, r.stderr)
  const report = JSON.parse(r.stdout) as Report & { runsDir: string }
  assert.equal(report.runsDir, fresh)
  assert.deepEqual(
    report.changes.map(c => c.kind),
    ['flip'],
  )
  assert.equal((await cliHere(['--fail-on-regression'], env)).status, 0)
  assert.equal((await cliHere(['--fail-on-drift'], env)).status, 1, 'a flip is drift')

  // The recall canary's own root is searched too; a newer dir that kept only its race reports is passed over.
  const canaries = join(home, '.cache', 'kovo', 'canaries')
  const kept = join(canaries, 'canary-1')
  mkdirSync(join(kept, 'cell'), { recursive: true })
  copyFileSync(join(fresh, 'app', 'data', 'kovo.sqlite'), join(kept, 'cell', 'kovo.sqlite'))
  mkdirSync(join(canaries, 'canary-2'))
  utimesSync(kept, new Date(Date.now() + 60_000), new Date(Date.now() + 60_000))
  utimesSync(
    join(canaries, 'canary-2'),
    new Date(Date.now() + 120_000),
    new Date(Date.now() + 120_000),
  )
  const newest = await cliHere(['--json'], env)
  assert.equal(newest.status, 0, newest.stderr)
  assert.equal((JSON.parse(newest.stdout) as { runsDir: string }).runsDir, kept)
})

/** The live verdict of `superiorFp`'s round, recorded as this kernel judges it. */
const live = (superiorFp: string): KernelInputSnapshotV1 =>
  sanitizeKernelInputSnapshot(roleCapsule(superiorFp, 'GET /api/reports/{id}'))

/** Runs whose directory is their own label, so `<app>-clean-twin` reads as the clean twin of `<app>`. */
const pairDir = (t: TestContext, apps: Parameters<typeof runsDir>[1]) => runsDir(t, apps, [])

function unsavedRounds() {
  const { facts, claims } = live(MEMBER_FP)
  const round: HostGapRound = {
    ...{ oracle: 'tenancy_canary', reasonCode: 'causal_write_unarmed', reason: 'unarmed' },
    ...{ missingFact: null, facts, claims, canaries: [] },
  }
  return {
    hostGap: captureHostGapSnapshot(round),
    capsuleLost: captureKernelCapsuleLostSnapshot(round),
  }
}

const ALL_GATES = ['--fail-on-regression', '--fail-on-drift', '--fail-on-fp']

test('a host gap leaves the replay complete; a lost capsule fails it, by exit 2 only under --require-complete', async t => {
  const { hostGap, capsuleLost } = unsavedRounds()
  const gapped = pairDir(t, {
    'app-a': [live(OWNER_FP), hostGap],
    'app-a-clean-twin': [live(MEMBER_FP)],
  })
  const lost = pairDir(t, {
    'app-a': [live(OWNER_FP), hostGap],
    'app-a-clean-twin': [live(MEMBER_FP), capsuleLost],
  })
  const strict = ['--require-complete', ...ALL_GATES, '--json']
  const [complete, incomplete, ungated, text] = await Promise.all([
    cliHere(['--runs-dir', gapped, ...strict]),
    cli(t, ['--runs-dir', lost, ...strict]),
    cliHere(['--runs-dir', lost, ...ALL_GATES, '--json']),
    cliHere(['--runs-dir', lost]),
  ])
  const read = (r: { stdout: string }) => {
    const { outcome, totals } = JSON.parse(r.stdout) as Report
    return [outcome, totals.replayed, totals.hostGap, totals.capsuleLost]
  }
  assert.equal(complete.status, 0, complete.stderr)
  assert.deepEqual(read(complete), ['complete', 2, 1, 0])
  assert.equal(incomplete.status, 2, incomplete.stderr)
  assert.deepEqual(read(incomplete), ['capsule_lost', 2, 1, 1])
  assert.equal(
    ungated.status,
    0,
    'without --require-complete a lost capsule is reported, never graded',
  )
  assert.deepEqual(read(ungated), read(incomplete))
  assert.equal(text.status, 0, text.stderr)
  assert.match(text.stdout, /^Kernel rounds whose capsule was not saved: 1 snapshots\.$/m)
  assert.match(text.stdout, /^Replay outcome: capsule_lost$/m)
})

test('--fail-on-fp exits 1 on a confirming clean twin, before any incompleteness; the target never counts', async t => {
  const { capsuleLost } = unsavedRounds()
  const root = pairDir(t, {
    'app-a': [live(OWNER_FP)],
    'app-a-clean-twin': [live(MEMBER_FP), live(OWNER_FP), capsuleLost],
  })
  const [gated, strict, open] = await Promise.all([
    cliHere(['--runs-dir', root, '--fail-on-fp', '--json']),
    cliHere(['--runs-dir', root, '--fail-on-fp', '--require-complete']),
    cliHere(['--runs-dir', root, '--fail-on-regression']),
  ])
  assert.deepEqual([gated.status, strict.status, open.status], [1, 1, 0])
  const { cohorts, totals } = JSON.parse(gated.stdout) as Report
  assert.deepEqual([totals.cleanTwinSnapshotsEvaluated, totals.cleanTwinFPs], [2, 1])
  assert.deepEqual(cohorts, [{ cohort: 'app-a', cleanTwinSnapshotsEvaluated: 2, cleanTwinFPs: 1 }])
})

test('zero snapshots is exit 2 under --require-complete; an unreadable database is exit 2 with no flag', async t => {
  const empty = pairDir(t, { emptyapp: null })
  const broken = pairDir(t, { 'app-a': [live(OWNER_FP)], 'app-b': null })
  writeFileSync(
    join(broken, 'app-b', 'data', 'kovo.sqlite'),
    'not a database, only text that is long enough to be read as a header',
  )
  const [none, torn] = await Promise.all([
    cliHere(['--runs-dir', empty, '--require-complete', '--json']),
    cliHere(['--runs-dir', broken, '--json']),
  ])
  assert.equal(none.status, 2, none.stderr)
  assert.equal((JSON.parse(none.stdout) as Report).outcome, 'empty')
  assert.equal(torn.status, 2)
  assert.match(torn.stderr, /unreadable .*app-b.*not a database/)
  // The readable database beside it is still replayed and reported.
  assert.equal((JSON.parse(torn.stdout) as Report).totals.replayed, 1)
})
