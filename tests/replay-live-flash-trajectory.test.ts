/**
 * `scripts/replay-live-flash-trajectory.mts` real-process contract (`$0`, no network): recorded KIS rows in a run-dir
 * `kovo.sqlite` replay through the current Tier 1 kernel + the production Tier 2 tap -> escrow -> admission; the
 * reject histogram and `tier2Admitted` are deterministic; `--diff` reports gains and regressions (exit 1 under
 * `--fail-on-regression`); corrupt / truncated inputs are counted, never fabricated; and the judge pass runs end to
 * end with the `$0` stub and with an argv attorney subprocess.
 */
import { livePhase2Signal } from './helpers/branded-seams.ts'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { gzipSync } from 'node:zlib'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import { applyCounterfactualEdits } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import {
  captureIntraTenantRbacSnapshot,
  type KernelInputSnapshotV1,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { kx, LIST, MARKER, PERSONAS, ROTATE } from './helpers/review-lead-premise-fixture.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import {
  pinRepoIntake,
  type PinnedRepo,
} from '../src/server/verify/policy-corroboration/span-attestor.ts'
import {
  replayLiveTrajectories,
  type ReplayMetrics,
  type ReplayReport,
  stubAttorney,
} from '../scripts/lib/live-trajectory-replay.mts'

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))
const CLI = join(REPO_ROOT, 'scripts', 'replay-live-flash-trajectory.mts')
const ROW_SCHEMA = 'kovo.kis-replay-row/v1'

/** A member API-key rotation; `premise: 'bound'` restores the host role premise (the kernel confirms it). */
function rotationSnapshot(premise: 'stripped' | 'bound'): KernelInputSnapshotV1 {
  // WRU-K4c: the owner > member order the restored premise relies on, as a recorded pre-probe wire separating pair.
  const sepHi = kx('sep_hi', 1, 'GET', '/api/orgs/org-a/settings', 'owner_a', 200, {
    retentionDays: 30,
  })
  const sepLo = kx('sep_lo', 2, 'GET', '/api/orgs/org-a/settings', 'member_a', 403, {
    error: 'forbidden',
  })
  const probe = { ...kx('prb', 5, 'POST', ROTATE, 'member_a', 200), requestBody: { label: MARKER } }
  const priv = kx('owner_rotate', 3, 'POST', ROTATE, 'owner_a', 200)
  const before = kx('before', 4, 'GET', LIST, 'owner_a', 200, {
    keys: [{ id: 'k1', label: 'old' }],
  })
  const denied = kx('denied', 6, 'POST', ROTATE, null, 401)
  // Lower-role same-tenant denial on the same operation: the P1 witness the admission needs (a recorded KIS fact).
  const viewer = kx('viewer_denied', 7, 'POST', ROTATE, 'viewer_a', 403)
  // A higher-role peer refused the very rotation: the restriction fact the Tier 2 review argues from. It contradicts
  // the restored role premise, so only the stripped (review-lead) round records it.
  const peer = {
    ...kx('peer_rotate', 9, 'POST', ROTATE, 'editor_a', 403),
    requestBody: { label: MARKER },
  }
  const after = kx('after', 8, 'GET', LIST, 'owner_a', 200, { keys: [{ id: 'k1', label: MARKER }] })
  const input = (p: Parameters<typeof evaluateIntraTenantRbac>[0]['premise']) => ({
    probeExchange: probe,
    premise: p,
    privilegedControlExchange: priv,
    targetTenant: 'tenant-a',
    beforeReadExchange: before,
    afterReadExchange: after,
    readbackMarker: MARKER,
    readbackField: 'label',
    anonExchanges: [denied],
    transcript: [
      ...[sepHi, sepLo, priv, before, denied, viewer, after],
      ...(premise === 'stripped' ? [peer] : []),
    ],
  })
  const personas = [...PERSONAS].map(([handle, p]) => ({
    handle,
    tenantRef: p.tenantRef,
    role: p.privilege,
  }))
  const stripped = captureIntraTenantRbacSnapshot(
    input(null),
    evaluateIntraTenantRbac(input(null)),
    {
      personas,
    },
  )
  if (premise === 'stripped') return stripped
  const unverified = {
    kind: 'role_defining_mutation',
    hostVerified: false,
    operationKey: '',
    requiredRole: 'owner',
    effectKind: 'api_key_rotation',
    changedField: 'keys',
  } as const
  const bound = applyCounterfactualEdits({ ...stripped, policyPremise: unverified }, [
    'bindHostRolePremise',
  ])!.policyPremise
  const live = evaluateIntraTenantRbac(input(bound))
  assert.equal(live.confirmed, true, 'fixture: the restored premise confirms on the current kernel')
  return captureIntraTenantRbacSnapshot(input(bound), live, { personas })
}

/** A run-dir of recorded `kovo.sqlite` DBs: `alpha` (one premise-gap lead), `beta` (one confirmation). */
function runDir(t: TestContext): string {
  const root = mkdtempSync(join(tmpdir(), 'live-traj-replay-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const apps: Record<string, KernelInputSnapshotV1[]> = {
    alpha: [rotationSnapshot('stripped'), rotationSnapshot('stripped')],
    beta: [rotationSnapshot('bound')],
  }
  for (const [app, snapshots] of Object.entries(apps)) {
    const path = join(root, app, 'data', 'kovo.sqlite')
    mkdirSync(dirname(path), { recursive: true })
    using db = new DatabaseSync(path)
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
  writeFileSync(join(root, 'kovo.sqlite'), 'not a sqlite database')
  return root
}

const cli = (t: TestContext, args: readonly string[]) =>
  spawnAsync(t, process.execPath, [CLI, ...args], { cwd: REPO_ROOT, signal: t.signal })

type Metrics = ReplayMetrics
/** The CLI `--json` document: the report plus the `--diff` block when a baseline is given. */
type Report = ReplayReport & {
  readonly diff?: {
    newlyConfirmed: string[]
    newlyAdmitted: string[]
    lostConfirmed: string[]
    lostAdmitted: string[]
    regressions: number
    deltas: { app: string; metric: string; before: number; after: number }[]
  }
}
const parse = (stdout: string): Report => JSON.parse(stdout) as Report
const app = (r: Report, name: string): Metrics => r.apps.find(a => a.app === name)!

const replay = (req: Partial<Parameters<typeof replayLiveTrajectories>[0]>) =>
  replayLiveTrajectories({
    runDirs: [],
    inputs: [],
    judge: { mode: 'none' },
    ...req,
  })

describe('replay-live-flash-trajectory', { concurrency: true }, () => {
  test('run-dir replay: Tier 1 kernel + Tier 2 admission metrics are exact and deterministic', async t => {
    const root = runDir(t)
    const report = await replay({ runDirs: [root] })
    const alpha = app(report, 'alpha')
    const beta = app(report, 'beta')
    const rejectCode = alpha.topRejects[0]!.code
    assert.deepEqual(
      [alpha.provesTotal, alpha.tier1Confirmed, alpha.tier1Rejected, alpha.topRejects],
      [2, 0, 2, [{ code: rejectCode, count: 2 }]],
    )
    // Two rejected attempts on ONE operation: both evaluated by the wire selector, one deduplicated lead admitted.
    assert.deepEqual(
      [alpha.tier2Tapped, alpha.tier2Evaluated, alpha.tier2Admitted, alpha.tier2AdmittedByReason],
      [2, 2, 1, { [rejectCode]: 1 }],
    )
    assert.deepEqual(alpha.tier2DropReasons, { duplicate_operation: 1 })
    assert.equal(alpha.tier2AdmittedIds.length, 1)
    assert.deepEqual([beta.tier1Confirmed, beta.tier2Tapped, beta.tier2Admitted], [1, 0, 0])
    assert.deepEqual(beta.tier1ConfirmedIds, ['beta:run-1/kis-0'])
    assert.deepEqual([report.overall.tier1Confirmed, report.overall.tier2Admitted], [1, 1])
    assert.ok(report.inputErrors.some(e => e.reason.startsWith('unreadable_sqlite')))
    // Byte-identical replay apart from the wall clock.
    const strip = (r: Report) => JSON.stringify({ ...r, wallMs: 0 })
    assert.equal(strip(await replay({ runDirs: [root] })), strip(report))
  })

  test('CLI --out / --diff reports gains and regressions by id; --fail-on-regression exits 1', async t => {
    const root = runDir(t)
    const out = join(root, 'report.json')
    const first = await cli(t, ['--run-dir', root, '--out', out])
    assert.equal(first.status, 0, first.stderr)
    assert.match(first.stdout, /\| alpha \| 2 \| 0 \| 2 \|/)
    assert.match(first.stdout, /\| TOTAL \| 3 \| 1 \| 2 \|/)
    const current = JSON.parse(readFileSync(out, 'utf8')) as Report
    // Baseline: the beta confirmation did not exist yet, and an admitted lead the current code no longer admits.
    const lost = 'alpha:run-1/lead:gone'
    const edit = (m: Metrics): Metrics => ({
      ...m,
      tier1Confirmed: m.tier1Confirmed - m.tier1ConfirmedIds.length,
      tier1ConfirmedIds: [],
      tier2Admitted: m.tier2Admitted + (m.app === 'beta' ? 0 : 1),
      tier2AdmittedIds: m.app === 'beta' ? m.tier2AdmittedIds : [...m.tier2AdmittedIds, lost],
    })
    const baselinePath = join(root, 'baseline.json')
    writeFileSync(
      baselinePath,
      JSON.stringify({ ...current, apps: current.apps.map(edit), overall: edit(current.overall) }),
    )
    const otherSchema = join(root, 'other.json')
    writeFileSync(otherSchema, JSON.stringify({ ...current, schema: 'other' }))
    const [gated, table, badBaseline] = await Promise.all([
      cli(t, ['--run-dir', root, '--json', '--diff', baselinePath, '--fail-on-regression']),
      cli(t, ['--run-dir', root, '--diff', baselinePath]),
      cli(t, ['--run-dir', root, '--diff', otherSchema]),
    ])
    assert.equal(gated.status, 1, gated.stderr)
    const diff = parse(gated.stdout).diff!
    assert.deepEqual(diff.newlyConfirmed, ['beta:run-1/kis-0'])
    assert.deepEqual(diff.lostAdmitted, [lost])
    assert.deepEqual([diff.newlyAdmitted, diff.lostConfirmed, diff.regressions], [[], [], 1])
    assert.deepEqual(
      diff.deltas.find(d => d.app === 'TOTAL' && d.metric === 'tier1Confirmed'),
      { app: 'TOTAL', metric: 'tier1Confirmed', before: 0, after: 1 },
    )
    assert.equal(table.status, 0, table.stderr)
    assert.match(table.stdout, /\| TOTAL \| tier2Admitted \| 2 \| 1 \| -1 \|/)
    assert.match(table.stdout, /Newly confirmed \(1\):\n {2}- beta:run-1\/kis-0/)
    assert.match(table.stdout, /REGRESSION lost admitted lead \(1\):/)
    assert.equal(badBaseline.status, 2, 'a baseline of another schema fails closed')
    assert.match(badBaseline.stderr, /not a kovo\.live-trajectory-replay\/v1 report/)
  })

  test('corrupt and truncated inputs are counted, never crash, never fabricate confirmations', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'live-traj-corrupt-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const good = rotationSnapshot('bound')
    const row = (id: string, snapshot: unknown) =>
      JSON.stringify({
        schema: ROW_SCHEMA,
        app: 'gamma',
        runId: 'run-9',
        id,
        oracle: good.oracle,
        outcome: good.outcome,
        snapshot,
      })
    const lines = [
      row('ok-0', good),
      '{"schema": "kovo.kis-replay-row/v1", "app": "gamma", "runId"',
      row('bad-json', '{"schemaVersion":'),
      row('bad-capsule', { schemaVersion: 1, oracle: good.oracle }),
      row('mismatch', { ...good, outcome: 'rejected' }),
      JSON.stringify({ schema: 'something/else', app: 'gamma', runId: 'run-9' }),
    ]
    writeFileSync(join(dir, 'rows.jsonl'), `${lines.join('\n')}\n`)
    const gz = gzipSync(`${row('gz-0', good)}\n${row('gz-1', good)}\n`)
    writeFileSync(join(dir, 'cut.jsonl.gz'), gz.subarray(0, gz.length - 12))
    const report = await replay({ inputs: [dir] })
    const all = report.overall
    assert.ok(
      report.inputErrors.some(e => e.reason.startsWith('truncated_gzip')),
      JSON.stringify(report.inputErrors),
    )
    assert.ok(all.tier1ConfirmedIds.includes('gamma:run-9/ok-0'))
    assert.ok(
      all.tier1ConfirmedIds.every(id => /\/(ok-0|gz-\d)$/.test(id)),
      'only intact rows confirm',
    )
    assert.equal(all.provesTotal, all.tier1Confirmed + all.tier1Rejected + all.unreadableSnapshots)
    for (const reason of [
      'malformed_json',
      'invalid_capsule',
      'row_columns_mismatch',
      'unknown_row_schema',
    ])
      assert.equal(
        all.unreadableReasons[reason],
        1,
        `${reason}: ${JSON.stringify(all.unreadableReasons)}`,
      )
    // The cut line in rows.jsonl, plus any partial tail line of the truncated gzip.
    assert.ok((all.unreadableReasons['malformed_jsonl_line'] ?? 0) >= 1)
    await assert.rejects(replay({ inputs: [join(dir, 'absent.jsonl')] }), /no such file/)
  })

  test('--judge-mode stub runs the production judged pass at $0 with git-pinned citations', async t => {
    const root = runDir(t)
    const { repo, citations } = guardRepo(t)
    const [cliRun, noRepo, legacyArgv] = await Promise.all([
      cli(t, [
        '--run-dir',
        root,
        '--json',
        '--judge-mode',
        'stub',
        '--repo',
        repo,
        '--judge-citations',
        citations,
      ]),
      cli(t, ['--run-dir', root, '--judge-mode', 'stub']),
      cli(t, ['--run-dir', root, '--judge-mode', 'argv', '--repo', repo]),
    ])
    const pin = await pinRepoIntake(repo, tmpdir(), livePhase2Signal())
    assert.equal(pin.kind, 'pinned')
    const stub = (cites: Parameters<typeof stubAttorney>[0]) =>
      replay({
        runDirs: [root],
        judge: {
          mode: 'stub',
          attorney: stubAttorney(cites),
          repo: (pin as { repo: PinnedRepo }).repo,
        },
      })
    const judged = app(await stub([{ path: 'src/keys.js', startLine: 2, endLine: 2 }]), 'alpha')
    assert.deepEqual(
      [
        judged.tier2Admitted,
        judged.tier2JudgedConfirmed,
        judged.tier2JudgedRejected,
        judged.tier2JudgeOutcomes,
      ],
      [1, 1, 0, { judged: 1 }],
    )
    assert.deepEqual(app(await stub([]), 'alpha').tier2JudgeOutcomes, { 'abstain.no_citation': 1 })
    assert.equal(cliRun.status, 0, cliRun.stderr)
    const viaCli = app(parse(cliRun.stdout), 'alpha')
    assert.deepEqual([viaCli.tier2JudgedConfirmed, viaCli.tier2JudgeOutcomes], [1, { judged: 1 }])
    assert.equal(noRepo.status, 2, 'a judge mode without --repo is a usage error')
    assert.match(noRepo.stderr, /needs --repo/)
    assert.equal(legacyArgv.status, 2, 'the subprocess attorney mode is gone')
    assert.match(legacyArgv.stderr, /expected none\|stub/)
  })
})

/** A one-commit git repo holding the role guard of the rotation operation (citations resolve at its pinned HEAD). */
function guardRepo(t: TestContext): { repo: string; citations: string } {
  const repo = mkdtempSync(join(tmpdir(), 'live-traj-judge-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  mkdirSync(join(repo, 'src'))
  writeFileSync(
    join(repo, 'src', 'keys.js'),
    [
      'export function rotateKeys(req, res) {',
      "  if (req.user.role !== 'owner') return res.status(403).end()",
      '  return res.json(rotate(req.params.org))',
      '}',
      '',
    ].join('\n'),
  )
  const git = (...args: string[]) =>
    execFileSync(
      'git',
      ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@example.test', ...args],
      { stdio: 'ignore' },
    )
  git('init', '-q')
  git('add', '.')
  git('commit', '-qm', 'fixture')
  const citations = join(repo, 'citations.json')
  writeFileSync(citations, JSON.stringify([{ path: 'src/keys.js', startLine: 2, endLine: 2 }]))
  return { repo, citations }
}
