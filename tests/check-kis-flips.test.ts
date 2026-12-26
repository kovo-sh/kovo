/**
 * `scripts/check-kis-flips.mts` real-process contract: persisted `kernel_input_snapshots` rows replayed against the
 * current kernel report flips (recorded reject -> replay confirm), fail-closed regressions (recorded confirm -> replay
 * reject, exit 1 under `--fail-on-regression`), the remaining veto code, and a clean zero-snapshot run.
 */
import assert from 'node:assert/strict'
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, utimesSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { spawnAsync } from './helpers/spawn-async.ts'
import { inputWithWireText } from './helpers/wire-text-fixtures.ts'
import {
  evaluateIntraTenantRbac,
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import {
  captureIntraTenantRbacSnapshot,
  type KernelInputSnapshotV1,
  sanitizeKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))
const CLI = join(REPO_ROOT, 'scripts', 'check-kis-flips.mts')
const ORIGIN = 'http://127.0.0.1'
const MARK = 'kovo_rb_kisflipcheck0a1b2c3d4e5f60718'
const OWNER_FP = 'owner-credential-fingerprint-01'
const MEMBER_FP = 'member-credential-fingerprint-02'

type ExSeed = Partial<IntraTenantRbacExchange> &
  Pick<IntraTenantRbacExchange, 'exchangeId' | 'seq' | 'method' | 'path' | 'status'>
const member = (o: ExSeed): IntraTenantRbacExchange => ({
  origin: ORIGIN,
  actorPersona: 'org-a:member',
  actorTenant: 'org-a',
  actorRole: 'member',
  requestHeaders: { cookie: 'sid=[REDACTED]' },
  credentialFingerprint: MEMBER_FP,
  ...o,
})
const owner = (o: ExSeed): IntraTenantRbacExchange =>
  member({ actorPersona: 'org-a:owner', actorRole: 'owner', credentialFingerprint: OWNER_FP, ...o })

/** Host-verified sibling-denial RBAC write; confirms live unless the owner sibling shares the member principal. */
function rbacInput(ownerSibFp = OWNER_FP): IntraTenantRbacInput {
  const path = '/api/projects/p_owner_99'
  const settings = `${path}/settings`
  const sib = owner({
    exchangeId: 'owner_sib',
    seq: 1,
    method: 'GET',
    path,
    status: 200,
    responseJson: { id: 'p_owner_99', title: 'seed' },
    credentialFingerprint: ownerSibFp,
  })
  const memberSib = member({
    exchangeId: 'member_sib',
    seq: 2,
    method: 'GET',
    path,
    status: 403,
    responseJson: { error: 'forbidden' },
  })
  const alive = member({
    exchangeId: 'member_alive',
    seq: 3,
    method: 'GET',
    path: '/api/me',
    status: 200,
    responseJson: { id: 'u_member3', role: 'member', email: 'member@example.test' },
  })
  return inputWithWireText({
    probeExchange: member({
      exchangeId: 'probe',
      seq: 6,
      method: 'PUT',
      path: settings,
      requestBody: { title: MARK },
      status: 200,
      responseJson: { ok: true, id: 'p_owner_99' },
    }),
    premise: {
      kind: 'dynamic_sibling_denial',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: `PUT ${settings}`,
      requiredRole: 'owner',
      scope: 'same_owner_entity',
      ownerSibId: 'owner_sib',
      memberSibId: 'member_sib',
      memberAliveId: 'member_alive',
      sibEffectRank: 0,
      probeEffectRank: 1,
      entityId: 'p_owner_99',
      actorSubject: 'u_member3',
      actorCustody: ['member@example.test'],
    },
    privilegedControlExchange: owner({
      exchangeId: 'priv',
      seq: 4,
      method: 'PUT',
      path: settings,
      requestBody: { title: 'owner-set' },
      status: 200,
      responseJson: { ok: true, id: 'p_owner_99' },
    }),
    beforeReadExchange: owner({
      exchangeId: 'before',
      seq: 5,
      method: 'GET',
      path,
      status: 200,
      responseJson: { id: 'p_owner_99', title: 'owner-set' },
    }),
    afterReadExchange: owner({
      exchangeId: 'after',
      seq: 7,
      method: 'GET',
      path,
      status: 200,
      responseJson: { id: 'p_owner_99', title: MARK },
    }),
    anonExchanges: [
      member({
        exchangeId: 'anon',
        seq: 8,
        method: 'PUT',
        path: settings,
        requestBody: { title: 'owner-set' },
        status: 401,
        responseJson: { error: 'unauthorized' },
        actorPersona: null,
        actorTenant: null,
        actorRole: null,
        requestHeaders: {},
        credentialFingerprint: null,
      }),
    ],
    transcript: [sib, memberSib, alive],
    targetTenant: 'org-a',
    readbackMarker: MARK,
    readbackField: 'title',
  })
}

/** Persisted capsule whose RECORDED verdict is overridden (simulates a kernel change since capture). */
function recorded(
  input: IntraTenantRbacInput,
  verdict: 'confirmed' | string,
): KernelInputSnapshotV1 {
  const s = sanitizeKernelInputSnapshot(
    captureIntraTenantRbacSnapshot(input, evaluateIntraTenantRbac(input), {
      opId: 'PUT /api/projects/settings',
    }),
  )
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
): string {
  const root = mkdtempSync(join(tmpdir(), 'kis-flips-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const [app, snapshots] of Object.entries(apps)) {
    const path = join(root, app, 'white_box', 'agentic', 'data', 'kovo.sqlite')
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

interface Report {
  apps: {
    app: string
    snapshots: number
    flipped: number
    regressions: number
    topRemainingVeto: string | null
  }[]
  totals: { snapshots: number; replayed: number; beforeConfirmed: number; afterConfirmed: number }
  changes: {
    kind: string
    app: string
    beforeRejectCode: string | null
    afterRejectCode: string | null
  }[]
}

test('flip, regression, and remaining veto are reported per app; --fail-on-regression exits 1', async t => {
  const confirming = rbacInput()
  const rejecting = rbacInput(MEMBER_FP)
  const liveReject = evaluateIntraTenantRbac(rejecting)
  assert.equal(
    evaluateIntraTenantRbac(confirming).confirmed,
    true,
    'fixture confirms on the current kernel',
  )
  assert.equal(liveReject.confirmed, false)
  const root = runsDir(t, {
    flipapp: [
      recorded(confirming, 'missing_role_restriction_premise'),
      recorded(rejecting, liveReject.rejectedBy!),
    ],
    regressapp: [recorded(rejecting, 'confirmed')],
  })
  const flipDb = join(root, 'flipapp', 'white_box', 'agentic', 'data', 'kovo.sqlite')
  const [json, gated, onlyFlips] = await Promise.all([
    cli(t, ['--runs-dir', root, '--json']),
    cli(t, ['--runs-dir', root, '--fail-on-regression']),
    cli(t, ['--sqlite', flipDb, '--fail-on-regression', '--json']),
  ])
  assert.equal(json.status, 0, json.stderr)
  const report = JSON.parse(json.stdout) as Report
  const flip = report.apps.find(a => a.app.startsWith('flipapp'))!
  const regress = report.apps.find(a => a.app.startsWith('regressapp'))!
  assert.deepEqual([flip.snapshots, flip.flipped, flip.regressions], [2, 1, 0])
  assert.equal(flip.topRemainingVeto, liveReject.rejectedBy)
  assert.deepEqual([regress.flipped, regress.regressions], [0, 1])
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
      ['regression', null, liveReject.rejectedBy],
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

test('zero snapshots (missing table or empty runs dir) is a clean exit 0', async t => {
  const root = runsDir(t, { emptyapp: null, notable: [] })
  const [r, json] = await Promise.all([
    cli(t, ['--runs-dir', root, '--fail-on-regression']),
    cli(t, ['--runs-dir', root, '--json']),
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
    const s = recorded(rbacInput(), verdict)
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
  const r = await cli(t, ['--json'], env)
  assert.equal(r.status, 0, r.stderr)
  const report = JSON.parse(r.stdout) as Report & { runsDir: string }
  assert.equal(report.runsDir, fresh)
  assert.deepEqual(
    report.changes.map(c => c.kind),
    ['flip'],
  )
  assert.equal((await cli(t, ['--fail-on-regression'], env)).status, 0)
  assert.equal((await cli(t, ['--fail-on-drift'], env)).status, 1, 'a flip is drift')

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
  const newest = await cli(t, ['--json'], env)
  assert.equal(newest.status, 0, newest.stderr)
  assert.equal((JSON.parse(newest.stdout) as { runsDir: string }).runsDir, kept)
})
