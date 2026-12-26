/**
 * KIS replay fidelity for `access_control` snapshots whose credential headers the host recorded scrubbed: the kernel's
 * principal key then falls back to `credentialFingerprint`, so capture -> sanitize -> persist -> hydrate must keep it.
 * Legacy v10 capsules omitted the fingerprint. A broker attestation for the original exchange restores it on replay.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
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
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import {
  captureIntraTenantRbacSnapshot,
  KIS_RECORD_CODEC,
  type KernelInputSnapshotV1,
  recordKernelCall,
  sanitizeKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const ORIGIN = 'http://127.0.0.1'
const SCRUBBED = { cookie: 'sid=[REDACTED]' }
const MARK = 'kovo_rb_kishydrate0a1b2c3d4e5f6071829'
const OWNER_FP = 'owner-credential-fingerprint-01'
const MEMBER_FP = 'member-credential-fingerprint-02'

type ExSeed = Partial<IntraTenantRbacExchange> &
  Pick<IntraTenantRbacExchange, 'exchangeId' | 'seq' | 'method' | 'path' | 'status'>
const member = (o: ExSeed): IntraTenantRbacExchange => ({
  origin: ORIGIN,
  actorPersona: 'org-a:member',
  actorTenant: 'org-a',
  actorRole: 'member',
  requestHeaders: SCRUBBED,
  credentialFingerprint: MEMBER_FP,
  ...o,
})
const owner = (o: ExSeed): IntraTenantRbacExchange =>
  member({ actorPersona: 'org-a:owner', actorRole: 'owner', credentialFingerprint: OWNER_FP, ...o })

/** A host-verified `dynamic_sibling_denial` write whose principals are told apart only by credential fingerprint. */
function siblingDenialInput(ownerFp = OWNER_FP): IntraTenantRbacInput {
  const path = '/api/projects/p_owner_99'
  const ownerSib = owner({
    exchangeId: 'owner_sib',
    seq: 1,
    method: 'GET',
    path,
    status: 200,
    responseJson: { id: 'p_owner_99', title: 'seed' },
    credentialFingerprint: ownerFp,
  })
  const memberSib = member({
    exchangeId: 'member_sib',
    seq: 2,
    method: 'GET',
    path,
    status: 403,
    responseJson: { error: 'forbidden' },
  })
  const memberAlive = member({
    exchangeId: 'member_alive',
    seq: 3,
    method: 'GET',
    path: '/api/me',
    status: 200,
    responseJson: { id: 'u_member3', role: 'member', email: 'member@example.test' },
  })
  const probe = member({
    exchangeId: 'probe',
    seq: 6,
    method: 'PUT',
    path: `${path}/settings`,
    requestBody: { title: MARK },
    status: 200,
    responseJson: { ok: true, id: 'p_owner_99' },
  })
  return inputWithWireText({
    probeExchange: probe,
    premise: {
      kind: 'dynamic_sibling_denial',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: `PUT ${path}/settings`,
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
      path: `${path}/settings`,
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
        path: `${path}/settings`,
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
    transcript: [ownerSib, memberSib, memberAlive],
    targetTenant: 'org-a',
    readbackMarker: MARK,
    readbackField: 'title',
  })
}

/** The persisted capsule exactly as `saveKernelInputSnapshot` writes it and `replay-gate2-transcripts` reads it back. */
function persistedSnapshot(
  input: IntraTenantRbacInput,
  format: 'current' | 'v10' = 'current',
): KernelInputSnapshotV1 {
  const captured = captureIntraTenantRbacSnapshot(input, evaluateIntraTenantRbac(input), {
    opId: 'PUT /api/projects/settings',
  })
  const clean = sanitizeKernelInputSnapshot(captured)
  const payload =
    format === 'v10'
      ? { ...clean, facts: clean.facts.map(({ credentialFingerprint: _drop, ...f }) => f) }
      : recordKernelCall({ ...clean, codec: KIS_RECORD_CODEC })
  const json = JSON.stringify(payload)
  const parsed = parseKernelInputSnapshot(json)
  assert.ok(parsed, 'persisted capsule parses')
  return parsed
}

test('confirmed fingerprint-only RBAC snapshot replays confirmed after persistence (no false regression)', () => {
  const input = siblingDenialInput()
  const live = evaluateIntraTenantRbac(input)
  assert.equal(live.confirmed, true, `fixture must confirm live: ${live.rejectedBy} ${live.reason}`)

  const snapshot = persistedSnapshot(input)
  assert.equal(snapshot.verdict.confirmed, true)
  for (const f of snapshot.facts.filter(f => f.actorPersona !== null)) {
    assert.match(
      String(f.credentialFingerprint),
      /^kis-fp-[0-9a-f]{16}$/,
      `${f.exchangeId} fingerprint persisted as a digest`,
    )
    assert.ok(!JSON.stringify(snapshot).includes(OWNER_FP), 'raw fingerprint never persisted')
  }
  const replayed = evaluateSnapshot(snapshot, () =>
    assert.fail('current snapshot uses its captured fingerprints'),
  )
  assert.equal(
    replayed?.confirmed,
    true,
    `replay must reproduce the verdict: ${replayed?.rejectedBy} ${replayed?.reason}`,
  )
})

function replayV10(input: IntraTenantRbacInput, snapshot = persistedSnapshot(input, 'v10')) {
  const recorded = captureIntraTenantRbacSnapshot(input, evaluateIntraTenantRbac(input))
  const byId = new Map(recorded.facts.map(f => [f.exchangeId, f.credentialFingerprint]))
  return evaluateSnapshot(snapshot, f => byId.get(f.exchangeId) ?? null)
}

test('v10 snapshots confirm with the original broker fingerprints and fail closed without them', () => {
  const input = siblingDenialInput()
  const snapshot = persistedSnapshot(input, 'v10')
  assert.equal(snapshot.verdict.confirmed, true)
  assert.ok(snapshot.facts.every(f => !Object.hasOwn(f, 'credentialFingerprint')))
  const withoutBrokerEvidence = evaluateSnapshot(snapshot)
  assert.equal(withoutBrokerEvidence?.confirmed, false)
  assert.equal(withoutBrokerEvidence?.rejectedBy, 'sibling_owner_not_ok')
  assert.equal(replayV10(input, snapshot)?.confirmed, true)
})

test('v10 replay still rejects an owner sibling with an unprivileged role', () => {
  const original = siblingDenialInput()
  const input = {
    ...original,
    transcript: original.transcript!.map(e =>
      e.exchangeId === 'owner_sib' ? { ...e, actorRole: 'member' } : e,
    ),
  }
  const replayed = replayV10(input)
  assert.equal(evaluateIntraTenantRbac(input).confirmed, false)
  assert.equal(replayed?.confirmed, false)
  assert.equal(replayed?.rejectedBy, 'sibling_owner_not_ok')
})

test('sanitized fingerprints keep equality: a same-principal owner sibling still rejects on replay', () => {
  const input = siblingDenialInput(MEMBER_FP)
  const live = evaluateIntraTenantRbac(input)
  assert.equal(live.confirmed, false)
  const replayed = evaluateSnapshot(persistedSnapshot(input))
  assert.equal(replayed?.confirmed, false)
  assert.equal(replayed?.rejectedBy, live.rejectedBy)
  const legacy = replayV10(input)
  assert.equal(legacy?.confirmed, false)
  assert.equal(legacy?.rejectedBy, live.rejectedBy)
})

test('a blank credential fingerprint stays blank (sanitization never mints a principal identity)', () => {
  const input = siblingDenialInput()
  const snapshot = persistedSnapshot({
    ...input,
    transcript: input.transcript!.map(e =>
      e.exchangeId === 'owner_sib' ? { ...e, credentialFingerprint: '  ' } : e,
    ),
  })
  assert.equal(snapshot.facts.find(f => f.exchangeId === 'owner_sib')?.credentialFingerprint, '  ')
  const anon = snapshot.facts.find(f => f.exchangeId === 'anon')
  assert.equal(anon?.credentialFingerprint, null)
  assert.equal(evaluateSnapshot(snapshot)?.rejectedBy, 'sibling_owner_not_ok')
})

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))
const REPLAY_CLI = join(REPO_ROOT, 'scripts', 'replay-gate2-transcripts.mts')

/** One run DB holding a confirmed v10 capsule plus (optionally) the run's broker attestations for its exchanges. */
function legacyRunDb(t: TestContext, broker: 'attested' | 'absent'): string {
  const root = mkdtempSync(join(REPO_ROOT, '.rbac-hydrate-replay-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const path = join(root, 'rbac-app', 'data', 'kovo.sqlite')
  mkdirSync(dirname(path), { recursive: true })
  using db = new DatabaseSync(path)
  db.exec(`CREATE TABLE kernel_input_snapshots (
    id TEXT PRIMARY KEY, run_id TEXT NOT NULL, oracle TEXT NOT NULL, outcome TEXT NOT NULL, snapshot_json TEXT NOT NULL)`)
  const input = siblingDenialInput()
  const snapshot = persistedSnapshot(input, 'v10')
  db.prepare('INSERT INTO kernel_input_snapshots VALUES (?, ?, ?, ?, ?)').run(
    'kis-1',
    'run-1',
    snapshot.oracle,
    snapshot.outcome,
    JSON.stringify(snapshot),
  )
  if (broker === 'attested') {
    db.exec(
      'CREATE TABLE broker_exchanges (id TEXT PRIMARY KEY, run_id TEXT NOT NULL, credential_fingerprint TEXT)',
    )
    const insert = db.prepare('INSERT INTO broker_exchanges VALUES (?, ?, ?)')
    const recorded = captureIntraTenantRbacSnapshot(input, evaluateIntraTenantRbac(input))
    for (const f of recorded.facts)
      insert.run(f.exchangeId, 'run-1', f.credentialFingerprint ?? null)
    // Another run's attestation for the same exchange id never leaks into this run's replay.
    insert.run('owner_sib-other', 'run-2', MEMBER_FP)
  }
  return root
}

test('replay gate restores legacy RBAC fingerprints from the run broker attestations (no false regression)', async t => {
  const replay = async (root: string) => {
    const r = await spawnAsync(t, process.execPath, [REPLAY_CLI, '--run-dir', root, '--json'], {
      cwd: REPO_ROOT,
      signal: t.signal,
    })
    // No clean twin in this run dir: the replay is incomplete (2) but still reports totals.
    assert.ok(r.status === 1 || r.status === 2, r.stderr)
    return JSON.parse(r.stdout).totals as {
      replayed: number
      afterConfirmed: number
      regressions: number
    }
  }
  const [attested, absent] = await Promise.all([
    replay(legacyRunDb(t, 'attested')),
    replay(legacyRunDb(t, 'absent')),
  ])
  assert.deepEqual(
    [attested.replayed, attested.afterConfirmed, attested.regressions],
    [1, 1, 0],
    'broker attestations reproduce the captured verdict',
  )
  // Without broker evidence the legacy capsule stays fail-closed and is counted honestly.
  assert.deepEqual([absent.replayed, absent.afterConfirmed, absent.regressions], [1, 0, 1])
})
