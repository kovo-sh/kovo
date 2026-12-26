/**
 * Twcrm white-box unblock + live KIS capture wiring.
 *
 * 1. Repo staging / repo disk caps default to 1 GiB so real-world monorepos (Twcrm is ~256 MiB + 4 KB) are not
 *    blinded by a 256 MiB micro-cap (`repo_bash session_open_failed`).
 * 2. `liveKernelKisTaps` (the one live KIS wiring of host-brokered RBAC / tenancy verification) persists a redacted,
 *    hydratable `KernelInputSnapshotV1` per kernel evaluation, best-effort: an absent sink is inert, and a failing store
 *    or callback never throws out of the tap.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  createKernel, type IntraTenantRbacExchange, type IntraTenantRbacInput, type IntraTenantRbacVerdict,
} from '../src/server/kernel/index.ts'
import { DEFAULT_MAX_PROJECT_DISK_BYTES, DEFAULT_MAX_REPO_DISK_BYTES } from '../src/server/remediation/github-repo-sync.ts'
import { isSensitiveCredentialKey } from '../src/server/redact.ts'
import { DEFAULT_MAX_STAGE_BYTES } from '../src/server/runtime/sandbox/worker-backend.ts'
import {
  liveKernelKisTaps, type V11KisPersistResult, type V11KisSink,
} from '../src/server/verify/adjudicator/v11-claim-adjudicator.ts'
import {
  hydrateIntraTenantRbacInput,
  type KernelInputSnapshotV1,
  sanitizeKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { liveKisSink } from '../src/server/verify/replay/live-kis-sink.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import type { KernelInputSnapshotInsert, KernelInputSnapshotRow } from '../src/server/store.ts'
import { withKisReadBack } from './helpers/kis-read-back.ts'
import type { KisReadBackStore } from '../src/server/verify/replay/kis-live-parity.ts'

const GiB = 1024 * 1024 * 1024
/** Twcrm's observed staged size in Gate B #4 (4 KB over the old 256 MiB default). */
const TWCRM_STAGED_BYTES = 268_439_668

test('repo staging and repo disk caps default to 1 GiB (real monorepos fit; project cap still bounds the total)', () => {
  assert.equal(DEFAULT_MAX_STAGE_BYTES, GiB)
  assert.equal(DEFAULT_MAX_REPO_DISK_BYTES, GiB)
  assert.ok(TWCRM_STAGED_BYTES < DEFAULT_MAX_STAGE_BYTES)
  assert.ok(TWCRM_STAGED_BYTES < DEFAULT_MAX_REPO_DISK_BYTES)
  assert.ok(DEFAULT_MAX_REPO_DISK_BYTES <= DEFAULT_MAX_PROJECT_DISK_BYTES, 'one repo may never exceed the project cap')
})

// ------------------------------------------------------------------------------------------------
// KIS wiring fixtures
// ------------------------------------------------------------------------------------------------

const ORIGIN = 'http://127.0.0.1:4100'
const PERSONA_SECRET = 'persona-secret-value-never-persisted-7c1e'
const BEARER = 'kis-test-bearer-credential-3b9d0f6a2e'

const persona = (handle: string, tenantRef: string, privilege: string): ResolvedPersona =>
  ({ id: handle, handle, roleLabel: privilege, tenantRef, privilege, authKind: 'bearer', secret: PERSONA_SECRET, canaryMarkers: [] }) as unknown as ResolvedPersona
const PERSONAS = new Map<string, ResolvedPersona>([
  ['org_a_owner', persona('org_a_owner', 'org_a', 'owner')],
  ['org_b_owner', persona('org_b_owner', 'org_b', 'owner')],
])
const authed = { accept: 'application/json', authorization: `Bearer ${BEARER}` }
const PROBE: IntraTenantRbacExchange = {
  exchangeId: 'ex_rbac_probe', seq: 1, origin: ORIGIN, method: 'DELETE', path: '/api/members/m_2', requestHeaders: authed,
  status: 200, responseHeaders: { 'content-type': 'application/json' }, responseBody: '{"ok":true}', responseJson: { ok: true },
  actorPersona: 'org_a_owner', actorTenant: 'org_a', actorRole: 'owner',
}
/** A premise-less RBAC probe: the kernel rejects it (no host role premise binds the operation). */
function rbacEvaluation(): { readonly input: IntraTenantRbacInput; readonly verdict: IntraTenantRbacVerdict } {
  const input: IntraTenantRbacInput = { probeExchange: PROBE, premise: null, controlExchanges: [], anonExchanges: [], transcript: [] }
  return { input, verdict: createKernel().evaluateIntraTenantRbac(input) }
}

function memoryStore(): KisReadBackStore & { rows: KernelInputSnapshotRow[] } {
  const rows: KernelInputSnapshotRow[] = []
  return withKisReadBack({
    rows,
    insertKernelInputSnapshot(r: KernelInputSnapshotInsert) {
      const row = { ...r, id: `kis_${rows.length + 1}`, attemptIndex: rows.length, createdAt: '2026-12-04T00:00:00.000Z' }
      rows.push(row)
      return row
    },
  })
}
const tapRbac = (sink: V11KisSink | undefined): void => {
  const { input, verdict } = rbacEvaluation()
  liveKernelKisTaps(() => sink, PERSONAS).onRbacKernel(input, verdict)
}

test('intra_tenant_rbac_bfla: the live KIS tap persists one redacted, hydratable access_control snapshot', () => {
  const store = memoryStore()
  const results: V11KisPersistResult[] = []
  const { input, verdict } = rbacEvaluation()
  assert.equal(verdict.confirmed, false)
  liveKernelKisTaps(() => ({ store, runId: 'run_rbac', opId: 'DELETE /api/members/:id', onResult: r => results.push(r) }), PERSONAS)
    .onRbacKernel(input, verdict)

  assert.equal(store.rows.length, 1)
  const row = store.rows[0]!
  assert.equal(row.runId, 'run_rbac')
  assert.equal(row.attemptIndex, 0, 'the store allocates the per-run attempt index')
  assert.equal(row.oracle, 'access_control')
  assert.equal(row.outcome, 'rejected')
  assert.equal(row.reasonCode, verdict.rejectedBy)
  assert.equal(row.opId, 'DELETE /api/members/:id')
  assert.deepEqual(results, [{ saved: true, oracle: 'intra_tenant_rbac_bfla', snapshotId: row.id,
    readBack: { probe: 'ex_rbac_probe', parity: { kind: 'match' } } }])

  // Secret-free: bearer credential fingerprinted, persona secrets never captured.
  assert.ok(!row.snapshotJson.includes(BEARER), 'bearer credential must not be persisted')
  assert.ok(!row.snapshotJson.includes(PERSONA_SECRET), 'persona secret must not be persisted')
  assert.ok(row.snapshotJson.includes('kis-fp-'), 'credential headers become equality-preserving fingerprints')

  const snap = parseKernelInputSnapshot(row.snapshotJson)
  assert.ok(snap)
  assert.equal(snap.claims.probe, 'ex_rbac_probe')
  // Offline re-evaluation against the unchanged kernel reproduces the live verdict (kovo-why counterfactual base).
  assert.equal(createKernel().evaluateIntraTenantRbac(hydrateIntraTenantRbacInput(snap)).rejectedBy, verdict.rejectedBy)
})

test('an absent KIS sink makes the live taps inert', () => {
  assert.doesNotThrow(() => tapRbac(undefined))
})

test('KIS persistence is best-effort: a throwing store or callback never throws out of the live tap', async () => {
  const results: V11KisPersistResult[] = []
  const broken: KisReadBackStore = {
    insertKernelInputSnapshot() { throw new TypeError('database is locked') }, readKisExchange: () => null,
  }
  assert.doesNotThrow(() => tapRbac({ store: broken, runId: 'run_x', onResult: r => results.push(r) }))
  assert.deepEqual(results, [{ saved: false, oracle: 'intra_tenant_rbac_bfla', probe: 'ex_rbac_probe',
    reason: 'persist_failed', errorName: 'TypeError' }])

  // A live sink whose event log is down, or a throwing callback, surfaces as a structured process warning, never a throw.
  const warnings: string[] = []
  const onWarning = (w: Error & { code?: string }): void => { warnings.push(`${w.code}:${w.message}`) }
  process.on('warning', onWarning)
  try {
    const eventLogDown = { ...broken, event() { throw new TypeError('database is locked') } }
    assert.doesNotThrow(() => tapRbac(liveKisSink(eventLogDown, 'run_x')))
    const store = memoryStore()
    assert.doesNotThrow(() => tapRbac({ store, runId: 'run_x', onResult: () => { throw new RangeError('callback bug') } }))
    assert.equal(store.rows.length, 1)
    // emitWarning dispatches on the next tick.
    await new Promise<void>(resolve => setImmediate(resolve))
  } finally {
    process.off('warning', onWarning)
  }
  assert.ok(warnings.some(w => w.startsWith('KOVO_KIS_PERSIST:') && w.includes('KIS persist event failed (TypeError)')), warnings.join('\n'))
  assert.ok(warnings.some(w => w.startsWith('KOVO_KIS_PERSIST:') && w.includes('RangeError')), warnings.join('\n'))
  assert.ok(warnings.every(w => !w.includes('database is locked')), 'raw error messages stay out of warnings')
})

test('KIS fingerprinting reads the canonical credential-key predicate (covers every key the retired fork matched)', () => {
  const keys = [
    'password', 'passwd', 'pass', 'pwd', 'secret', 'client_secret', 'token', 'access_token', 'refresh_token', 'id_token',
    'api_key', 'apikey', 'authorization', 'cookie', 'session_id', 'sessionid', 'otp', 'private_key', 'PWD', 'OTP',
  ]
  const requestBody = Object.fromEntries([...keys, 'tenant', 'email'].map(k => [k, `v_${k}_plain`]))
  const snap = {
    canaries: [], claims: {}, policyPremise: null, verdict: { reason: '' }, facts: [{ path: '/x', requestBody }],
  } as unknown as KernelInputSnapshotV1
  const body = sanitizeKernelInputSnapshot(snap).facts[0]!.requestBody as Record<string, string>
  for (const k of keys) assert.ok(body[k]!.startsWith('kis-fp-'), `${k} -> ${body[k]}`)
  assert.equal(body.tenant, 'v_tenant_plain')
  assert.equal(body.email, 'v_email_plain')
  for (const k of ['client_secret', 'session_id', 'api_key']) assert.equal(isSensitiveCredentialKey(k), true, k)
})
