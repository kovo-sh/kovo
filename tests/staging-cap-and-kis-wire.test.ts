/**
 * Twcrm white-box unblock + live KIS capture wiring.
 *
 * 1. Repo staging / repo disk caps default to 1 GiB so real-world monorepos (Twcrm is ~256 MiB + 4 KB) are not
 *    blinded by a 256 MiB micro-cap (`repo_bash session_open_failed`).
 * 2. `liveKernelKisTaps` (the one live KIS wiring of host-brokered tenancy verification) persists a redacted,
 *    hydratable `KernelInputSnapshotV1` per kernel evaluation, best-effort: an absent sink is inert, and a failing store
 *    or callback never throws out of the tap.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { mintEvaluationId } from '../src/server/verify/coding-prove/prove-evaluation-identity.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { DEFAULT_MAX_PROJECT_DISK_BYTES, DEFAULT_MAX_REPO_DISK_BYTES } from '../src/server/remediation/github-repo-sync.ts'
import { isSensitiveCredentialKey } from '../src/server/redact.ts'
import { DEFAULT_MAX_STAGE_BYTES } from '../src/server/runtime/sandbox/worker-backend.ts'
import {
  liveKernelKisTaps, type V11KisPersistResult, type V11KisSink,
} from '../src/server/verify/adjudicator/v11-claim-adjudicator.ts'
import {
  hydrateTenancyCanaryInput,
  type KernelInputSnapshotV1,
  sanitizeKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { runGrantIsolationCustodyOf } from '../src/server/verify/coding-prove/prove-prior-run-custody.ts'
import { liveKisSink } from '../src/server/verify/replay/live-kis-sink.ts'
import { createKisSaveThread } from '../src/server/verify/replay/kis-save-thread.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import type { KernelInputSnapshotInsert, KernelInputSnapshotRow } from '../src/server/store.ts'
import { tenancyInput } from './helpers/tenancy-kis-fixture.ts'
import { withKisReadBack } from './helpers/kis-read-back.ts'
import type { KisReadBackStore } from '../src/server/verify/replay/kis-live-parity.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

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

const PERSONA_SECRET = 'persona-secret-value-never-persisted-7c1e'
const BEARER = 'kis-test-bearer-credential-3b9d0f6a2e'

const persona = (handle: string, tenantRef: string, privilege: string): ResolvedPersona =>
  ({ id: handle, handle, roleLabel: privilege, tenantRef, privilege, authKind: 'bearer', secret: PERSONA_SECRET, canaryMarkers: [] }) as unknown as ResolvedPersona
const PERSONAS = new Map<string, ResolvedPersona>([
  ['owner_a', persona('owner_a', 'tenant-a', 'owner')],
  ['member_b', persona('member_b', 'tenant-b', 'member')],
])
/** The recorded anonymous read, its probe sent under a live bearer after all: the kernel rejects it. */
function rejectedEvaluation() {
  const recorded = tenancyInput()
  const requestHeaders = { accept: 'application/json', authorization: `Bearer ${BEARER}` }
  const input = { ...recorded, probeExchange: { ...recorded.probeExchange, requestHeaders } }
  return { input, verdict: judgeRecordedTenancy(input) }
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
const NO_CUSTODY = runGrantIsolationCustodyOf(undefined, '')
const saves = createKisSaveThread(liveHostRuntime)
/** Taps the evaluation, then waits for its save as every settlement does. */
const tap = async (sink: V11KisSink | undefined, { input, verdict } = rejectedEvaluation()): Promise<void> => {
  liveKernelKisTaps({ saves, kisSink: () => sink, personas: PERSONAS, operation: 'captured' })
    .onTenancyCanaryEvaluated(input, verdict, NO_CUSTODY, new Map(), mintEvaluationId())
  await saves.drain()
}

test('tenancy_canary: the live KIS tap persists one redacted, hydratable snapshot', async () => {
  const store = memoryStore()
  const results: V11KisPersistResult[] = []
  const { input, verdict } = rejectedEvaluation()
  assert.equal(verdict.confirmed, false)
  await tap({ store, runId: 'run_kis', onResult: r => results.push(r) }, { input, verdict })

  assert.equal(store.rows.length, 1)
  const row = store.rows[0]!
  assert.equal(row.runId, 'run_kis')
  assert.equal(row.attemptIndex, 0, 'the store allocates the per-run attempt index')
  assert.equal(row.oracle, 'tenancy_canary')
  assert.equal(row.outcome, 'rejected')
  assert.equal(row.reasonCode, verdict.rejectedBy)
  assert.equal(row.opId, 'GET /api/items/n2048', "the tenancy kernel's own operation key")
  assert.equal(row.opId, verdict.operationKey)
  assert.deepEqual(results, [{ saved: true, oracle: 'tenancy_canary', snapshotId: row.id,
    readBack: { probe: 'prb', parity: { kind: 'match' } } }])

  // Secret-free: bearer credential fingerprinted, persona secrets never captured.
  assert.ok(!row.snapshotJson.includes(BEARER), 'bearer credential must not be persisted')
  assert.ok(!row.snapshotJson.includes(PERSONA_SECRET), 'persona secret must not be persisted')
  assert.ok(row.snapshotJson.includes('kis-fp-'), 'credential headers become equality-preserving fingerprints')

  const snap = parseKernelInputSnapshot(row.snapshotJson)
  assert.ok(snap)
  assert.equal(snap.claims.probe, 'prb')
  // Offline re-evaluation against the unchanged kernel reproduces the live verdict (kovo-why counterfactual base).
  assert.equal(judgeRecordedTenancy(hydrateTenancyCanaryInput(snap)).rejectedBy, verdict.rejectedBy)
})

test('an absent KIS sink makes the live taps inert', async () => {
  await assert.doesNotReject(tap(undefined))
})

test('KIS persistence is best-effort: a throwing store or callback never throws out of the live tap', async () => {
  const results: V11KisPersistResult[] = []
  const broken: KisReadBackStore = {
    insertKernelInputSnapshot() { throw new TypeError('database is locked') }, readKisExchange: () => null,
  }
  await assert.doesNotReject(tap({ store: broken, runId: 'run_x', onResult: r => results.push(r) }))
  assert.deepEqual(results, [{ saved: false, oracle: 'tenancy_canary', probe: 'prb',
    reason: 'persist_failed', errorName: 'TypeError' }])

  // A live sink whose event log is down, or a throwing callback, surfaces as a structured process warning, never a throw.
  const warnings: string[] = []
  const onWarning = (w: Error & { code?: string }): void => { warnings.push(`${w.code}:${w.message}`) }
  process.on('warning', onWarning)
  try {
    const eventLogDown = { ...broken, event() { throw new TypeError('database is locked') } }
    await assert.doesNotReject(tap(liveKisSink(eventLogDown, 'run_x')))
    const store = memoryStore()
    await assert.doesNotReject(tap({
      store, runId: 'run_x', onResult: () => { throw new RangeError('callback bug') },
    }))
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
