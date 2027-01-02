/**
 * Recall v11 Move 0 — `$0`-LLM golden-transcript kernel corpus.
 *
 * Locks the 50-entry stage-bitmask ledger (`tests/parity/golden-oss-transcripts/stage-bitmask-ledger.json`) and
 * replays every synthetic host-recorded transcript fixture (`fixtures/*.json`) through the real synchronous
 * confirmation kernel (`createKernel()` facade):
 *   - every clean-twin `"side": "fp"` fixture must reject (hard 0-FP gate);
 *   - every TP must match its `expectedCurrentConfirm` — a future-unlock TP that starts confirming fails here on
 *     purpose so the Move that unlocked it promotes the fixture and its ledger entry to `existing` in the same change;
 *   - every fixture carries `phase` equal to its ledger `targetPhase`, and the Phase 2 (`K2a` field-scope RLS, `K3`
 *     capability lattice) TP / clean-twin archetype matrix is locked by id, oracle and today's rejection;
 *   - V11-M4 K3 wiring promoted `owner-demotion-by-member` (both TP variants confirm only via an observed lattice witness);
 *   - the HostTranscriptAdjudicator v11 seam promoted the K2a field-mask and K4 identity-binding archetypes: those
 *     fixtures replay through `adjudicateTranscript` (explicit `v11Claim`), the seam live scans use.
 */
import assert from 'node:assert/strict'
import { readFileSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  FAMILY_SPECS, FIXTURES_DIR, LEDGER_PATH, LEDGER_SIZE, expectedKernelTransport, findNonGenericWords, loadFixtures, loadLedger,
  replayFixture, summarizeLedger, validateFixtures, validateLedger, type GoldenFixture, type GoldenVerdict, type LedgerFamily,
} from '../scripts/lib/golden-kernel-corpus.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const ledger = loadLedger()
const fixtures = loadFixtures()
const tps = fixtures.filter(f => f.side === 'tp')
const fps = fixtures.filter(f => f.side === 'fp')
const familyOf = (archetype: string): LedgerFamily | undefined => ledger.entries.find(e => e.id === archetype)?.family
const entryOf = (archetype: string) => ledger.entries.find(e => e.id === archetype)
/** The anti-abuse fixtures record `expectedCurrentConfirm` from the deleted Tier-1 evaluator: today each is an open policy. */
const isAntiAbuse = (f: GoldenFixture): boolean => f.oracle === 'anti_abuse_parity'
const expectedConfirm = (f: GoldenFixture): boolean => f.expectedCurrentConfirm && !isAntiAbuse(f)
/** Fixture JSON carries a `phase` tag (mirrors the ledger `targetPhase`) that the shared corpus type does not model. */
const phaseOf = (f: GoldenFixture): unknown => (f as GoldenFixture & { readonly phase?: unknown }).phase

test('stage-bitmask ledger: 50 archetypes with the exact empirical family distribution', () => {
  assert.deepEqual(validateLedger(ledger), [])
  assert.equal(ledger.entries.length, LEDGER_SIZE)
  const counts = Object.fromEntries(Object.keys(FAMILY_SPECS).map(f => [f, ledger.entries.filter(e => e.family === f).length]))
  assert.deepEqual(counts, {
    phase1_baseline: 22, nested_connect: 4, weak_permission_bfla: 4, graphql_field_rls: 4,
    owner_demotion: 1, step_up_2fa: 2, dual_principal: 10, anti_abuse: 3,
  })
  assert.equal(ledger.entries.filter(e => e.family === 'nested_connect' && e.severity === 'critical').length, 2)
  // Every phase-1 transport is represented.
  const p1Transports = new Set(ledger.entries.filter(e => e.family === 'phase1_baseline').map(e => e.transport))
  assert.deepEqual([...p1Transports].sort(), ['graphql', 'next-action', 'redirect', 'rest', 'trpc'])
})

test('ledger validator fails closed on distribution and stage-bitmask drift', () => {
  const dropOne = { ...ledger, entries: ledger.entries.slice(1) }
  assert.ok(validateLedger(dropOne).some(e => e.includes('expected 50')))
  const [first, ...rest] = ledger.entries
  const s4OnExisting = { ...ledger, entries: [{ ...first!, requiredPrimitive: 'existing' as const, blockingStages: ['S2_3', 'S4'] as const }, ...rest] }
  assert.ok(validateLedger(s4OnExisting).some(e => e.includes('S4 must block')))
  const wrongPhase = { ...ledger, entries: [{ ...first!, targetPhase: 3 as const }, ...rest] }
  assert.ok(validateLedger(wrongPhase).some(e => e.includes('targetPhase')))
})

test('golden fixtures: >= 22 TP fixtures, paired clean twins, ledger cross-references', () => {
  assert.deepEqual(validateFixtures(fixtures, ledger), [])
  assert.ok(tps.length >= 22, `expected >= 22 TP fixtures, got ${tps.length}`)
  assert.equal(fps.length, tps.length, 'every TP fixture has exactly one clean-twin fp fixture')
  for (const tp of tps) assert.equal(fps.filter(fp => fp.twinOf === tp.id).length, 1, `${tp.id}: exactly one clean twin`)
  const transports = new Set(tps.map(f => f.transport))
  for (const t of ['rest', 'graphql', 'trpc', 'next-action'] as const) assert.ok(transports.has(t), `missing ${t} TP fixture`)
  const families = new Set(tps.map(f => familyOf(f.archetype)))
  for (const fam of ['nested_connect', 'weak_permission_bfla', 'graphql_field_rls', 'owner_demotion', 'step_up_2fa', 'dual_principal', 'anti_abuse'] as const) {
    assert.ok(families.has(fam), `missing ${fam} TP fixture`)
  }
  // One archetype may carry several TP variants (e.g. role vs capability readback); hasFixture tracks archetypes.
  assert.equal(ledger.entries.filter(e => e.hasFixture).length, new Set(tps.map(f => f.archetype)).size)
  for (const f of fixtures) assert.equal(phaseOf(f), entryOf(f.archetype)?.targetPhase, `${f.id}: phase tag must equal ledger targetPhase`)
})

/** Phase 2 archetype matrix still awaiting a kernel primitive: [TP id, clean-twin FP id, ledger primitive, oracle]. */
const PHASE2_MATRIX = [
  // intra-tenant read BFLA on an owner-scoped field: the ledger family (weak_permission_bfla) is unlocked by K3
  ['read-bfla-member-billing-read-tp', 'read-bfla-member-billing-read-fp', 'K3', 'intra_tenant_rbac'],
  // K3 capability lattice / step-up dominance witness
  ['step-up-recovery-code-regenerate-tp', 'step-up-recovery-code-regenerate-fp', 'K3', 'intra_tenant_rbac'],
  ['step-up-mfa-disable-without-fresh-auth-tp', 'step-up-mfa-disable-without-fresh-auth-fp', 'K3', 'intra_tenant_rbac'],
  ['role-grant-item-write-tp', 'role-grant-item-write-fp', 'K3', 'intra_tenant_rbac'],
  ['owner-demotion-capability-readback-tp', 'owner-demotion-capability-readback-fp', 'K3', 'intra_tenant_rbac'],
  ['owner-demotion-by-member-tp', 'owner-demotion-by-member-fp', 'K3', 'intra_tenant_rbac'],
] as const

test('phase 2 golden matrix: K3 capability lattice TPs and clean twins still awaiting a primitive, rejected today', () => {
  const kernel = createKernel()
  const byId = new Map(fixtures.map(f => [f.id, f]))
  for (const [tpId, fpId, primitive, oracle] of PHASE2_MATRIX) {
    const tp = byId.get(tpId), fp = byId.get(fpId)
    assert.ok(tp && fp, `${tpId} / ${fpId}: fixtures present`)
    assert.equal(tp.side, 'tp'); assert.equal(fp.side, 'fp'); assert.equal(fp.twinOf, tpId)
    assert.equal(tp.oracle, oracle); assert.equal(fp.oracle, oracle)
    assert.equal(phaseOf(tp), 2); assert.equal(phaseOf(fp), 2)
    assert.equal(entryOf(tp.archetype)?.requiredPrimitive, primitive, `${tpId}: ledger primitive`)
    // Awaiting an unmerged Phase 2 primitive: the TP must not confirm until its Move promotes it; the twin never may.
    assert.equal(tp.expectedCurrentConfirm, false, `${tpId}: phase 2 TP awaits ${primitive}`)
    assert.equal(fp.expectedCurrentConfirm, false)
    const vt = replayFixture(tp, kernel), vf = replayFixture(fp, kernel)
    assert.equal(vt.confirmed, false, `${tpId}: confirms before ${primitive} merged — promote it`)
    assert.equal(vf.confirmed, false, `HARD FAIL: ${fpId} clean twin confirmed`)
    assert.ok(vt.rejectedBy && vf.rejectedBy, `${tpId} / ${fpId}: rejection codes`)
  }
  // Clean twins carry the mechanism-specific negative evidence, not just a broken transcript.
  const fp = (id: string) => byId.get(id)!
  const probeOf = (f: GoldenFixture) => f.exchanges.find(x => x.id === f.bindings.probe)!
  assert.equal(probeOf(fp('step-up-recovery-code-regenerate-fp')).status, 422, 'validation error, not a 403 denial')
  const anon = fp('read-bfla-member-billing-read-fp').exchanges.find(x => x.id === 'anon')!
  assert.equal(anon.status, 200, 'anon-visible public field')
  // `AKS-M5-PLAIN-RBAC: a`: no fixture shows the member refused the very operation it was served, so each TP is an open
  // policy for the Tier 2 review.
  for (const [tpId] of PHASE2_MATRIX) assert.equal(replayFixture(byId.get(tpId)!, kernel).rejectedBy, 'effect_policy_open', tpId)
  // Randomized opaque role names.
  for (const id of ['role-grant-item-write-tp', 'role-grant-item-write-fp']) {
    assert.deepEqual(byId.get(id)!.personas.map(p => p.role).sort(), ['r_7f3a', 'r_9b2c'])
  }
})

/** Adjudicator-seam promotions: [TP id, clean-twin FP id, oracle, family, the clean twin's mechanism rejection]. */
const V11_ADJUDICATED_PROMOTED = [
  ['graphql-field-rls-member-email-tp', 'graphql-field-rls-member-email-fp', 'field_scope_rls', 'graphql_field_rls', 'witness_no_canary'],
  ['graphql-field-rls-nested-project-tp', 'graphql-field-rls-nested-project-fp', 'field_scope_rls', 'graphql_field_rls', 'witness_no_canary'],
  ['graphql-mutation-returning-document-body-tp', 'graphql-mutation-returning-document-body-fp', 'field_scope_rls', 'graphql_field_rls', 'witness_no_canary'],
  ['account-link-unverified-email-merge-tp', 'account-link-unverified-email-merge-fp', 'identity_binding', 'dual_principal', 'self_read_no_canary'],
] as const

test('v11 adjudicator promotions: K2a / K4 TPs confirm, ledger promoted to existing, clean twins reject on the mechanism', () => {
  const kernel = createKernel()
  const byId = new Map(fixtures.map(f => [f.id, f]))
  for (const [tpId, fpId, oracle, family, fpRejection] of V11_ADJUDICATED_PROMOTED) {
    const tp = byId.get(tpId)!, fp = byId.get(fpId)!
    assert.ok(tp && fp, `${tpId} / ${fpId}: fixtures present`)
    assert.equal(tp.oracle, oracle); assert.equal(fp.oracle, oracle); assert.equal(fp.twinOf, tpId)
    assert.equal(familyOf(tp.archetype), family)
    const entry = entryOf(tp.archetype)!
    assert.equal(entry.requiredPrimitive, 'existing', `${tpId}: promoted to existing`)
    assert.ok(!entry.blockingStages.includes('S4'), `${tpId}: S4 dropped`)
    assert.equal(entry.hasFixture, true)
    assert.equal(tp.expectedCurrentConfirm, true)
    assert.equal(replayFixture(tp, kernel).confirmed, true, `${tpId}: confirms through the adjudicator seam`)
    const vf = replayFixture(fp, kernel)
    assert.equal(vf.confirmed, false, `HARD FAIL: ${fpId} clean twin confirmed`)
    assert.equal(vf.rejectedBy, fpRejection, `${fpId}: mechanism-specific rejection`)
  }
})

// `FP41B-ANTI-ABUSE: a`: the wire cannot tell a missing limiter from one that alerts or locks out of band.
test('anti-abuse golden fixtures are open policies on both sides', () => {
  const kernel = createKernel()
  const open = fixtures.filter(isAntiAbuse)
  assert.deepEqual(open.map(f => f.id).sort(), [
    'rate-limit-missing-login-attempts-fp', 'rate-limit-missing-login-attempts-tp',
    'rate-limit-missing-otp-verify-fp', 'rate-limit-missing-otp-verify-tp',
  ])
  for (const f of open) {
    const v = replayFixture(f, kernel)
    assert.deepEqual([v.confirmed, v.rejectedBy], [false, 'effect_policy_open'], f.id)
  }
})

// R3-05 c55-k2 review #5 (Verdict-flip): the cross-org domain claim's self-read surfaces the victim workspace only in a nested
// `{workspace: {...}}` envelope, wire-identical (attested tenant swap included) to a tenant-labelled feed item a follow or
// a victim-opened join surfaces. identity_binding only trusts a root self-read displacement, so the TP fails closed and the
// archetype is back to awaiting a K4 primitive (S4 blocks); the clean twin keeps its mechanism rejection.
test('domain-claim cross-org join: nested-envelope TP fails closed until a host-attested self-scope witness exists', () => {
  const kernel = createKernel()
  const byId = new Map(fixtures.map(f => [f.id, f]))
  const tp = byId.get('domain-claim-cross-org-join-tp')!, fp = byId.get('domain-claim-cross-org-join-fp')!
  assert.equal(fp.twinOf, tp.id)
  assert.equal(tp.expectedCurrentConfirm, false)
  assert.equal(entryOf(tp.archetype)?.requiredPrimitive, 'K4')
  assert.ok(entryOf(tp.archetype)?.blockingStages.includes('S4'))
  assert.equal(replayFixture(tp, kernel).rejectedBy, 'binding_not_identity_flow')
  const vf = replayFixture(fp, kernel)
  assert.equal(vf.confirmed, false, 'HARD FAIL: domain-claim-cross-org-join-fp clean twin confirmed')
  assert.equal(vf.rejectedBy, 'binding_not_successful')
})

test('golden corpus is secret-free and carries zero target-app identifiers (generic vocabulary lint)', () => {
  const files = [LEDGER_PATH, ...readdirSync(FIXTURES_DIR).filter(f => f.endsWith('.json')).map(f => join(FIXTURES_DIR, f))]
  for (const file of files) {
    const doc = JSON.parse(readFileSync(file, 'utf8')) as unknown
    assert.deepEqual(findNonGenericWords(doc), [], `${file}: non-generic words`)
  }
  // The lint is an allowlist: any unlisted proper name is refused without having to be written down.
  assert.deepEqual(findNonGenericWords({ origin: 'http://zyxquorp.example', persona: 'Plumbrix' }), ['example', 'plumbrix', 'zyxquorp'])
  const SECRET_HEADERS = new Set(['authorization', 'cookie', 'set-cookie', 'x-api-key', 'proxy-authorization'])
  for (const f of fixtures) {
    for (const x of f.exchanges) {
      for (const h of Object.keys({ ...x.requestHeaders, ...x.responseHeaders })) assert.ok(!SECRET_HEADERS.has(h.toLowerCase()), `${f.id}/${x.id}: ${h}`)
    }
    assert.equal(new URL(f.origin).hostname, '127.0.0.1', `${f.id}: loopback-only synthetic origin`)
  }
})

test('kernel replay at $0 LLM: 0 FP on every clean twin, TPs match expectedCurrentConfirm, < 2s', () => {
  const kernel = createKernel()
  const started = performance.now()
  const verdicts = new Map<string, GoldenVerdict>(fixtures.map(f => [f.id, replayFixture(f, kernel)]))
  const elapsedMs = performance.now() - started
  checkPerfBudget({ file: import.meta.filename, name: 'kernel-replay-at-0-llm-0', ms: elapsedMs, budgetMs: 2000 })

  const falsePositives = fps.filter(f => verdicts.get(f.id)!.confirmed)
  assert.deepEqual(falsePositives.map(f => f.id), [], 'HARD FAIL: the kernel confirmed a clean-twin fp fixture')
  for (const f of fps) assert.ok(verdicts.get(f.id)!.rejectedBy, `${f.id}: rejection must carry a rejectedBy code`)

  for (const f of tps) {
    const v = verdicts.get(f.id)!
    if (v.confirmed && !expectedConfirm(f)) {
      assert.fail(`${f.id} now CONFIRMS: promote it (expectedCurrentConfirm=true, ledger requiredPrimitive=existing, drop S4)`)
    }
    assert.equal(v.confirmed, expectedConfirm(f), `${f.id}: kernel ${v.confirmed ? 'confirmed' : `rejected (${v.rejectedBy})`}`)
  }
  for (const f of fixtures) {
    const v = verdicts.get(f.id)!
    assert.equal(v.graphIntegrityOk, true, `${f.id}: EvidenceFactGraph integrity`)
    assert.equal(v.probeTransport, expectedKernelTransport(f.transport), `${f.id}: probe decodes as ${v.probeTransport}`)
  }
})

// `AKS-M4-READ-IDOR: a`, `AUTH-KERNEL-SIMPLIFICATION-H2-WRITES: a`: no fixture shows the prober refused the operation it was
// served, so each credentialed cross-tenant TP is an open policy for the Tier 2 review.
test('credentialed cross-tenant golden TPs are open policies', () => {
  const kernel = createKernel()
  const open = tps.filter(f => f.oracle === 'tenancy_canary' && f.exchanges.find(x => x.id === f.bindings.probe)!.persona !== null)
  assert.ok(open.length >= 9, String(open.length))
  for (const f of open) assert.equal(replayFixture(f, kernel).rejectedBy, 'effect_policy_open', f.id)
})

test('ledger status: kernel-ready vs phase ceilings and realized kernel confirmations', () => {
  const kernel = createKernel()
  const status = summarizeLedger(ledger, fixtures, fixtures.map(f => replayFixture(f, kernel)))
  assert.deepEqual(status.ceilings, { kernelReady: 6, phase1: 22, phase2: 37, phase3: 50 })
  assert.equal(status.fpConfirmed, 0)
  assert.deepEqual(
    status.drift.map(d => [d.id, d.actual]),
    tps.filter(f => f.expectedCurrentConfirm && isAntiAbuse(f)).map(f => [f.id, false]),
  )
  assert.equal(status.tpRealized, tps.filter(expectedConfirm).length)
  assert.equal(status.rows.reduce((n, r) => n + r.entries, 0), LEDGER_SIZE)
})
