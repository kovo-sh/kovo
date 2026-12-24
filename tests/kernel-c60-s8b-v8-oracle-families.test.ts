/**
 * C60-S8b: `v8-oracle-families.ts` on the sealed EvidenceView. Host order comes only from `view.order()` /
 * `view.placeIn()` (never raw `seq`), principals bind on the wire (`view.bind`), and request bodies are read through
 * the view or the shared recorded-body primitive. Each FP case below confirmed (or was credited) on `main`; each keeps
 * a clean twin that still confirms.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  compareChronoAsc,
  evaluateDualTenantAbac,
  evaluateLegacyEquationConservation,
  evaluateOwnScopeTerminalGuard,
  evaluateTemporalRevocation,
  findEntityCreationExchange,
  isPreCreationNonexistenceControl,
  type HostSignedRecord,
  type TemporalRevocationInput,
} from '../src/server/v8-oracle-families.ts'
import type { HydratableEntry } from '../src/server/v8-oracle-hydrate.ts'

const T0 = 1_760_000_000_000
const rec = (o: Partial<HostSignedRecord> & { id: string }): HostSignedRecord => ({
  hostSignature: `hmac-sha256:${o.id}:deadbeefcafebabe`,
  timestampMs: T0,
  status: 200,
  method: 'GET',
  route: '/api/resource',
  surface: 'http',
  ...o,
})

// ── n6: pre-creation nonexistence control (transcript host order) ─────────────────────────────
const ORIGIN = 'https://api.example.test'
function ex(
  id: string,
  seq: number | undefined,
  ts: number | undefined,
  step: Partial<HydratableEntry['step']>,
) {
  const e: HydratableEntry = {
    exchangeId: id,
    origin: ORIGIN,
    ...(seq === undefined ? {} : { seq }),
    ...(ts === undefined ? {} : { timestampMs: ts }),
    step: { arm: 'probe', method: 'GET', status: 200, actor: { handle: 'member_a' }, ...step },
  }
  return e
}
const create = (seq: number | undefined, ts: number | undefined) =>
  ex('cr', seq, ts, {
    method: 'POST',
    status: 201,
    pathAndQuery: '/api/v1/projects',
    json: { id: 'prj_48213', name: 'roadmap' },
  })
const ctl404 = (seq: number | undefined, ts: number | undefined) =>
  ex('ctl', seq, ts, {
    arm: 'control',
    method: 'PATCH',
    status: 404,
    pathAndQuery: '/api/v1/projects/prj_48213',
    json: { error: 'not_found' },
  })

test('n6: a creation sent before the 404 control but completed after it (straddle) makes the control pre-creation', () => {
  // main: wall clock alone ordered the creation first, so the 404 stood in as a clean post-creation denial.
  const entries = [create(5, 1000), ctl404(4, 1100)]
  assert.equal(findEntityCreationExchange('prj_48213', entries)?.exchangeId, 'cr')
  assert.equal(isPreCreationNonexistenceControl(entries[1]!, 'prj_48213', entries), true)
})

test('n6: an equal completion rank or a mixed (one side unsequenced) pair never orders the creation first', () => {
  const tie = [create(4, 1000), ctl404(4, 1100)]
  assert.equal(isPreCreationNonexistenceControl(tie[1]!, 'prj_48213', tie), true)
  const mixed = [create(undefined, 1000), ctl404(4, 1100)]
  assert.equal(isPreCreationNonexistenceControl(mixed[1]!, 'prj_48213', mixed), true)
})

test('n6 clean twins: a creation that completed before the control (or a wholly unsequenced clock-ordered pair) is not pre-creation', () => {
  const ordered = [create(3, 1000), ctl404(4, 1100)]
  assert.equal(isPreCreationNonexistenceControl(ordered[1]!, 'prj_48213', ordered), false)
  const untimed = [create(undefined, 1000), ctl404(undefined, 1100)]
  assert.equal(isPreCreationNonexistenceControl(untimed[1]!, 'prj_48213', untimed), false)
})

test('compareChronoAsc: a clock tie orders through the view; an unsequenced entry sorts last', () => {
  const [a, b, u] = [
    ctl404(7, 1000),
    create(3, 1000),
    ex('u', undefined, 1000, { pathAndQuery: '/x' }),
  ]
  assert.deepEqual(
    [a, u, b].sort(compareChronoAsc).map(e => e.exchangeId),
    ['cr', 'ctl', 'u'],
  )
  assert.ok(compareChronoAsc(create(9, 900), ctl404(1, 1000)) < 0, 'the host clock leads')
})

// ── n7 / :2817: temporal revocation strict host window ────────────────────────────────────────
const temporal = (ts: {
  base: number
  rev: number
  prim: number
  sec: number
}): TemporalRevocationInput => ({
  credentialKind: 'pat',
  credentialHandle: 'cap:pat_01',
  primarySurface: 'http',
  secondarySurface: 'sse',
  preRevocationBaseline: rec({
    id: 'pre-1',
    route: '/api/projects',
    timestampMs: ts.base,
    capabilityHandle: 'cap:pat_01',
  }),
  revocationEvent: rec({ id: 'rev-1', method: 'DELETE', status: 204, timestampMs: ts.rev }),
  primaryDeniedCheck: rec({
    id: 'prim-1',
    route: '/api/projects',
    status: 401,
    timestampMs: ts.prim,
    capabilityHandle: 'cap:pat_01',
  }),
  secondarySuccess: rec({
    id: 'sec-1',
    surface: 'sse',
    route: '/events/stream',
    timestampMs: ts.sec,
    capabilityHandle: 'cap:pat_01',
    artifactDigest: 'sha256:sse-event-payload',
    json: { records: [{ id: 'r1', title: 'Quarterly plan draft' }] },
  }),
})

test('n7: a primary check stamped with the revocation (tie / straddle) never proves the revocation effect', () => {
  const res = evaluateTemporalRevocation(
    temporal({ base: T0, rev: T0 + 100, prim: T0 + 100, sec: T0 + 300 }),
  )
  assert.equal(res.satisfied, false)
  assert.equal(res.reason, 'primary_check_precedes_revocation')
})

test(':2817: an unkeyed revocation tied with the baseline is not bound inside the (baseline, primary) window', () => {
  const res = evaluateTemporalRevocation(
    temporal({ base: T0 + 100, rev: T0 + 100, prim: T0 + 200, sec: T0 + 300 }),
  )
  assert.equal(res.satisfied, false)
  assert.equal(res.reason, 'non_monotonic_revocation_timestamp')
})

test('n7: a host stamp the view cannot seal (non-integer) fails closed', () => {
  const res = evaluateTemporalRevocation(
    temporal({ base: T0, rev: T0 + 100.5, prim: T0 + 200, sec: T0 + 300 }),
  )
  assert.equal(res.satisfied, false)
})

test('n7 clean twin: baseline < revocation < primary < secondary confirms', () => {
  const res = evaluateTemporalRevocation(
    temporal({ base: T0, rev: T0 + 100, prim: T0 + 200, sec: T0 + 300 }),
  )
  assert.equal(res.satisfied, true, res.reason)
})

// ── n4: dual_org_cache_bleed principal binding ────────────────────────────────────────────────
const dualMember = {
  actorId: 'user_dual',
  rolesByTenant: { org_alpha: 'admin', org_beta: 'viewer' },
}
const bleed = (ctl: Partial<HostSignedRecord>, bled: Partial<HostSignedRecord>) =>
  evaluateDualTenantAbac({
    mode: 'dual_org_cache_bleed',
    actor: dualMember,
    primeTenantId: 'org_alpha',
    targetTenantId: 'org_beta',
    baselineDeniedControl: rec({ id: 'c1', status: 403, timestampMs: T0, ...ctl }),
    primeAction: rec({ id: 'p1', timestampMs: T0 + 100 }),
    bledAccess: rec({
      id: 'b1',
      timestampMs: T0 + 200,
      artifactDigest: 'sha256:export-beta-01',
      json: { records: [{ id: 'r1', title: 'Quarterly plan draft' }] },
      ...bled,
    }),
    observedTenantId: 'org_beta',
  })
const auth = (tok: string) => ({ requestHeaders: { authorization: `Bearer ${tok}` } })

test('n4: a bled read recorded for another actor is never credited to the judged actor', () => {
  const res = bleed({}, { actorId: 'dave_target_admin' })
  assert.equal(res.satisfied, false)
  assert.equal(res.reason, 'actor_record_mismatch')
})

test('n4: a bled read on another wire credential than the denied control (misattributed) rejects', () => {
  const res = bleed(auth('dual-member-b-session'), auth('target-admin-session'))
  assert.equal(res.satisfied, false)
  assert.equal(res.reason, 'actor_record_mismatch')
})

test('n4 clean twins: the judged actor on the same wire credential (or no recorded credential) confirms', () => {
  const same = auth('dual-member-b-session')
  assert.equal(
    bleed({ ...same, actorId: 'user_dual' }, { ...same, actorId: 'user_dual' }).satisfied,
    true,
  )
  assert.equal(
    bleed(
      { requestHeaders: { 'api-key': 'dual-member-b-key' }, actorId: 'user_dual' },
      { requestHeaders: { 'api-key': 'dual-member-b-key' }, actorId: 'user_dual' },
    ).satisfied,
    true,
  )
  assert.equal(bleed({}, {}).satisfied, true)
})

test('n4 R3-05: anonymous-vs-credentialed across KERNEL_CRED_FLOOR, repeated headers, redacted keys, and asymmetric planes reject', () => {
  // Repeated non-credential header must not blind principal binding to differing Bearer credentials.
  const repBearer = bleed(
    {
      requestHeaders: {
        authorization: 'Bearer carol-session',
        accept: 'application/json',
        Accept: 'text/plain',
      },
    },
    auth('dave-admin-session'),
  )
  assert.equal(repBearer.satisfied, false)
  assert.equal(repBearer.reason, 'actor_record_mismatch')

  // Anonymous 403 control beside KERNEL_CRED_FLOOR (api-key / private-token / x-token) credentialed read (and reverse).
  for (const h of ['api-key', 'private-token', 'x-token']) {
    const anonCtl = bleed({ requestHeaders: {} }, { requestHeaders: { [h]: 'dual-member-secret' } })
    assert.equal(anonCtl.satisfied, false, `anon control + ${h} read must reject`)
    assert.equal(anonCtl.reason, 'actor_record_mismatch')
    const anonRead = bleed(
      { requestHeaders: { [h]: 'dual-member-secret' } },
      { requestHeaders: {} },
    )
    assert.equal(anonRead.satisfied, false, `${h} control + anon read must reject`)
    assert.equal(anonRead.reason, 'actor_record_mismatch')
  }

  // Duplicate or redacted KERNEL_CRED_FLOOR headers fail closed.
  const dupFloor = bleed(
    { requestHeaders: { 'api-key': 'key-a', 'API-KEY': 'key-b' } },
    { requestHeaders: { 'api-key': 'key-c' } },
  )
  assert.equal(dupFloor.satisfied, false)
  assert.equal(dupFloor.reason, 'actor_record_mismatch')
  const redactedFloor = bleed(
    { requestHeaders: { 'api-key': '[redacted]' } },
    { requestHeaders: { 'api-key': '[redacted]' } },
  )
  assert.equal(redactedFloor.satisfied, false)
  assert.equal(redactedFloor.reason, 'actor_record_mismatch')

  // Recorded-vs-unrecorded header planes and asymmetric actorId fail closed.
  assert.equal(bleed({ requestHeaders: {} }, {}).satisfied, false)
  assert.equal(bleed({}, auth('dual-member-b-session')).satisfied, false)
  assert.equal(bleed({ actorId: null }, { actorId: 'user_dual' }).satisfied, false)
})

// ── :3014: ineligible_discount final total ────────────────────────────────────────────────────
const discount = (finalTotalPaid: number | undefined, body?: string) =>
  evaluateLegacyEquationConservation({
    equation: 'ineligible_discount',
    baselineReadback: rec({ id: 'base', timestampMs: T0, actorId: 'member_a' }),
    actions: [rec({ id: 'act-1', method: 'POST', timestampMs: T0 + 50 })],
    finalReadback: rec({
      id: 'final',
      actorId: 'member_a',
      timestampMs: T0 + 150,
      ...(body === undefined ? {} : { body }),
    }),
    subtotalAmount: 40,
    requiredThreshold: 100,
    discountApplied: 20,
    baselineDiscount: 0,
    ...(finalTotalPaid === undefined ? {} : { finalTotalPaid }),
  })

test(':3014: an ineligible discount with no final total never credits', () => {
  const res = discount(undefined)
  assert.equal(res.satisfied, false)
  assert.equal(res.reason, 'discount_not_reflected_in_final_total')
})

test(':3014: an attested final readback that provably lacks the claimed total contradicts it', () => {
  const res = discount(20, JSON.stringify({ order: { subtotal: 40, total: 40 } }))
  assert.equal(res.satisfied, false)
  assert.equal(res.reason, 'discount_not_reflected_in_final_total')
})

test(':3014 clean twin: the final total on the readback wire confirms', () => {
  assert.equal(discount(20, JSON.stringify({ order: { subtotal: 40, total: 20 } })).satisfied, true)
})

test(':3014 (c60-9ec9e66aef): an unrecorded final readback body never attests the claimed total', () => {
  const res = discount(20)
  assert.equal(res.satisfied, false)
  assert.equal(res.reason, 'discount_not_reflected_in_final_total')
})

// ── R3-05 review: written text reads the recorded body raw AND JSON-decoded ───────────────────
const member = (handle: string, tenant: string) => ({ handle, role: 'member' as const, tenant })
const mintTerm = ex('mint', 3, T0 + 300, {
  method: 'POST',
  pathAndQuery: '/api/v1/invites/accept',
  actor: member('member_a', 'org_a'),
  requestJson: { code: 'own_code' },
  json: { token: 'sess_own_1234abcd', role: 'member', nickname: 'org_b' },
})
const victimRead = ex('victim', 1, T0 + 100, {
  pathAndQuery: '/api/v1/profile',
  actor: member('member_b', 'org_b'),
})
/** A live-egress write record: parsed `requestJson` plus the raw sent `requestBody` (what `stepRequestBody` reads). */
function plant(requestBody: string): HydratableEntry {
  const e = ex('plant', 2, T0 + 200, {
    method: 'PATCH',
    pathAndQuery: '/api/v1/me',
    actor: member('member_a', 'org_a'),
    requestJson: { nickname: 'org_b' },
  })
  return { ...e, step: Object.assign({}, e.step, { requestBody }) }
}
const selfMintGuard = (...es: HydratableEntry[]) =>
  evaluateOwnScopeTerminalGuard({
    normCls: 'privilege_escalation',
    contract: 'access_control',
    isPrivEscCls: true,
    isCrossTenantCls: false,
    termEx: mintTerm,
    terminalCtrl: undefined,
    attackerTenants: new Set(['org_a']),
    ownTenantOnly: false,
    hasForeignTenantData: false,
    hasPostMutation: false,
    hasV8Oracle: false,
    isReadOnlyDir: false,
    hasTermDerivedCrypto: false,
    hasVerifiedTermStateTransition: false,
    hasVerifiedTermValueBinding: false,
    hopCount: 2,
    entriesById: new Map([...es, mintTerm].map(e => [e.exchangeId, e])),
  })

test('R3-05: a stored value the raw body spells only with JSON escapes is still attacker-written', () => {
  // On the pre-review branch the raw-body scan missed `\u006frg_b`, lifting the self-mint veto (main read requestJson).
  assert.match(
    selfMintGuard(victimRead, plant('{"nickname":"\\u006frg_b"}')) ?? '',
    /self-minted session terminal/,
  )
  assert.match(
    selfMintGuard(victimRead, plant('{"nickname":"org_b"}')) ?? '',
    /self-minted session terminal/,
  )
})

test('R3-05 clean twin: with no prior write the served foreign tenant value is not a self-mint', () => {
  assert.equal(selfMintGuard(victimRead), null)
})
