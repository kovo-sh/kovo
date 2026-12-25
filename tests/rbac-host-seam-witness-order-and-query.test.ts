/**
 * C62 4-lens audit host seam fixes (hermetic, <5s; zero kernel edits — the untouched kernel judges every transcript):
 *  - P0 `mergeRbacWitnessTranscript`: an injected witness keeps its `?query` (bare path + `query` record, or the lossless
 *    raw wire query in `path` when a key repeats), so a query-bearing H2 read-framing witness still confirms.
 *  - P1 `controlExchangesFor`: an H2 premise's specificity control never rides `controlExchanges` (a lower-role served
 *    control would veto the TP as `public_operation_veto`); other premises keep every control.
 *  - P1 role premises: a round `/me` read recorded before an in-round denial never binds as `memberAlive` (the miss
 *    stays `missing_member_active_exchange`, so the host-brokered alive read still fires).
 *  - P1 read premises: an in-round denial orders the specificity control (kernel `precedes(w, s)`), and the witness's
 *    broker-attested auth headers drop out of header-plane parity.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import {
  evaluateIntraTenantRbac,
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
  type IntraTenantRolePremise,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { controlExchangesFor } from '../src/server/verify/coding-prove/choreography/families/rbac.choreography.ts'
import { mergeRbacWitnessTranscript } from '../src/server/verify/coding-prove/choreography/families/rbac-witnesses.choreography.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  resolveLiveDynamicRolePremise,
  type LiveDynamicDenialWitness,
} from '../src/server/verify/inline/live-dynamic-role-premises.ts'
import { resolveLiveReadFramingPremise } from '../src/server/verify/inline/live-dynamic-read-premises.ts'
import { sequentialTestDispatchOrder } from './helpers/prove-host-test-ports.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'
import { noSameOriginHops } from './helpers/same-origin-transcript.ts'

const ORIGIN = 'http://127.0.0.1:4410'
const V1 = 'application/json'
const MEMBER_HDR = { cookie: 'sid=c62audit-member', accept: V1 }
const OWNER_HDR = { cookie: 'sid=c62audit-owner', accept: V1 }
const REPORT_42 = { id: '42', title: 'Payroll Q3', lines: [{ id: 'ln_7c41e9', amount: 1200 }] }
const REPORT_43 = { id: '43', title: 'Team offsite', lines: [{ id: 'ln_2a0b33', amount: 300 }] }
const R42 = '/api/reports/42'
const R43 = '/api/reports/43'
const SUMMARY = '?format=summary'
const ROLE: Readonly<Record<string, { role: string; rank: number }>> = {
  owner: { role: 'owner', rank: 1 },
  member: { role: 'member', rank: 0 },
}
const roleOf = (p: string | null | undefined) =>
  p && ROLE[p] ? { role: ROLE[p].role, roleRank: ROLE[p].rank, tenant: 'org-a' } : undefined
const who = {
  personaInfoOf: (p: string) => ({ tenant: ROLE[p] ? 'org-a' : null, role: ROLE[p]?.role ?? null }),
  credentialFingerprintOf: (p: string) => `fp-${p}`,
}

/** A kernel / resolver exchange (raw wire body beside parsed JSON). */
const tx = (
  o: Partial<IntraTenantRbacExchange> &
    Pick<IntraTenantRbacExchange, 'exchangeId' | 'seq' | 'path' | 'status'>,
): IntraTenantRbacExchange => {
  const persona = o.actorPersona ?? 'member'
  return {
    origin: ORIGIN,
    method: 'GET',
    actorPersona: persona,
    actorTenant: 'org-a',
    actorRole: ROLE[persona]?.role ?? null,
    credentialFingerprint: `fp-${persona}`,
    requestHeaders: persona === 'owner' ? OWNER_HDR : MEMBER_HDR,
    ...o,
    ...(o.responseJson !== undefined ? { responseBody: JSON.stringify(o.responseJson) } : {}),
  }
}
/** A ledger witness exchange (`pathAndQuery` carries the wire query). */
const rec = (
  id: string,
  persona: string,
  pathAndQuery: string,
  status: number,
  json: unknown,
  headers: Readonly<Record<string, string>> = persona === 'owner' ? OWNER_HDR : MEMBER_HDR,
): RecordedRequestExchange => ({
  exchangeId: id,
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery,
  persona,
  requestHeaders: headers,
  status,
  responseHeaders: { 'content-type': V1 },
  responseBody: JSON.stringify(json),
  responseJson: json,
  timestampMs: 1,
})
const witnessOf = (
  owner: RecordedRequestExchange,
  member: RecordedRequestExchange,
  over: Partial<LiveDynamicDenialWitness> = {},
): LiveDynamicDenialWitness => ({
  kind: 'operation_denial',
  origin: ORIGIN,
  method: member.method,
  pathAndQuery: member.pathAndQuery,
  tenant: 'org-a',
  ownerExchange: owner,
  memberExchange: member,
  memberAliveExchange: null,
  memberCustody: ['member@org-a.test'],
  attestedAuthHeaders: [],
  aliveSameGeneration: true,
  ...over,
})
const premiseInput = (
  probe: IntraTenantRbacExchange,
  witnesses: readonly LiveDynamicDenialWitness[],
  round: readonly IntraTenantRbacExchange[],
) => ({
  probe,
  probeReq: decodeProtocolRequest({
    origin: ORIGIN,
    method: probe.method,
    path: probe.path,
    ...(probe.query ? { query: probe.query } : {}),
    headers: probe.requestHeaders ?? {},
    body: probe.method === 'GET' ? undefined : probe.requestBody,
  }),
  allExchanges: [...round, probe],
  witnesses,
  roleOf,
  probeRank: 0,
  sameOriginExchanges: noSameOriginHops,
  tenant: 'org-a',
})
const forbidden = { error: 'forbidden' }

describe('P0 mergeRbacWitnessTranscript keeps the injected witness query', () => {
  const seqOf = (id: string) => ({ a: 1, b: 2, c: 3, r: 10 })[id] ?? null
  const round = [{ exchangeId: 'r' } as RecordedProveExchange]
  const merge = (pq: string) => {
    const m = mergeRbacWitnessTranscript(
      [rec('a', 'owner', pq, 200, {})],
      round,
      seqOf,
      sequentialTestDispatchOrder(),
      who,
    )
    assert.equal(m.kind, 'merged')
    return m.kind === 'merged' ? m.injected[0] : undefined
  }

  it('single-valued query: bare path + query record; no query: no record; repeated key: lossless wire path', () => {
    const one = merge(`${R42}?format=summary&expand=lines`)
    assert.equal(one?.path, R42)
    assert.deepEqual(one?.query, { format: 'summary', expand: 'lines' })
    const none = merge(`${R42}#frag`)
    assert.equal(none?.path, R42)
    assert.equal(none?.query, undefined)
    const dup = merge(`${R42}?tag=a&tag=b#frag`)
    assert.equal(dup?.path, `${R42}?tag=a&tag=b`)
    assert.deepEqual(dup?.query, { tag: 'b' })
  })

  it('a query-bearing H2 witness merged into the transcript confirms through the untouched kernel', () => {
    const own = rec('own_w', 'owner', `${R42}${SUMMARY}`, 200, REPORT_42)
    const den = rec('member_w', 'member', `${R42}${SUMMARY}`, 403, forbidden)
    const q = { format: 'summary' }
    const spec = tx({
      exchangeId: 'spec',
      seq: 30,
      path: R43,
      query: q,
      status: 200,
      responseJson: REPORT_43,
    })
    const probe = tx({
      exchangeId: 'probe',
      seq: 60,
      path: R42,
      query: { ...q, expand: 'lines' },
      status: 200,
      responseJson: REPORT_42,
    })
    const redeny = tx({
      exchangeId: 'redeny',
      seq: 70,
      path: R42,
      query: q,
      status: 403,
      responseJson: forbidden,
    })
    const pq = { path: R42, query: probe.query }
    const priv = tx({
      exchangeId: 'priv',
      seq: 40,
      ...pq,
      actorPersona: 'owner',
      status: 200,
      responseJson: REPORT_42,
    })
    const anon = tx({
      exchangeId: 'anon',
      seq: 80,
      ...pq,
      actorPersona: null,
      actorTenant: null,
      actorRole: null,
      credentialFingerprint: null,
      requestHeaders: { accept: V1 },
      status: 401,
      responseJson: { error: 'unauthorized' },
    })
    // WRU-K4c: a substantive owner read the member is forbidden is the wire owner > member order (no role ladder).
    const sepOwn = tx({
      exchangeId: 'sep_own',
      seq: 3,
      path: '/api/admin/users',
      actorPersona: 'owner',
      status: 200,
      responseJson: [{ id: 'u-1001', email: 'owner@org-a.test' }],
    })
    const sepMem = tx({
      exchangeId: 'sep_mem',
      seq: 4,
      path: '/api/admin/users',
      status: 403,
      responseJson: forbidden,
    })
    const factSeq: Readonly<Record<string, number>> = {
      own_w: 1,
      member_w: 2,
      sep_own: 3,
      sep_mem: 4,
      spec: 30,
      priv: 40,
      probe: 60,
      redeny: 70,
      anon: 80,
    }
    const roundRec = [sepOwn, sepMem, spec, priv, probe, redeny, anon].map(
      e => ({ exchangeId: e.exchangeId }) as RecordedProveExchange,
    )
    const m = mergeRbacWitnessTranscript(
      [own, den],
      roundRec,
      id => factSeq[id] ?? null,
      sequentialTestDispatchOrder(),
      who,
    )
    assert.equal(m.kind, 'merged')
    if (m.kind !== 'merged') return
    // Every hop on the fact-log seq plane alone (the settlement's round host-order stamps are out of scope here).
    const seq = (e: IntraTenantRbacExchange) => ({
      ...e,
      seq: m.seqOf.get(e.exchangeId) ?? e.seq,
      sentOrder: null,
      doneOrder: null,
    })
    const input: IntraTenantRbacInput = {
      probeExchange: seq(probe),
      premise: {
        kind: 'same_handler_read_framing',
        hostVerified: hostVerifiedPremiseForTest(),
        operationKey: 'GET /api/reports/:id',
        requiredRole: 'owner',
        ownerReadId: 'own_w',
        memberDeniedId: 'member_w',
        specificityControlId: 'spec',
        reDeniedId: 'redeny',
        sibEffectRank: 0,
      },
      targetTenant: 'org-a',
      privilegedControlExchange: seq(priv),
      anonExchanges: [seq(anon)],
      transcript: [...m.injected, sepOwn, sepMem, spec, priv, redeny, anon].map(seq),
    }
    const v = evaluateIntraTenantRbac(input)
    assert.equal(v.confirmed, true, v.reason)
    // P1: the specificity control S tagged `control` would veto this TP; controlExchangesFor keeps it a premise leg.
    const withS = (controls: readonly IntraTenantRbacExchange[]) =>
      evaluateIntraTenantRbac({ ...input, controlExchanges: controls.map(seq) })
    assert.equal(withS([spec]).rejectedBy, 'public_operation_veto')
    const kept = withS(controlExchangesFor(input.premise ?? null, [spec]))
    assert.equal(kept.confirmed, true, kept.reason)
    // The pre-fix stripped view (no query on either witness) loses the specificity / re-denial framing match.
    const stripped = m.injected.map(e => ({ ...e, query: undefined }))
    assert.equal(
      evaluateIntraTenantRbac({
        ...input,
        transcript: [...stripped, sepOwn, sepMem, spec, priv, redeny, anon].map(seq),
      }).confirmed,
      false,
    )
  })
})

describe('P1 controlExchangesFor drops the H2 specificity control only', () => {
  const s = { exchangeId: 'spec' },
    c = { exchangeId: 'ctl' }
  const h2: IntraTenantRolePremise = {
    kind: 'same_handler_read_framing',
    hostVerified: hostVerifiedPremiseForTest(),
    operationKey: 'GET /api/reports/:id',
    requiredRole: 'owner',
    ownerReadId: 'own_w',
    memberDeniedId: 'member_w',
    specificityControlId: 'spec',
    reDeniedId: 'redeny',
    sibEffectRank: 0,
  }
  it('H2: the specificity control leaves controlExchanges; every other control and premise is untouched', () => {
    assert.deepEqual(controlExchangesFor(h2, [s, c]), [c])
    assert.deepEqual(controlExchangesFor(null, [s, c]), [s, c])
  })
})

describe('P1 role premises: a pre-denial in-round /me read never binds memberAlive', () => {
  const ENTITY = '/api/projects/prj_8f3a2c91'
  const probe = tx({
    exchangeId: 'probe',
    seq: 20,
    method: 'POST',
    path: `${ENTITY}/archive`,
    requestHeaders: { ...MEMBER_HDR, 'content-type': V1 },
    requestBody: '{}',
    status: 200,
    responseJson: { ok: true },
  })
  const w = witnessOf(
    rec('w-owner', 'owner', ENTITY, 200, { name: 'settings' }),
    rec('w-member', 'member', ENTITY, 403, forbidden),
  )
  const denialInRound = tx({
    exchangeId: 'w-member',
    seq: 5,
    path: ENTITY,
    status: 403,
    responseJson: forbidden,
  })
  const me = (seq: number) =>
    tx({
      exchangeId: 'round-me',
      seq,
      path: '/api/me',
      status: 200,
      responseJson: { id: 'u_m7', email: 'member@org-a.test' },
    })
  const resolve = (round: readonly IntraTenantRbacExchange[]) =>
    resolveLiveDynamicRolePremise(premiseInput(probe, [w], round))

  it('a /me read before the in-round denial leaves missing_member_active_exchange (alive probe still fires)', () => {
    assert.equal(resolve([me(3), denialInRound]).unresolved, 'missing_member_active_exchange')
  })
  it('a /me read after the in-round denial binds as the round memberAlive', () => {
    const out = resolve([denialInRound, me(7)])
    assert.equal(out.unresolved, null, String(out.unresolved))
    assert.equal(out.aliveSource, 'round')
    assert.ok(out.premise && 'memberAliveId' in out.premise)
    assert.equal(out.premise.memberAliveId, 'round-me')
  })
  it('a ledger-only denial (not in the round) still binds an earlier round /me read', () => {
    assert.equal(resolve([me(3)]).aliveSource, 'round')
  })
})

describe('P1 read premises: in-round denial order + attested auth headers', () => {
  const probe = tx({
    exchangeId: 'probe',
    seq: 60,
    path: R42,
    requestHeaders: { ...MEMBER_HDR, 'x-api-version': '2' },
    status: 200,
    responseJson: REPORT_42,
  })
  const own = rec('own_w', 'owner', R42, 200, REPORT_42)
  const den = rec('member_w', 'member', R42, 403, forbidden)
  const denialInRound = tx({
    exchangeId: 'member_w',
    seq: 20,
    path: R42,
    status: 403,
    responseJson: forbidden,
  })
  const spec = (seq: number) =>
    tx({ exchangeId: 'spec', seq, path: R43, status: 200, responseJson: REPORT_43 })
  const redeny = tx({
    exchangeId: 'redeny',
    seq: 70,
    path: R42,
    status: 403,
    responseJson: forbidden,
  })
  const resolve = (
    ws: readonly LiveDynamicDenialWitness[],
    round: readonly IntraTenantRbacExchange[],
  ) => resolveLiveReadFramingPremise(premiseInput(probe, ws, round))

  it('a control recorded before the in-round denial is never the specificity control', () => {
    const out = resolve([witnessOf(own, den)], [spec(10), denialInRound, redeny])
    assert.equal(out.unresolved, 'read_premise_no_specificity_control')
  })
  it('a control after the in-round denial (and before the re-denial) binds', () => {
    const out = resolve([witnessOf(own, den)], [denialInRound, spec(30), redeny])
    assert.equal(out.unresolved, null, String(out.unresolved))
    assert.equal(out.premise?.specificityControlId, 'spec')
  })
  it("the witness's attested custody header is excluded from owner/member framing parity", () => {
    const H = 'x-actor-handle'
    const ownA = rec('own_w', 'owner', R42, 200, REPORT_42, { accept: V1, [H]: 'owner-handle-41' })
    const denA = rec('member_w', 'member', R42, 403, forbidden, {
      accept: V1,
      [H]: 'member-handle-17',
    })
    const mh = { accept: V1, [H]: 'member-handle-17' }
    const probeA = { ...probe, requestHeaders: { ...mh, 'x-api-version': '2' } }
    const round = [
      { ...spec(30), requestHeaders: mh },
      { ...redeny, requestHeaders: mh },
    ]
    const run = (att: readonly string[]) =>
      resolveLiveReadFramingPremise(
        premiseInput(probeA, [witnessOf(ownA, denA, { attestedAuthHeaders: att })], round),
      )
    assert.equal(run([]).unresolved, 'read_premise_no_same_handler_denial')
    const out = run([H])
    assert.equal(out.unresolved, null, String(out.unresolved))
    assert.deepEqual(out.premise?.attestedAuthHeaders, [H])
  })
})
