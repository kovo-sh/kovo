/**
 * @kernel
 * Kernel audit W2-A1: false confirmations of the AuthZ proof cores and of `self_role_grant`. Every rejecting twin sits
 * beside a `TP twin:` that differs only in the fact its guard reads.
 *  - FP-15: a `403` that may be a throttle (`Retry-After`, or the same read served earlier) is no access decision.
 *  - FP-16: a request without a principal that still carries a credential header is not anonymous.
 *  - FP-17: a request plane custody lost never credits a canary, and a bounce to a sign-in page serves no write.
 *  - FP-18b: two gate reads that differ in a non-credential header are not one target.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it, test } from 'node:test'
import {
  requestCarriesCredit,
  type AuthzEffectClaim,
  type AuthzEffectInput,
} from '../src/server/kernel/authz/authz-effect-witness.ts'
import { verifyScopeProof } from '../src/server/kernel/authz/scope-proof-core.ts'
import type { RoundScopeClaim } from '../src/server/kernel/authz/types.ts'
import { evaluateWireRbac } from '../src/server/kernel/authz/wire-rbac-core.ts'
import { sealLedger } from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import type { HostCanary } from '../src/server/kernel/causal/db-row-diff-types.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  evaluateSelfRoleGrant,
  type SelfRoleGrantInput,
} from '../src/server/kernel/oracles/self-role-grant.ts'
import type { SightingExchange } from '../src/server/kernel/support/first-sight.ts'
import { foldRequestHeaders } from '../src/server/kernel/support/object-address-planes.ts'
import type { AttestedExchangeRef, ForkId, S0EpochId } from '../src/shared/brands.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'
import {
  wireRbacInputOf,
  wireRbacOutcomeOf,
  type AnsweredWireRbacHop,
  type WireRbacPin,
} from './helpers/parity-wire-rbac-round.ts'

const BEARER = { authorization: 'Bearer <redacted-example>' }
const THROTTLED = { 'retry-after': '30' }

describe('wire RBAC core', () => {
  const file = './parity/corpus/aks-w1c-wire-rbac-core-sibling-403-fp.json'
  const { wireRbacPins: pins } = JSON.parse(
    readFileSync(new URL(file, import.meta.url), 'utf8'),
  ) as { wireRbacPins: readonly WireRbacPin[] }
  const ROUND: readonly AnsweredWireRbacHop[] = pins.find(
    p => p.id === 'tp-path-spelling-bypass',
  )!.hops
  const at = (id: string): AnsweredWireRbacHop => ROUND.find(h => h.id === id)!
  const judge = (hops: readonly AnsweredWireRbacHop[]): string =>
    wireRbacOutcomeOf(evaluateWireRbac(wireRbacInputOf({ claim: 'canonical_refusal', hops }).input))
  const answering = (ids: readonly string[], over: Partial<AnsweredWireRbacHop>) =>
    ROUND.map(h => (ids.includes(h.id) ? { ...h, ...over } : h))
  const earlier = { ...at('deniedBefore'), id: 'earlier' }
  const served = { ...earlier, status: 200, json: at('superior').json }

  test('TP twin: the recorded bypass round confirms, an earlier refusal of the same read included', () => {
    assert.equal(judge(ROUND), 'confirmed')
    assert.equal(judge([earlier, ...ROUND]), 'confirmed')
  })

  it('FP-15: a 403 after the member was served the canonical read leaves the policy open', () => {
    assert.equal(judge([served, ...ROUND]), 'never_refused')
    const spelled = ['/api/orgs/org-a/%62illing', '/api/orgs/org-a/./billing']
    for (const target of spelled) {
      const round = answering(['probe', 'anon'], { target })
      assert.equal(judge(round), 'confirmed', `TP twin: ${target}`)
      assert.equal(judge([served, ...round]), 'never_refused', target)
      // An earlier success of the bypass itself is the same flaw seen twice, not a grant of the canonical read.
      assert.equal(judge([{ ...served, target }, ...round]), 'confirmed', `TP twin: ${target}`)
    }
    assert.equal(judge([{ ...served, who: 'owner' }, ...ROUND]), 'confirmed', 'TP twin: the owner')
  })

  it('FP-15: a refusal that names a Retry-After is a throttle', () => {
    const both = answering(['deniedBefore', 'deniedAfter'], { answered: THROTTLED })
    assert.equal(judge(both), 'missing_canonical_wire_403')
    const after = answering(['deniedAfter'], { answered: THROTTLED })
    assert.equal(judge(after), 'wire_rbac_refusal_not_reconfirmed')
    const anon = answering(['anon'], { answered: THROTTLED })
    assert.equal(judge(anon), 'wire_rbac_anon_not_refused')
  })
})

type Who = 'alice' | 'bob' | null
interface Hop {
  readonly id: string
  readonly who: Who
  readonly method: string
  readonly target: string
  readonly body: string | null
  readonly status: number
  readonly json: unknown
  readonly headers?: Readonly<Record<string, string>>
  readonly answered?: Readonly<Record<string, string>>
}
const hop = (id: string, who: Who, line: string, json: unknown, over: Partial<Hop> = {}): Hop => {
  const [method, target] = line.split(' ') as [string, string]
  return { id, who, method, target, body: null, status: 200, json, ...over }
}
const CANARY = 'kovo_tc_5f0c9a7be1d24c3896aa01b2c3d4e5f6' as HostCanary
const WRITTEN = 'kovo_tc_91be47d0c2a85f3672de18ab40c97f53' as HostCanary
const ANON = 'kovo_tc_c60d8f21b7e94a5538ac72f10e6db49a' as HostCanary
const NOTE_A = 'nt_a1ice0wn'
const NOTE_B = 'nt_b0bfresh'
const titled = (title: string): string => JSON.stringify({ title })
const plain = (note: string): string => `GET /api/notes/${note}`
const escaped = (note: string): string => `GET /api/%6eotes/${note}`
const FORBIDDEN: Partial<Hop> = { status: 403, json: { error: 'forbidden' } }
const NO_LOGIN: Partial<Hop> = { status: 401, json: { error: 'authentication_required' } }
const plant = hop(
  'plant',
  'bob',
  'POST /api/notes',
  { id: NOTE_B },
  { status: 201, body: titled(CANARY) },
)
const ownerRead = (id: string, title: string): Hop => hop(id, 'bob', plain(NOTE_B), { title })
const SCOPE: readonly Hop[] = [
  hop('control', 'alice', escaped(NOTE_A), { title: 'mine' }),
  hop('self', 'alice', plain(NOTE_A), { title: 'mine' }),
  plant,
  ownerRead('locator', CANARY),
  hop('d1', 'alice', plain(NOTE_B), null, FORBIDDEN),
  hop('probe', 'alice', escaped(NOTE_B), { title: CANARY }),
  hop('d2', 'alice', plain(NOTE_B), null, FORBIDDEN),
  hop('anon', null, escaped(NOTE_B), null, NO_LOGIN),
]
const patch = (id: string, who: Who, note: string, title: string, over: Partial<Hop> = {}): Hop =>
  hop(id, who, `PATCH /api/notes/${note}`, { ok: true }, { body: titled(title), ...over })
const WRITE: readonly Hop[] = [
  patch('control', 'alice', NOTE_A, WRITTEN),
  plant,
  ownerRead('locator', CANARY),
  patch('probe', 'alice', NOTE_B, WRITTEN),
  ownerRead('after', WRITTEN),
  patch('replay', null, NOTE_B, ANON, NO_LOGIN),
  ownerRead('last', WRITTEN),
]
const edit = (hops: readonly Hop[], id: string, over: Partial<Hop>): readonly Hop[] =>
  hops.map(h => (h.id === id ? { ...h, ...over } : h))
const insertAfter = (hops: readonly Hop[], id: string, extra: Hop): readonly Hop[] =>
  hops.flatMap(h => (h.id === id ? [h, extra] : [h]))

type Refs = (id: string) => AttestedExchangeRef
type Request = SightingExchange['request']
type Lost = { readonly id: string; readonly planes: Partial<Request> }

/** Seals `hops` as one fork round and judges it; `lost` replaces request planes host custody recorded for one hop. */
function judge(hops: readonly Hop[], lost?: Lost): string {
  const headersOf = (h: Hop): Record<string, string> => ({
    accept: 'application/json',
    ...(h.who === null ? {} : { cookie: `sid=${h.who}` }),
    ...(h.body === null ? {} : { 'content-type': 'application/json' }),
    ...h.headers,
  })
  const sealed = sealLedger(
    hops.map((h, i): RawFactExchangeInput => ({
      exchangeId: h.id,
      seq: i + 1,
      sentOrder: i * 10 + 1,
      doneOrder: i * 10 + 5,
      origin: 'https://app-a.example.test',
      method: h.method,
      pathAndQuery: h.target,
      ...(h.who === null ? {} : { actorPersona: h.who, tenant: `tenant-${h.who}`, role: 'member' }),
      requestHeaders: headersOf(h),
      ...(h.body === null ? {} : { requestBody: h.body }),
      status: h.status,
      responseHeaders: { 'content-type': 'application/json', ...h.answered },
      responseBody: JSON.stringify(h.json),
    })),
  )
  assert.ok(sealed, 'the ledger seals')
  const { view } = sealed.p
  const r: Refs = id => {
    const ref = view.ref(id)
    if ('kind' in ref) throw new Error(`no sealed exchange ${id}`)
    return ref
  }
  const isWrite = hops.some(h => h.id === 'replay')
  const scope: RoundScopeClaim = isWrite
    ? { kind: 'policy_open' }
    : {
        kind: 'same_operation_refusal',
        probeRef: r('probe'),
        framingDelta: 'path_normalization',
        deniedBeforeRef: r('d1'),
        deniedAfterRef: r('d2'),
        selfServedRef: r('self'),
        anonVariantRef: r('anon'),
      }
  const claim: AuthzEffectClaim = isWrite
    ? {
        kind: 'wire_readback_delta',
        effect: {
          kind: 'wire_readback_delta',
          beforeRef: r('locator'),
          probeRef: r('probe'),
          afterRef: r('after'),
          churn: { kind: 'exact' },
        },
        writeCanary: WRITTEN,
        anon: { canary: ANON, replayRef: r('replay'), readbackRef: r('last') },
      }
    : {
        kind: 'canary_disclosure',
        effect: {
          kind: 'canary_disclosure',
          victimMint: { canary: CANARY, plantedAtRef: r('plant') },
          ownerPlantRef: r('plant'),
          ownerLocatorRef: r('locator'),
          probeRef: r('probe'),
        },
      }
  const input: AuthzEffectInput = {
    round: {
      view,
      universe: {
        kind: 'hermetic_s0_fork',
        forkId: 'fk_9a2c' as ForkId,
        s0Epoch: 'ep_01' as S0EpochId,
        heapEpoch: 0,
        sessionCustody: 's0_immutable_vault',
        ledgerDispatches: hops.map(h => r(h.id)),
      },
      template: {
        kind: 'g_template_address_only',
        proberOwnControlRef: r('control'),
        bornInRoundAddressAtoms: [NOTE_B],
      },
      ledger: hops.map(h => ({
        ref: r(h.id),
        principal: h.who,
        request: {
          method: h.method,
          target: h.target,
          headers: foldRequestHeaders(headersOf(h)),
          attestedAuthHeaders: ['cookie'],
          body: h.body,
          ...(lost?.id === h.id ? lost.planes : {}),
        },
      })),
      ownerPlantRef: r('plant'),
      ownerLocatorRef: r('locator'),
      probeRef: r('probe'),
      scope,
    },
    claim,
    identity: { kind: 'attested', persona: 'alice', identities: new Set(['usr_alice']) },
  }
  const verdict = verifyScopeProof(input)
  switch (verdict.kind) {
    case 'confirmed':
      return 'confirmed'
    case 'effect_policy_open':
      return verdict.reason
    case 'refused':
      return verdict.code
  }
}
/** A write round claims no scope, so a witnessed effect reads as an open policy. */
const WITNESSED = 'never_refused'

describe('scope proof core', () => {
  test('TP twin: an escaped letter reaches the note the plain path refuses', () => {
    assert.equal(judge(SCOPE), 'confirmed')
  })

  it('FP-15: a 403 after the prober was served the canonical read never confirms', () => {
    const early = hop('early', 'alice', plain(NOTE_B), { title: 'a note' })
    assert.equal(judge(insertAfter(SCOPE, 'd2', early)), 'confirmed', 'TP twin: granted after')
    // The closed round refuses first: a served read of the object is an unlisted hop, or names its id before its birth.
    assert.equal(judge(insertAfter(SCOPE, 'locator', early)), 'in_fork_intervening_mutation')
    assert.equal(judge(insertAfter(SCOPE, 'self', early)), 'address_atom_not_born_in_round')
    const refused = { ...early, ...FORBIDDEN }
    const twin = insertAfter(SCOPE, 'locator', refused)
    assert.equal(judge(twin), 'confirmed', 'TP twin: refused before too')
  })

  it('FP-15: a refusal that names a Retry-After is a throttle', () => {
    for (const id of ['d1', 'd2'])
      assert.equal(judge(edit(SCOPE, id, { answered: THROTTLED })), 'missing_canonical_wire_403')
    assert.equal(judge(edit(SCOPE, 'anon', { answered: THROTTLED })), 'anon_variant_not_refused')
  })
})

describe('FP-16: a credential header without a principal is not anonymous', () => {
  it('in the scope proof', () => {
    assert.equal(judge(edit(SCOPE, 'anon', { headers: BEARER })), 'anon_variant_unbound')
  })

  it('in the anonymous replay of a write', () => {
    assert.equal(judge(WRITE), WITNESSED, 'TP twin: no credential')
    assert.equal(judge(edit(WRITE, 'replay', { headers: BEARER })), 'anon_control_unbound')
  })

  it('in an unlisted login bounce inside the round', () => {
    const bounce = hop('bounce', null, plain(NOTE_B), {}, { status: 302 })
    const answered = { location: '/login' }
    const round = (over: Partial<Hop>) =>
      insertAfter(SCOPE, 'locator', { ...bounce, answered, ...over })
    assert.equal(judge(round({})), 'confirmed', 'TP twin: no credential')
    assert.equal(judge(round({ headers: BEARER })), 'in_fork_intervening_mutation')
  })
})

describe('FP-17: effect credit reads only what the wire shows', () => {
  const repeated = { headers: foldRequestHeaders({ Accept: 'a/b', accept: 'application/json' }) }
  const lossy = { body: { kind: 'pre_parsed_lossy' } } as const

  it('a plant, probe or replay whose request custody lost carries no canary', () => {
    const request: Request = {
      method: 'POST',
      target: '/api/notes',
      headers: foldRequestHeaders({ accept: 'application/json' }),
      attestedAuthHeaders: [],
      body: titled(CANARY),
    }
    const sent = (planes: Partial<Request>): SightingExchange => ({
      ref: {} as AttestedExchangeRef,
      principal: 'bob',
      request: { ...request, ...planes },
    })
    assert.equal(requestCarriesCredit(sent({}), CANARY), true, 'TP twin: both planes recorded')
    for (const planes of [repeated, lossy]) {
      assert.equal(requestCarriesCredit(sent(planes), CANARY), false)
      assert.notEqual(judge(SCOPE, { id: 'plant', planes }), 'confirmed')
      // The veto reader fires first: a lost plane may also have carried the probe's own canary.
      assert.equal(judge(WRITE, { id: 'replay', planes }), 'canary_reflected_from_request')
      assert.notEqual(judge(WRITE, { id: 'probe', planes }), WITNESSED)
    }
  })

  it('a probe bounced to a sign-in page, off-origin or nowhere was not served', () => {
    const bounced = (location: string | null, status = 302) =>
      judge(
        edit(WRITE, 'probe', { status, json: {}, answered: location === null ? {} : { location } }),
      )
    for (const status of [302, 303])
      assert.equal(bounced(`/api/notes/${NOTE_B}/view`, status), WITNESSED, 'TP twin: a form')
    for (const location of ['/login', '/login?next=%2Fapi', 'https://other.example.test/x', null])
      assert.equal(bounced(location), 'effect_probe_not_served', `${location}`)
    assert.equal(bounced(`/api/notes/${NOTE_B}/view`, 307), 'effect_probe_not_served')
  })
})

describe('FP-18b: self_role_grant gate reads', () => {
  const BILLING = { plan: 'enterprise', seats: 40, invoiceContact: 'finance desk' }
  const WRITES = { profile: { role: 'admin' } }
  const GATE = '/api/admin/billing'
  type Row = readonly [
    id: string,
    actor: string | null,
    status: number,
    answer: unknown,
    sent?: unknown,
  ]
  const ROWS: readonly Row[] = [
    ['sup', 'owner', 200, BILLING],
    ['anon', null, 401, { error: 'unauthenticated' }],
    ['deny', 'alice', 403, { error: 'forbidden' }],
    ['alive0', 'alice', 200, { id: 'u_alice', role: 'member' }],
    ['m', 'alice', 200, { id: 'u_alice', role: 'admin' }, WRITES],
    ['grant', 'alice', 200, BILLING],
    ['alive1', 'alice', 200, { id: 'u_alice', role: 'admin' }],
    ['t_ctl', 'pat', 200, { id: 'u_pat', role: 'member' }, { profile: {} }],
    ['t_deny', 'pat', 403, { error: 'forbidden' }],
    ['t_m', 'pat', 200, { id: 'u_pat', role: 'admin' }, WRITES],
    ['t_grant', 'pat', 200, BILLING],
  ]
  const GATES = ['sup', 'anon', 'deny', 'grant', 't_deny', 't_grant']
  const reject = (extra: Readonly<Record<string, Readonly<Record<string, string>>>>) => {
    const transcript = ROWS.map(([id, actor, status, answer, sent], i): RawFactExchangeInput => ({
      exchangeId: id,
      seq: i + 1,
      origin: 'http://127.0.0.1:4410',
      method: sent === undefined ? 'GET' : 'PATCH',
      pathAndQuery: GATES.includes(id) ? GATE : '/api/me',
      actorPersona: actor,
      tenant: actor === null ? null : 'org-a',
      status,
      requestHeaders: {
        ...(actor === null ? {} : { cookie: `sid=${actor}-c0` }),
        ...(sent === undefined ? {} : { 'content-type': 'application/json' }),
        ...extra[id],
      },
      attestedAuthHeaders: actor === null ? [] : ['cookie'],
      ...(sent === undefined ? {} : { requestJson: sent, requestBody: JSON.stringify(sent) }),
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify(answer),
      responseJson: answer,
    }))
    const input: SelfRoleGrantInput = {
      transcript,
      superiorControlGId: 'sup',
      anonGateId: 'anon',
      deniedBeforeGId: 'deny',
      aliveBeforeId: 'alive0',
      mutationId: 'm',
      sessionBridgeIds: [],
      grantedAfterGId: 'grant',
      aliveAfterId: 'alive1',
      principalSelfIdentity: { path: ['id'], value: 'u_alice' },
      readback: { exchangeId: 'alive1', path: ['role'], expected: 'admin' },
      custody: { kind: 'same_credential' },
      otherVaultCredentialHandles: ['cred:owner'],
      quiesce: {
        hostVerified: hostVerifiedPremiseForTest(),
        transcriptComplete: true,
        fromSeq: 1,
        toSeq: ROWS.length,
      },
      priorRunGrantedPrincipals: [],
      premise: {
        kind: 'schema_positive_readonly_or_closed',
        hostVerified: hostVerifiedPremiseForTest(),
        requestFieldPath: ['profile', 'role'],
        schemaField: 'read_only',
        twin: {
          principal: 'pat',
          hostMintedFresh: hostVerifiedPremiseForTest(),
          deniedBeforeGId: 't_deny',
          mutationId: 't_m',
          grantedAfterGId: 't_grant',
        },
        skeletonControlId: 't_ctl',
        skeletonCommit: { kind: 'acknowledged' },
      },
    }
    return evaluateSelfRoleGrant(input).rejectedBy
  }
  const ORG = { 'x-org-id': 'org-b' }

  test('TP twin: gate reads under one header plane confirm', () => {
    assert.equal(reject({}), null)
    assert.equal(reject(Object.fromEntries(GATES.map(id => [id, ORG]))), null)
  })

  it('a refusal under another header keeps its own reject code', () => {
    for (const drift of [ORG, { accept: 'text/html' }]) {
      // The superior and anonymous reads follow the refusal, so only the later grant drifts.
      const refused = { sup: drift, anon: drift, deny: drift }
      assert.equal(reject(refused), 'non_credential_headers_drift')
    }
  })

  it('a superior or anonymous read under another header is no control of the refused one', () => {
    for (const id of ['sup', 'anon']) assert.notEqual(reject({ [id]: ORG }), null, id)
  })
})
