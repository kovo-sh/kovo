/**
 * @kernel c60-4198fac91a / c60-c02f9f85c1: control / twin / readback pairing binds every sealed request plane
 * (`sameTargetExceptValue`), never a route, template or family alone.
 *
 * A request header that selects the read object (an org / tenant selector), a query key or a body field can differ
 * on a paired arm while the route matches, so the arm reads or refuses a different object than the probe's. Each
 * consumer below pins the FP (selector divergence rejects) beside its clean twin (same selector on both arms confirms):
 * `authority_twin_mass_assign` readbacks, the OOB direct-internal refusal twin (host fact log -> sealed facts ->
 * adapter -> kernel), and the composite Mode B pre-chain denied control. c60-fce987ea7f adds the credential plane (a
 * selector cookie rides `Cookie`), case-variant header repeats, the denied-control / benign-write kinds (step-up, CSRF,
 * mass-assign), the Mode B post-chain readback and decoded GraphQL / RPC arguments. Zero internal mocks.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import '../src/server/terminal-oracle-registry.ts'
import { writerPrivilegeOf } from '../src/server/verify/coding-prove/oob/causal-assembly.ts'
import { verifyCompositeReceipt } from '../src/server/composite-receipt.ts'
import type { CompositeProofReceipt, HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import {
  freezeHostArmIdentity,
  type HostArmIdentity,
} from '../src/server/core/ports/arm-identity-port.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { OobBoundaryEvidence } from '../src/server/kernel/causal/effects/oob-blind-exec-effect.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  type AuthorityTwinMassAssignInput,
  evaluateAuthorityTwinMassAssign,
  evaluateProtocolStateOracle,
} from '../src/server/kernel/oracles/protocol-state.ts'
import {
  sameTargetExceptValue,
  type SealedRequestPlanes,
} from '../src/server/kernel/support/evidence-binding.ts'
import {
  benignWriteBound,
  controlArmBound,
  csrfValidControlBound,
} from '../src/server/kernel/oracles/protocol-state-readback.ts'
import { nonCredHeadersMatch } from '../src/server/kernel/support/request-credentials.ts'
import type { ImpactStep } from '../src/server/proof-receipt.ts'
import { OOB_DIRECT_TARGET } from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'
import {
  buildOobCustodyCausalRequest,
  settleOobCustodyCausal,
  type OobCausalHostRound,
} from '../src/server/verify/coding-prove/prove-causal-oob-producer.ts'
import { readOnlyPremises } from './helpers/mass-assign-premise.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'
import { brokerArmIdentityOf } from './helpers/broker-arm-identity.ts'
import { PRE_W1_ARM_IDENTITY } from './helpers/pre-w1-arm-identity.ts'

// ===== 1. the shared primitive over every sealed request plane =====

const planes = (over: Partial<SealedRequestPlanes> = {}): SealedRequestPlanes => ({
  origin: 'https://app.example.test',
  method: 'POST',
  pathAndQuery: '/api/items/i-1?view=full&lang=en',
  headers: {
    requestHeaders: { 'x-org-id': 'org-a', authorization: 'Bearer a' },
    attestedAuthHeaders: [],
  },
  body: '{"url":"https://a.example.test/x","mode":"fetch"}',
  armIdentity: PRE_W1_ARM_IDENTITY,
  ...over,
})
const hdr = (h: Record<string, string>): SealedRequestPlanes['headers'] => ({
  requestHeaders: h,
  attestedAuthHeaders: [],
})
const NONE = { kind: 'none' } as const
const ONE = { kind: 'one_value' } as const
const ANY_OP = { kind: 'any_operation', principal: 'same', body: 'same_method' } as const
const READBACK = { kind: 'any_operation', principal: 'other', body: 'free' } as const
const OTHER_BODY = { kind: 'other_body' } as const
const DENIED = { kind: 'denied_control', principal: 'same', body: { kind: 'equal' } } as const
const PRE_CHAIN = { kind: 'any_operation', principal: 'denied', body: 'same_method' } as const

describe('sameTargetExceptValue: every sealed request plane binds (@kernel)', () => {
  it('clean twins: reordered query keys, unreserved escapes, credentials and one varied value bind', () => {
    const p = planes()
    assert.equal(sameTargetExceptValue(p, planes(), NONE), true)
    const reordered = planes({ pathAndQuery: '/api/items/i-1?lang=e%6E&view=full' })
    assert.equal(sameTargetExceptValue(p, reordered, NONE), true)
    // Cookie order never matters; every cookie value repeats exactly.
    const jar = (cookie: string) => planes({ headers: hdr({ 'x-org-id': 'org-a', cookie }) })
    assert.equal(sameTargetExceptValue(jar('sid=s1; org=a'), jar('org=a; sid=s1'), NONE), true)
    const carrier = planes({ body: '{"mode":"fetch","url":"http://10.0.0.9/s"}' })
    assert.equal(sameTargetExceptValue(p, carrier, ONE), true)
    const getRead = planes({ method: 'GET', body: '' })
    assert.equal(sameTargetExceptValue(p, getRead, ANY_OP), true)
    const otherReader = planes({ method: 'GET', body: '', headers: hdr({ 'x-org-id': 'org-a' }) })
    assert.equal(sameTargetExceptValue(p, otherReader, READBACK), true)
    const benign = planes({ body: '{"note":"hello"}' })
    assert.equal(sameTargetExceptValue(p, benign, OTHER_BODY), true)
  })

  it('FP: a selector header, query key or body field divergence never binds', () => {
    const p = planes()
    const header = planes({ headers: hdr({ 'x-org-id': 'org-b', authorization: 'Bearer a' }) })
    const extraHeader = planes({
      headers: hdr({ 'x-org-id': 'org-a', 'x-tenant': 't-2', authorization: 'Bearer a' }),
    })
    const query = planes({ pathAndQuery: '/api/items/i-1?view=full&lang=en&org=b' })
    for (const varied of [NONE, ONE, ANY_OP, READBACK, OTHER_BODY])
      for (const c of [header, extraHeader, query])
        assert.equal(sameTargetExceptValue(p, c, varied), false, JSON.stringify([varied, c]))
    const twoValues = planes({ body: '{"url":"http://10.0.0.9/s","mode":"strict"}' })
    assert.equal(sameTargetExceptValue(p, twoValues, ONE), false)
    const extraField = planes({ body: '{"url":"http://10.0.0.9/s","mode":"fetch","org":"b"}' })
    assert.equal(sameTargetExceptValue(p, extraField, ONE), false)
    const oneValue = planes({ body: '{"url":"http://10.0.0.9/s","mode":"fetch"}' })
    assert.equal(sameTargetExceptValue(p, oneValue, NONE), false)
    const plusSpace = planes({ pathAndQuery: '/api/items/i-1?view=full&lang=e+n' })
    const pctSpace = planes({ pathAndQuery: '/api/items/i-1?view=full&lang=e%20n' })
    assert.equal(sameTargetExceptValue(plusSpace, pctSpace, NONE), false)
    const otherPath = planes({ pathAndQuery: '/api/items/i-2?view=full&lang=en' })
    assert.equal(sameTargetExceptValue(p, otherPath, ANY_OP), false)
    // c60-96d53360f6 G1: an unattested credential change (a swapped org-scoped bearer, a rotated session cookie beside
    // the same selector) is indistinguishable from a selector swap on the wire: it never binds.
    const otherCred = planes({ headers: hdr({ 'x-org-id': 'org-a', authorization: 'Bearer b' }) })
    const jar = (cookie: string) => planes({ headers: hdr({ 'x-org-id': 'org-a', cookie }) })
    for (const varied of [NONE, ONE, ANY_OP, OTHER_BODY, DENIED]) {
      assert.equal(sameTargetExceptValue(p, otherCred, varied), false, JSON.stringify(varied))
      const [a, b] = [jar('sid=s1; org=a'), jar('org=a; sid=s2')]
      assert.equal(sameTargetExceptValue(a, b, varied), false, JSON.stringify(varied))
    }
  })

  it('fails closed on an unobserved or ambiguous plane', () => {
    const p = planes()
    for (const c of [
      planes({ origin: null }),
      planes({ origin: 'https://other.example.test' }),
      planes({ headers: null }),
      planes({ body: null }),
      planes({ pathAndQuery: null }),
      planes({ body: '{"url":"https://a.example.test/x","url":"x","mode":"fetch"}' }),
    ])
      assert.equal(sameTargetExceptValue(p, c, ONE), false, JSON.stringify(c))
  })
})

// ===== 2. protocol-state readbacks (authority_twin_mass_assign) =====

const ORIGIN = 'https://app.example.test'
const who = { principalId: 'writer-w', credentialFingerprint: 'fp-writer-w' }
const arm = (exchangeId: string, seq: number, method: string, extra: Record<string, unknown>) => ({
  exchangeId,
  seq,
  origin: ORIGIN,
  method,
  pathAndQuery: '/api/me',
  status: 200,
  ...who,
  ...extra,
})

function massInput(after: Record<string, unknown>): AuthorityTwinMassAssignInput {
  const org = (id: string) => ({ requestHeaders: { 'x-org-id': id } })
  return {
    vulnClass: 'mass_assignment',
    restrictedWritePath: ['role'],
    restrictedReadPath: ['role'],
    attackerValue: 'admin',
    benignFieldPath: ['bio'],
    benignValue: 'hello',
    beforeReadback: arm('before', 1, 'GET', {
      ...org('org-a'),
      responseJson: { bio: 'old', role: 'member' },
    }),
    benignControlWrite: arm('benign', 2, 'PATCH', {
      ...org('org-a'),
      requestJson: { bio: 'hello' },
      responseJson: { ok: true },
    }),
    cleanTwinReadback: arm('twin', 3, 'GET', {
      ...org('org-a'),
      responseJson: { bio: 'hello', role: 'member' },
    }),
    probeWrite: arm('probe', 4, 'PATCH', {
      ...org('org-a'),
      requestJson: { role: 'admin' },
      responseJson: { ok: true },
    }),
    // org-b: the writer is legitimately admin there; the server ignored `role` on the probe.
    afterReadback: arm('after', 5, 'GET', {
      ...org('org-a'),
      responseJson: { bio: 'hello', role: 'admin' },
      ...after,
    }),
    transcript: [],
    writerAuthority: {
      hostVerified: hostVerifiedPremiseForTest(),
      principalId: 'writer-w',
      privilege: 'low_priv',
    },
    restrictedFieldPremise: readOnlyPremises('PATCH', '/api/me', ['role'])[0],
  } as unknown as AuthorityTwinMassAssignInput
}

describe('authority_twin_mass_assign readbacks bind selector headers (@kernel)', () => {
  it('FP: an after-readback selecting another object by header does not confirm', () => {
    for (const h of [{ 'x-org-id': 'org-b' }, { 'x-org-id': 'org-a', 'x-tenant-id': 't-2' }, {}]) {
      const v = evaluateAuthorityTwinMassAssign(massInput({ requestHeaders: h }))
      assert.equal(v.confirmed, false, `confirmed via ${JSON.stringify(h)}: ${v.reason}`)
      assert.equal(v.rejectedBy, 'authority_twin_mass_assign_after_readback_echo')
    }
  })

  it('clean twin: the same selector header on every readback still confirms', () => {
    const v = evaluateAuthorityTwinMassAssign(massInput({}))
    assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
  })
})

// ===== 3. OOB direct-internal refusal twin (oob-boundary-tier `sameShape`) =====

const RUN = 'run-oob-c60-route-bind-0001'
const OOB_ORIGIN = 'http://127.0.0.1:4999'
const PROBE = 'probeCanaryAlpha7Q2mX9vL4kT8wN3z'
const CONTROL = 'controlCanaryBeta5R1nY6pJ2hD7sK0'
const SENTINEL = 'internalSentinelGamma3W8qR5tY1uI6oP'
const DIRECT_SENTINEL = 'directSentinelEpsilon9Kc3Vb7Nm1Qw5'
const DIRECT_ID = 'ex-direct'
const sha256 = (s: string) => createHash('sha256').update(s).digest('hex')
const minted = (value: string) => ({ kind: 'host_minted', value, entropyBits: 128 }) as const
type Custody = Extract<OobBoundaryEvidence, { kind: 'broker_custody' }>
type Receipt = Custody['sentinelReceipts'][number]
const receipt = (over: Partial<Receipt>): Receipt => ({
  token: SENTINEL,
  tokenRunId: RUN,
  receiptKind: 'internal_hit',
  protocol: 'http',
  receivedAtMs: 2600,
  servedSecretSha256: sha256('5b9d2f4a6c8e0a1b3d5f7a9c1e3b5d70'),
  ...over,
})
const cohostedBlind: OobBoundaryEvidence = {
  kind: 'broker_custody',
  runId: RUN,
  spentTokens: [],
  readback: { kind: 'none' },
  sentinelReceipts: [
    receipt({
      token: PROBE,
      receiptKind: 'redirect_served',
      receivedAtMs: 2500,
      servedSecretSha256: sha256(SENTINEL),
    }),
    receipt({ receivedAtMs: 2600 }),
  ],
  directInternal: {
    kind: 'refusal_twin',
    exchangeId: DIRECT_ID,
    sentinelToken: DIRECT_SENTINEL,
    observedUntilMs: 600 + 2600 + 15_000,
    listenerReceipts: [],
  },
}

interface DirectShape {
  readonly path: string
  readonly headers: Record<string, string>
}
/** The broker's sealed egress identity per recorded row id (absent = unprojected: `fact_log_unbound`, never binds). */
type Arms = Readonly<Record<string, Readonly<HostArmIdentity>>>
/** pmr-194d47296ff5: by default every row carries the broker-attested identity of the one member persona `m`. */
const BROKER_ARMS: Arms = Object.fromEntries(
  ['cx-fetch', 'ex-fetch', DIRECT_ID].map(id => [id, brokerArmIdentityOf('m')]),
)

function oobRound(direct: DirectShape, arms: Arms = BROKER_ARMS): OobCausalHostRound {
  const log = new HostFactLog()
  const rows = [
    { id: 'cx-fetch', path: '/api/preview', url: `https://${CONTROL}.invalid/`, at: 200 },
    { id: 'ex-fetch', path: '/api/preview', url: `http://collector.test/r/${PROBE}`, at: 400 },
    { id: DIRECT_ID, url: `http://10.0.0.9/${DIRECT_SENTINEL}`, at: 600, ...direct },
  ]
  for (const [i, r] of rows.entries())
    log.recordExchange({
      exchangeId: r.id,
      seq: i + 1,
      origin: OOB_ORIGIN,
      method: 'POST',
      pathAndQuery: r.path,
      status: r.id === DIRECT_ID ? 403 : 200,
      actor: 'm',
      actorRole: 'member',
      requestHeaders: {
        'content-type': 'application/json',
        cookie: 'sid=m',
        ...('headers' in r ? r.headers : {}),
      },
      rawRequestBody: JSON.stringify({ url: r.url }),
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: r.id === DIRECT_ID ? '{"error":"forbidden"}' : '{"ok":true}',
      startedAt: r.at,
      durationMs: 10,
      ...(arms[r.id] ? { armIdentity: arms[r.id] } : {}),
    })
  const facts = log.orderedExchanges()
  return {
    runId: RUN,
    facts,
    probe: { canary: minted(PROBE), token: PROBE, exchangeId: 'ex-fetch' },
    control: {
      kind: 'sent',
      carrier: { canary: minted(CONTROL), token: CONTROL, exchangeId: 'cx-fetch' },
    },
    window: { kind: 'direct_trigger' },
    callbacks: [
      {
        token: PROBE,
        protocol: 'http',
        echoScan: 'whole',
        receivedAtMs: 401,
        peerAttestation: { kind: 'attested', runId: RUN, containerId: 'c-app' },
      },
    ],
    watchUntilMs: 900,
    addressClass: 'cohosted_private_internal',
    externalBase: 'attested_private',
    targetScope: OOB_DIRECT_TARGET,
    boundary: cohostedBlind,
    wireAuthCustody: () => ({ kind: 'unprojected', reason: 'broker_unprojected' }),
    binaryCustody: () => null,
    writerPrivilege: writerPrivilegeOf,
    hostOrder: id => {
      const i = facts.findIndex(f => f.exchangeId === id)
      return i < 0
        ? { sentOrder: null, doneOrder: null }
        : { sentOrder: 2 * i + 1, doneOrder: 2 * i + 2 }
    },
  }
}

const untapped = {
  kernel: createKernel(),
  kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis' },
  onCounter: undefined,
} as const

function settled(round: OobCausalHostRound): string {
  const arming = buildOobCustodyCausalRequest(round)
  assert.equal(arming.kind, 'armed')
  if (arming.kind !== 'armed') throw new Error('unreachable')
  const r = settleOobCustodyCausal(untapped, arming)
  if (r.ok)
    return `confirmed:${r.evidence.effect === 'oob_callback' ? r.evidence.oobBoundaryTier : '?'}`
  return 'reason' in r.unsat ? r.unsat.reason : `obligation:${r.unsat.cause.kind}`
}

describe('OOB direct-internal refusal twin binds every sealed request plane (@kernel)', () => {
  it('clean twin: the same endpoint and headers, only the carrier value varied, confirms', () => {
    assert.equal(
      settled(oobRound({ path: '/api/preview', headers: {} })),
      'confirmed:internal_redirect_boundary',
    )
  })

  it('FP: a twin refused behind a selector header or query key never stands in for the probe', () => {
    const directs: readonly DirectShape[] = [
      { path: '/api/preview', headers: { 'x-fetch-policy': 'strict' } },
      { path: '/api/preview?mode=strict', headers: {} },
    ]
    for (const direct of directs)
      assert.equal(
        settled(oobRound(direct)),
        'oob_redirect_direct_internal_unrefused',
        JSON.stringify(direct),
      )
  })

  it("c60-cd586bcd7f: the twin rides the probe arm's own sealed identity; another persona or a missing one never binds", () => {
    const member = (handle: string, token: string) =>
      freezeHostArmIdentity({
        kind: 'attested',
        domain: 'd'.repeat(64),
        principal: { kind: 'persona', handle, tenant: 'org-a', vaultAtomHmacs: [token] },
        atoms: [
          {
            carrier: 'cookie',
            name: 'sid',
            valueHmac: token,
            source: { kind: 'persona_vault', persona: handle },
          },
        ],
        negotiation: [],
      })
    const m = member('m', '1'.repeat(64))
    const same = { 'cx-fetch': m, 'ex-fetch': m, [DIRECT_ID]: m }
    const direct = { path: '/api/preview', headers: {} }
    assert.equal(settled(oobRound(direct, same)), 'confirmed:internal_redirect_boundary')
    for (const [label, arms] of [
      ['another persona', { ...same, [DIRECT_ID]: member('n', '2'.repeat(64)) }],
      [
        'unattested twin',
        {
          ...same,
          [DIRECT_ID]: freezeHostArmIdentity({ kind: 'unattested', reason: 'duplicate_carrier' }),
        },
      ],
      ['unprojected twin beside an attested probe', { 'cx-fetch': m, 'ex-fetch': m }],
    ] as const)
      assert.equal(settled(oobRound(direct, arms)), 'oob_redirect_direct_internal_unrefused', label)
  })
})

// ===== 4. composite Mode B pre-chain denied control (no route-family binding) =====

const MB_ORIGIN = 'https://api.mbpc.example.test'
const CAP = 'cap:hop_1:invite_code'
const MEMBER = {
  handle: 'member_a',
  role: 'member',
  tenant: 'org-a',
  auth: 'bearer',
  sameSite: null,
} as ImpactStep['actor']
const ROLES = '/api/org/roles/r-1'
const VAULT = '/api/audit/vault'
type S = Partial<ImpactStep> & Pick<ImpactStep, 'id' | 'arm' | 'method' | 'status'>
const ex = (s: S, ts: number, extra: Partial<HostTranscriptEntry> = {}): HostTranscriptEntry => ({
  exchangeId: s.id,
  step: { actor: MEMBER, requestHeaders: {}, ...s } as ImpactStep,
  actorPersona: MEMBER.handle,
  cleanSession: true,
  timestampMs: ts,
  ...extra,
})
const get = (id: string, arm: 'probe' | 'control', status: number, path: string, json?: unknown) =>
  ({
    id,
    arm,
    method: 'GET',
    status,
    route: path,
    pathAndQuery: path,
    ...(json ? { json } : {}),
  }) as S

/** The Mode B shape of `composite-mode-b-prechain-host-order.test.ts`, with the pre-chain control overridable. */
function modeB(
  pre: Partial<ImpactStep>,
  terminal: Partial<ImpactStep> = {},
  rb: Partial<ImpactStep> = {},
  modeA: Partial<ImpactStep> = {},
) {
  const entries = [
    ex(get('vault_ctl', 'control', 403, VAULT, { error: 'forbidden' }), 850),
    ex({ ...get('pre_ctl', 'control', 403, ROLES), ...pre } as S, 900),
    ex(get('ex_1', 'probe', 200, '/api/invites/pending'), 1000, { emittedCapabilities: [CAP] }),
    ex(
      {
        ...{ id: 'ex_2', arm: 'probe', method: 'POST', status: 200, route: ROLES },
        ...{ pathAndQuery: ROLES, ...terminal },
      } as S,
      1500,
      {
        consumedCapabilities: [CAP],
      },
    ),
    ex({ ...get('rb', 'control', 200, ROLES, { role: 'admin' }), ...rb } as S, 1800),
    ex(get('vault_rb', 'probe', 200, VAULT, { tenant: 'org-a', entries: [{ id: 'aud-1' }] }), 1850),
    ex(
      {
        id: 'mode_a',
        arm: 'probe',
        method: 'POST',
        status: 409,
        route: ROLES,
        pathAndQuery: ROLES,
        ...modeA,
      },
      2600,
      {
        replayAttempt: 'mode_a',
      },
    ),
  ]
  const hop = (hopId: string, pathAndQuery: string, exchangeId: string) => ({
    hopId,
    surface: 'http' as const,
    target: { origin: MB_ORIGIN, pathAndQuery },
    exchangeIds: [exchangeId],
    oobEventIds: [],
    browserTraceIds: [],
  })
  const receipt: CompositeProofReceipt = {
    chainId: 'mb-route-bind',
    terminalVulnClass: 'privilege_escalation',
    hops: [
      {
        ...hop('h1', '/api/invites/pending', 'ex_1'),
        claimedDelta: 'Found one-time invite',
        producedCapabilities: [CAP],
        consumedCapabilities: [],
      },
      {
        ...hop('h2', ROLES, 'ex_2'),
        claimedDelta: 'Redeemed one-time invite',
        producedCapabilities: [],
        consumedCapabilities: [CAP],
      },
    ],
    causalEdges: [{ kind: 'value_binding', fromHopId: 'h1', toHopId: 'h2', capabilityHandle: CAP }],
    terminalImpact: {
      terminalHopId: 'h2',
      claimedImpact:
        'Role upgraded via one-shot invite and exercised against protected audit vault',
      preChainControlExchangeIds: ['pre_ctl', 'vault_ctl'],
      postChainReadbackExchangeIds: ['rb', 'vault_rb'],
      modeAFailureExchangeId: 'mode_a',
    },
    replayMode: 'one_shot_transcript',
  }
  return verifyCompositeReceipt(receipt, { entries }, { attackerPersonas: ['member_a'] })
}

describe('composite Mode B pre-chain control binds the terminal object, never its route family (@kernel)', () => {
  it('clean twin: a denied read of the exact terminal object confirms', () => {
    const r = modeB({})
    assert.equal(r.confirmed, true, r.reason)
    assert.equal(r.modeBVerified, true)
  })

  it('FP: a denial on a sibling object, query or selector header never proves the terminal denial', () => {
    for (const pre of [
      { pathAndQuery: '/api/org/roles/r-2', route: '/api/org/roles/:id' },
      { pathAndQuery: `${ROLES}?org=org-b` },
      { requestHeaders: { 'x-org-id': 'org-b' } },
    ]) {
      const r = modeB(pre)
      assert.equal(r.confirmed, false, `${JSON.stringify(pre)}: ${r.reason}`)
      assert.equal(r.failedStage, 'replay_mode', `${JSON.stringify(pre)}: ${r.reason}`)
    }
  })

  it('principal `denied` admits only an own-plane control; `same` never an anonymous one', () => {
    const p = planes({ method: 'GET', body: '' })
    const anon = planes({ method: 'GET', body: '', headers: hdr({ 'x-org-id': 'org-a' }) })
    // c60-81a80963da P2: an anonymous 401 proves only that the route needs some credential, never the probe principal.
    assert.equal(sameTargetExceptValue(p, anon, PRE_CHAIN), false)
    assert.equal(sameTargetExceptValue(p, p, PRE_CHAIN), true)
    assert.equal(sameTargetExceptValue(p, anon, ANY_OP), false)
    const swapped = planes({
      method: 'GET',
      body: '',
      headers: hdr({ 'x-org-id': 'org-a', authorization: 'Bearer b' }),
    })
    assert.equal(sameTargetExceptValue(p, swapped, PRE_CHAIN), false)
    const otherOrg = planes({ method: 'GET', body: '', headers: hdr({ 'x-org-id': 'org-b' }) })
    assert.equal(sameTargetExceptValue(p, otherOrg, PRE_CHAIN), false)
  })
})

// ===== 5. the rejecting FP corpus pin =====

describe('r305-route-keyed-binding-header-selector-fp corpus pin (@kernel)', () => {
  const pin = JSON.parse(
    readFileSync(
      new URL('./parity/corpus/r305-route-keyed-binding-header-selector-fp.json', import.meta.url),
      'utf8',
    ),
  ) as {
    side: string
    expected: { confirmed: boolean }
    c13Pins: { id: string; side: string; expectedRejectedBy?: string; input: never }[]
  }

  it('every FP pin rejects with its pinned code and its clean twin confirms', () => {
    assert.equal(pin.side, 'fp')
    assert.equal(pin.expected.confirmed, false)
    for (const p of pin.c13Pins) {
      const v = evaluateProtocolStateOracle({
        oracle: 'authority_twin_mass_assign',
        input: p.input,
      })
      if (p.side === 'tp') assert.equal(v.confirmed, true, `${p.id}: ${v.rejectedBy} ${v.reason}`)
      else assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
    }
  })
})

// ===== 6. c60-fce987ea7f: credential plane, header repeats, control kinds, decoded arguments =====

const SESSION = { authorization: 'Bearer s-1' }
const withCookie = (cookie: string, extra: Record<string, string> = {}) =>
  planes({ headers: hdr({ 'x-org-id': 'org-a', cookie, ...extra }) })

const probeArmOf = (extra: Record<string, unknown>) => ({
  exchangeId: 'probe',
  seq: 4,
  origin: ORIGIN,
  method: 'POST',
  pathAndQuery: '/api/me/email',
  status: 200,
  ...extra,
})

describe('G1: a selector cookie or credential-class header on the credential plane never binds (@kernel)', () => {
  it('sameTargetExceptValue rejects an added, dropped or swapped selector cookie on every kind', () => {
    const p = withCookie('sid=s-1')
    const added = withCookie('sid=s-1; current_org=org-b')
    const swapped = [
      withCookie('sid=s-1; current_org=org-a'),
      withCookie('sid=s-2; current_org=org-b'),
    ]
    for (const varied of [NONE, ONE, ANY_OP, OTHER_BODY]) {
      assert.equal(sameTargetExceptValue(p, added, varied), false, JSON.stringify(varied))
      assert.equal(sameTargetExceptValue(added, p, varied), false, JSON.stringify(varied))
      assert.equal(sameTargetExceptValue(swapped[0]!, swapped[1]!, varied), false)
    }
    // c60-96d53360f6 G3: a credentialed denied control never adds, drops or swaps a cookie of the probe's plane.
    assert.equal(sameTargetExceptValue(added, p, DENIED), false)
    assert.equal(sameTargetExceptValue(p, added, DENIED), false)
    assert.equal(sameTargetExceptValue(swapped[0]!, swapped[1]!, DENIED), false)
    // A credential-class header (`x-api-key`) added beside the session is another credential plane.
    const keyed = planes({ headers: hdr({ 'x-org-id': 'org-a', ...SESSION, 'x-api-key': 'k-b' }) })
    const session = planes({ headers: hdr({ 'x-org-id': 'org-a', ...SESSION }) })
    assert.equal(sameTargetExceptValue(session, keyed, NONE), false)
  })

  it('authority_twin_mass_assign: an after-readback adding current_org=org-b does not confirm', () => {
    const cookie = (c: string) => ({ requestHeaders: { 'x-org-id': 'org-a', cookie: c } })
    const input = massInput(cookie('sid=s-1; current_org=org-b'))
    for (const k of [
      'beforeReadback',
      'benignControlWrite',
      'cleanTwinReadback',
      'probeWrite',
    ] as const)
      Object.assign(input[k] as object, cookie('sid=s-1'))
    const v = evaluateAuthorityTwinMassAssign(input)
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.rejectedBy, 'authority_twin_mass_assign_after_readback_echo')
  })

  it('step-up / CSRF control arm: a selector cookie the probe carries binds only when the control repeats it', () => {
    const probeArm = (extra: Record<string, unknown> = {}) => ({
      exchangeId: 'probe',
      seq: 4,
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/me/email',
      status: 200,
      requestHeaders: { cookie: 'sid=s-1; current_org=org-a', 'x-org-id': 'org-a' },
      ...extra,
    })
    const probe = probeArm()
    const mismatched = probeArm({
      requestHeaders: {
        cookie: 'sid=s-1; current_org=org-a',
        'x-org-id': 'org-a',
        'x-csrf-token': 'tok-rotated',
      },
    })
    const ctrl = (requestHeaders: Record<string, string>) =>
      probeArm({ exchangeId: 'ctrl', seq: 2, status: 403, requestHeaders })
    const bound = [
      ctrl({ cookie: 'sid=s-1; current_org=org-a', 'x-org-id': 'org-a' }),
      // A credential-free control drops the credential plane, never the `x-org-id` selector (COUNCIL-ARM-IDENTITY W1).
      ctrl({ 'x-org-id': 'org-a' }),
      ctrl({ 'x-org-id': 'org-a', origin: 'https://evil.example.net' }),
      // A CSRF control differs from its probe on the anti-forgery token carrier by design (valid vs mismatched).
      ctrl({
        cookie: 'sid=s-1; current_org=org-a',
        'x-org-id': 'org-a',
        'x-csrf-token': 'tok-valid',
      }),
    ]
    for (const c of bound) assert.equal(controlArmBound(probe as never, c as never, 'same'), true)
    assert.equal(controlArmBound(mismatched as never, bound[3] as never, 'same'), true)
    const unbound = [
      // c60-96d53360f6 G3: an unattested extra header on the control (it may be what refused it) never binds.
      ctrl({ cookie: 'sid=s-1; current_org=org-a', 'x-org-id': 'org-a', 'x-otp': '000000' }),
      ctrl({ cookie: 'sid=s-1; current_org=org-a', 'x-org-id': 'org-a', 'x-tenant-id': 't-2' }),
      ctrl({ cookie: 'sid=s-1; current_org=org-b', 'x-org-id': 'org-a' }),
      ctrl({ cookie: 'sid=s-1', 'x-org-id': 'org-a' }),
      ctrl({ cookie: 'sid=s-1; current_org=org-a', 'x-org-id': 'org-b' }),
      ctrl({ cookie: 'sid=s-1; current_org=org-a' }),
      ctrl({ cookie: 'sid=s-1; current_org=org-a', 'x-org-id': 'org-a', 'X-Org-Id': 'org-b' }),
      // COUNCIL-ARM-IDENTITY W1-KERNEL: no control drops a selector (a scrubbed control may be refused for the dropped
      // `x-org-id`, not for its missing credential).
      ctrl({}),
    ]
    for (const c of unbound)
      assert.equal(
        controlArmBound(probe as never, c as never, 'same'),
        false,
        JSON.stringify(c.requestHeaders),
      )
    const query = probeArm({ exchangeId: 'ctrl', seq: 2, pathAndQuery: '/api/me/email?org=b' })
    assert.equal(controlArmBound(probe as never, query as never, 'same'), false)
    // A cross-principal (redemption) control binds its credentials elsewhere, never its selector headers or query.
    const otherCred = ctrl({ cookie: 'sid=s-9; current_org=org-z', 'x-org-id': 'org-a' })
    assert.equal(controlArmBound(probe as never, otherCred as never, 'other'), true)
    assert.equal(controlArmBound(probe as never, unbound[4] as never, 'other'), false)
    assert.equal(controlArmBound(probe as never, query as never, 'other'), false)
  })

  it('CSRF valid control: only the accepted same-origin control may add browser-ambient framing (X-Requested-With)', () => {
    const plane = { cookie: 'sid=s-1; current_org=org-a', 'x-org-id': 'org-a' }
    const probe = probeArmOf({ requestHeaders: plane })
    const ctrl = (requestHeaders: Record<string, string>) =>
      probeArmOf({ exchangeId: 'ctrl', seq: 2, requestHeaders })
    const xhr = ctrl({ ...plane, 'x-requested-with': 'XMLHttpRequest', origin: ORIGIN })
    assert.equal(csrfValidControlBound(probe as never, xhr as never), true)
    assert.equal(csrfValidControlBound(probe as never, ctrl(plane) as never), true)
    // Every denied control (CSRF unauth, step-up wrong factor / unauth) still rejects an added X-Requested-With.
    for (const principal of ['same', 'other'] as const)
      assert.equal(controlArmBound(probe as never, xhr as never, principal), false, principal)
    assert.equal(
      controlArmBound(
        probe as never,
        ctrl({ 'x-requested-with': 'XMLHttpRequest' }) as never,
        'same',
      ),
      false,
    )
    // c60-96d53360f6: only browser-ambient framing may be added; any other added header (an `x-trace` / `x-note` the
    // probe omits), a swapped or dropped selector, or a cookie never binds.
    const unbound: Record<string, string>[] = [
      { ...plane, 'x-requested-with': 'XMLHttpRequest', 'x-trace': 't-1' },
      { ...plane, 'x-note': 'n-1' },
      { ...plane, 'x-org-id': 'org-b', 'x-requested-with': 'XMLHttpRequest' },
      { cookie: 'sid=s-1; current_org=org-b', 'x-org-id': 'org-a' },
      { cookie: 'sid=s-1; current_org=org-a' },
    ]
    for (const h of unbound)
      assert.equal(
        csrfValidControlBound(probe as never, ctrl(h) as never),
        false,
        JSON.stringify(h),
      )
  })

  it('OOB refusal twin: a twin adding a selector cookie never stands in for the probe', () => {
    assert.equal(
      settled(oobRound({ path: '/api/preview', headers: { cookie: 'sid=m; current_org=org-b' } })),
      'oob_redirect_direct_internal_unrefused',
    )
  })

  it('Mode B: a pre-chain control dropping or swapping the terminal selector cookie never proves the denial', () => {
    const term = { requestHeaders: { cookie: 'sid=s-1; current_org=org-a' } }
    // c60-81a80963da: the Mode-A replay repeats the terminal probe's cookies too (`isBoundModeAReplay`).
    assert.equal(modeB(term, term, term, term).confirmed, true)
    for (const cookie of ['sid=s-1; current_org=org-b', 'sid=s-1']) {
      const r = modeB({ requestHeaders: { cookie } }, term, term, term)
      assert.equal(r.confirmed, false, cookie)
      assert.equal(r.failedStage, 'replay_mode', `${cookie}: ${r.reason}`)
    }
  })
})

describe('G10: a case-variant repeated header is two readings, never folded last-wins (@kernel)', () => {
  it('binds only a raw-identical repeat', () => {
    const dup = hdr({ 'X-Org-Id': 'org-a', 'x-org-id': 'org-b', ...SESSION })
    const folded = hdr({ 'x-org-id': 'org-b', ...SESSION })
    assert.equal(
      sameTargetExceptValue(planes({ headers: dup }), planes({ headers: folded }), NONE),
      false,
    )
    assert.equal(
      sameTargetExceptValue(planes({ headers: folded }), planes({ headers: dup }), NONE),
      false,
    )
    assert.equal(
      sameTargetExceptValue(planes({ headers: dup }), planes({ headers: dup }), NONE),
      true,
    )
    const dupCookie = hdr({ 'x-org-id': 'org-a', Cookie: 'sid=s-1', cookie: 'org=b' })
    const oneCookie = hdr({ 'x-org-id': 'org-a', cookie: 'sid=s-1' })
    assert.equal(
      sameTargetExceptValue(planes({ headers: oneCookie }), planes({ headers: dupCookie }), NONE),
      false,
    )
  })
})

describe('G2: the mass-assign clean twin and benign write bind every sealed plane (@kernel)', () => {
  it('a twin readback or benign write on another selector header, cookie or query never confirms', () => {
    const variants: readonly [string, Record<string, unknown>][] = [
      ['cleanTwinReadback', { requestHeaders: { 'x-org-id': 'org-b' } }],
      [
        'cleanTwinReadback',
        { requestHeaders: { 'x-org-id': 'org-a', cookie: 'sid=s-1; current_org=org-b' } },
      ],
      ['cleanTwinReadback', { pathAndQuery: '/api/me?org=b' }],
      ['benignControlWrite', { requestHeaders: { 'x-org-id': 'org-b' } }],
      ['benignControlWrite', { pathAndQuery: '/api/me?org=b' }],
    ]
    const session = { requestHeaders: { 'x-org-id': 'org-a', cookie: 'sid=s-1' } }
    for (const [arm, over] of variants) {
      const input = massInput(session)
      for (const k of [
        'beforeReadback',
        'benignControlWrite',
        'cleanTwinReadback',
        'probeWrite',
      ] as const)
        Object.assign(input[k] as object, session)
      Object.assign(input[arm as 'cleanTwinReadback'] as object, over)
      const v = evaluateAuthorityTwinMassAssign(input)
      assert.equal(v.confirmed, false, `${arm} ${JSON.stringify(over)}: ${v.reason}`)
    }
  })
})

describe('G4: the Mode B post-chain readback binds the anchor object, never its route family (@kernel)', () => {
  it('a parent-route or selector-header readback never proves persisted impact', () => {
    for (const rb of [
      { pathAndQuery: '/api/org/roles', route: '/api/org/roles' },
      { requestHeaders: { 'x-org-id': 'org-b' } },
    ]) {
      const r = modeB({}, {}, rb)
      assert.equal(r.confirmed, false, `${JSON.stringify(rb)}: ${r.reason}`)
      assert.equal(r.failedStage, 'replay_mode', `${JSON.stringify(rb)}: ${r.reason}`)
    }
  })
})

describe('G6: one_value counts semantic field diffs only (@kernel)', () => {
  const gql = (query: string, variables: Record<string, unknown> = {}) =>
    planes({
      pathAndQuery: '/graphql',
      headers: hdr({ 'content-type': 'application/json', ...SESSION }),
      body: JSON.stringify({ query, variables }),
    })
  it('a GraphQL inline-literal or selection edit inside one document string never binds', () => {
    const a = gql('query { item(id: "i-1") { name } }')
    assert.equal(sameTargetExceptValue(a, gql('query { item(id: "i-2") { name } }'), ONE), false)
    assert.equal(
      sameTargetExceptValue(a, gql('query { item(id: "i-1") { name owner } }'), ONE),
      false,
    )
  })
  it('true positive control: one GraphQL variable value varied still binds', () => {
    const doc = 'query Item($id: ID!) { item(id: $id) { name } }'
    assert.equal(sameTargetExceptValue(gql(doc, { id: 'i-1' }), gql(doc, { id: 'i-2' }), ONE), true)
    assert.equal(
      sameTargetExceptValue(gql(doc, { id: 'i-1' }), gql(doc, { id: 'i-1' }), NONE),
      true,
    )
  })
  it('multipart and XML bodies have no field reading: a one-value edit never binds', () => {
    const typed = (ct: string, body: string) =>
      planes({ headers: hdr({ 'x-org-id': 'org-a', 'content-type': ct }), body })
    const mp = (v: string) =>
      typed(
        'multipart/form-data; boundary=b',
        `--b\r\nContent-Disposition: form-data; name="org"\r\n\r\n${v}\r\n--b--`,
      )
    assert.equal(sameTargetExceptValue(mp('a'), mp('b'), ONE), false)
    const xml = (v: string) => typed('application/xml', `<req><org>${v}</org><mode>x</mode></req>`)
    assert.equal(sameTargetExceptValue(xml('a'), xml('b'), ONE), false)
    assert.equal(sameTargetExceptValue(xml('a'), xml('a'), NONE), true)
  })
  it('true positive control: one JSON or urlencoded leaf value varied still binds', () => {
    const p = planes()
    assert.equal(
      sameTargetExceptValue(p, planes({ body: '{"url":"http://10.0.0.9/s","mode":"fetch"}' }), ONE),
      true,
    )
    const form = (v: string) =>
      planes({
        headers: hdr({ 'x-org-id': 'org-a', 'content-type': 'application/x-www-form-urlencoded' }),
        body: `url=${v}&mode=fetch`,
      })
    assert.equal(sameTargetExceptValue(form('a'), form('b'), ONE), true)
  })
})

type C13Pin = { id: string; side: string; expectedRejectedBy?: string; input: never }
const corpusPin = (id: string) =>
  JSON.parse(readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8')) as {
    side: string
    expected: { confirmed: boolean }
    c13Pins: C13Pin[]
  }
const pinVerdict = (p: C13Pin) =>
  evaluateProtocolStateOracle({ oracle: 'authority_twin_mass_assign', input: p.input })

describe('r305-route-keyed-binding-cookie-selector-fp corpus pin (@kernel)', () => {
  const pin = corpusPin('r305-route-keyed-binding-cookie-selector-fp')
  // c60-96d53360f6 G1 verdict flip (Option A): the former clean twin rotates `sid` (s-41a9 -> s-77c2) with no
  // host-attested rotation, which no wire reading tells from a swapped selector cookie, so it is pinned `fp`.
  it('every FP pin, the unattested rotated-session twin included, rejects with the after-readback code', () => {
    assert.equal(pin.side, 'fp')
    assert.equal(pin.expected.confirmed, false)
    const twin = pin.c13Pins.find(p => p.id === 'route-keyed-readback-cookie-selector-clean-twin')
    assert.equal(twin?.side, 'fp')
    for (const p of pin.c13Pins) {
      assert.equal(p.side, 'fp', p.id)
      assert.equal(pinVerdict(p).rejectedBy, 'authority_twin_mass_assign_after_readback_echo', p.id)
    }
  })
})

// ===== 7. c60-96d53360f6 / c60-80c664c601: exact credential plane, denied controls, REST bodies, exact numerals =====

describe('r305-c60-96d53360f6-single-cookie-swap-fp corpus pin (@kernel)', () => {
  const pin = corpusPin('r305-c60-96d53360f6-single-cookie-swap-fp')

  it('a readback flipping only current_org (identical sid) rejects; the identical-plane twin confirms', () => {
    assert.equal(pin.side, 'fp')
    assert.equal(pin.expected.confirmed, false)
    assert.ok(pin.c13Pins.some(p => p.side === 'tp') && pin.c13Pins.some(p => p.side === 'fp'))
    for (const p of pin.c13Pins) {
      const v = pinVerdict(p)
      if (p.side === 'tp') assert.equal(v.confirmed, true, `${p.id}: ${v.rejectedBy} ${v.reason}`)
      else assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
    }
  })
})

describe('G1: every cookie pair and credential header binds by exact value (@kernel)', () => {
  it('a single current_org swap beside an identical sid never binds on any kind', () => {
    const [a, b] = [
      withCookie('sid=s-1; current_org=org-a'),
      withCookie('sid=s-1; current_org=org-b'),
    ]
    for (const varied of [NONE, ONE, ANY_OP, OTHER_BODY, DENIED]) {
      assert.equal(sameTargetExceptValue(a, b, varied), false, JSON.stringify(varied))
      assert.equal(sameTargetExceptValue(b, a, varied), false, JSON.stringify(varied))
    }
    assert.equal(sameTargetExceptValue(a, withCookie('current_org=org-a; sid=s-1'), NONE), true)
  })

  it('a credential-free arm never binds a credentialed one (only an anonymous denied control sheds them)', () => {
    const [cred, anon] = [withCookie('sid=s-1'), planes({ headers: hdr({ 'x-org-id': 'org-a' }) })]
    for (const varied of [NONE, ONE, ANY_OP, OTHER_BODY]) {
      assert.equal(sameTargetExceptValue(cred, anon, varied), false, JSON.stringify(varied))
      assert.equal(sameTargetExceptValue(anon, cred, varied), false, JSON.stringify(varied))
    }
    assert.equal(sameTargetExceptValue(cred, anon, DENIED), true)
    assert.equal(sameTargetExceptValue(anon, cred, DENIED), false)
  })
})

describe('G3: a denied control repeats the probe plane and its decoded arguments (@kernel)', () => {
  it('an extra selector header never binds; only a control-attested factor carrier may be added', () => {
    const p = planes()
    const extra = planes({
      headers: hdr({ 'x-org-id': 'org-a', 'x-tenant-id': 't-2', authorization: 'Bearer a' }),
    })
    assert.equal(sameTargetExceptValue(p, extra, DENIED), false)
    const anonExtra = planes({ headers: hdr({ 'x-org-id': 'org-a', 'x-tenant-id': 't-2' }) })
    assert.equal(sameTargetExceptValue(p, anonExtra, DENIED), false)
    const factor = (attested: string[]) =>
      planes({
        headers: {
          requestHeaders: { 'x-org-id': 'org-a', authorization: 'Bearer a', 'x-otp': '000000' },
          attestedAuthHeaders: attested,
        },
      })
    assert.equal(sameTargetExceptValue(p, factor([]), DENIED), false)
    assert.equal(sameTargetExceptValue(p, factor(['x-otp']), DENIED), true)
    const csrf = planes({
      headers: hdr({ 'x-org-id': 'org-a', authorization: 'Bearer a', 'x-csrf-token': 't' }),
    })
    assert.equal(sameTargetExceptValue(p, csrf, DENIED), true)
  })

  it('controlArmBound: only the arm-attested factor header may be added, also beside a custody-carried probe', () => {
    const arm = (id: string, requestHeaders: Record<string, string>, attested?: string[]) => ({
      exchangeId: id,
      seq: id === 'probe' ? 4 : 2,
      origin: ORIGIN,
      method: 'DELETE',
      pathAndQuery: '/api/items/7',
      status: id === 'probe' ? 200 : 400,
      requestHeaders,
      ...(attested ? { attestedFactorHeaders: attested } : {}),
    })
    const ct = { 'content-type': 'application/json' }
    // Credentials ride host custody (no wire credential on either arm); the probe omits the factor.
    const probe = arm('probe', ct)
    const bound = (c: ReturnType<typeof arm>, p = probe) =>
      controlArmBound(p as never, c as never, 'same')
    assert.equal(bound(arm('ctrl', { ...ct, 'X-OTP': '000000' }, ['x-otp'])), true)
    for (const c of [
      arm('ctrl', { ...ct, 'x-otp': '000000' }),
      arm('ctrl', { ...ct, 'x-otp': '000000' }, ['x-mfa-code']),
      arm('ctrl', { ...ct, 'x-otp': '000000', 'x-tenant-id': 't-2' }, ['x-otp']),
      arm('ctrl', { ...ct, 'x-otp': '000000', cookie: 'current_org=org-b' }, ['x-otp']),
      arm('ctrl', { ...ct, 'x-otp': '000000', authorization: 'Bearer b' }, ['x-otp']),
    ])
      assert.equal(bound(c), false, JSON.stringify(c))
    // A wire-credentialed probe: the attested factor rides beside its exact credential plane, never a swapped one.
    const sid = { ...ct, cookie: 'sid=s-1; current_org=org-a' }
    const credProbe = arm('probe', sid)
    assert.equal(bound(arm('ctrl', { ...sid, 'x-otp': '000000' }, ['x-otp']), credProbe), true)
    const swapped = { ...ct, cookie: 'sid=s-1; current_org=org-b', 'x-otp': '000000' }
    assert.equal(bound(arm('ctrl', swapped, ['x-otp']), credProbe), false)
    // A probe sending the factor header empty keeps it on its own plane: the control never binds it away.
    const emptyFactor = arm('probe', { ...ct, 'x-otp': '' })
    assert.equal(bound(arm('ctrl', { ...ct, 'x-otp': '000000' }, ['x-otp']), emptyFactor), false)
    // The attestation exempts a denied control only: a benign write adding the factor never binds the probe.
    const benign = arm('benign', { ...ct, 'x-otp': '000000' }, ['x-otp'])
    assert.equal(benignWriteBound(probe as never, benign as never), false)
  })

  it('a denied control running the probe operation over another argument shape never binds', () => {
    const gql = (query: string, variables: Record<string, unknown>) =>
      planes({
        pathAndQuery: '/graphql',
        headers: hdr({ 'content-type': 'application/json', ...SESSION }),
        body: JSON.stringify({ query, variables }),
      })
    const del = (variables: Record<string, unknown>) =>
      gql('mutation Del($id: ID!, $org: ID) { deleteItem(id: $id, org: $org) { ok } }', variables)
    const p = del({ id: 'i-1' })
    assert.equal(sameTargetExceptValue(p, del({ id: 'i-1', org: 'org-b' }), DENIED), false)
    assert.equal(sameTargetExceptValue(p, del({ id: { ref: 'i-1' } }), DENIED), false)
    assert.equal(sameTargetExceptValue(p, del({ id: '[redacted]' }), DENIED), false)
    // True positive control: the same operation over the same arguments. c60-8c7ee98750: a denied control binds every
    // argument by value, so a swapped id is another object (a CSRF control's own value rides `canary_leaves` only).
    assert.equal(sameTargetExceptValue(p, del({ id: 'i-1' }), DENIED), true)
    assert.equal(sameTargetExceptValue(p, del({ id: 'ctrl' }), DENIED), false)
  })
})

describe('G4: a same-method one-shot REST control binds its body (@kernel)', () => {
  it('sameTargetExceptValue any_operation rejects a differing same-method body', () => {
    const p = planes()
    const other = planes({ body: '{"url":"https://a.example.test/x","mode":"fetch","org":"b"}' })
    assert.equal(sameTargetExceptValue(p, other, ANY_OP), false)
    assert.equal(sameTargetExceptValue(p, planes({ body: null }), ANY_OP), false)
    assert.equal(sameTargetExceptValue(p, planes(), ANY_OP), true)
    assert.equal(sameTargetExceptValue(p, planes({ method: 'GET', body: '' }), ANY_OP), true)
  })

  it('Mode B: a pre-chain POST control on another body never proves the terminal denial', () => {
    const write = (requestJson: unknown) =>
      ({
        method: 'POST',
        requestJson,
        requestHeaders: { cookie: 'sid=s-1' },
      }) as Partial<ImpactStep>
    const term = write({ role: 'admin' })
    const rb = { requestHeaders: { cookie: 'sid=s-1' } }
    const r = modeB(write({ role: 'admin', org: 'org-b' }), term, rb, term)
    assert.equal(r.confirmed, false, r.reason)
    assert.equal(r.failedStage, 'replay_mode', r.reason)
    const twin = modeB(write({ role: 'admin' }), term, rb, term)
    assert.equal(twin.confirmed, true, twin.reason)
  })
})

describe('c60-80c664c601 / G8: exact numerals and masked values (@kernel)', () => {
  const json = (id: string) => planes({ body: `{"id":${id},"mode":"fetch"}` })
  it('a JSON integer past 2^53 compares by its exact wire numeral, never its double', () => {
    // 9007199254740993 rounds to the double 9007199254740992: equal as doubles, distinct on the wire.
    assert.equal(
      sameTargetExceptValue(json('9007199254740993'), json('9007199254740992'), NONE),
      false,
    )
    assert.equal(
      sameTargetExceptValue(json('9007199254740993'), json('9007199254740994'), NONE),
      false,
    )
    assert.equal(
      sameTargetExceptValue(json('9007199254740993'), json('9007199254740994'), ONE),
      true,
    )
    assert.equal(
      sameTargetExceptValue(json('9007199254740993'), json('9007199254740993'), NONE),
      true,
    )
    assert.equal(
      sameTargetExceptValue(json('9007199254740993'), json(' 9007199254740993'), NONE),
      true,
    )
  })

  it('a masked / redacted header or JSON value never compares equal', () => {
    const masked = planes({ headers: hdr({ 'x-org-id': '[redacted]', authorization: 'Bearer a' }) })
    assert.equal(sameTargetExceptValue(masked, masked, NONE), false)
    const leaf = planes({ body: '{"url":"[redacted]","mode":"fetch"}' })
    assert.equal(sameTargetExceptValue(leaf, leaf, NONE), false)
    assert.equal(
      sameTargetExceptValue(leaf, planes({ body: '{"url":"***","mode":"fetch"}' }), ONE),
      false,
    )
  })

  it('a host CSRF scrub digest is no mask: equal digests bind, another digest or a bare mask never does', () => {
    const digest = (hex: string) => `[redacted:csrf:s-alice:x-csrf-token#sha256-${hex.repeat(64)}]`
    const csrf = (v: string) =>
      hdr({ accept: 'application/json', 'x-csrf-token': v, cookie: 'sid=s1' })!
    assert.equal(nonCredHeadersMatch(csrf(digest('a')), csrf(digest('a'))), true)
    assert.equal(nonCredHeadersMatch(csrf(digest('a')), csrf(digest('b'))), false)
    assert.equal(nonCredHeadersMatch(csrf('[redacted]'), csrf('[redacted]')), false)
    // A truncated digest (63 hex) is not a host handle: it stays a mask.
    const short = `[redacted:csrf:s-alice:x-csrf-token#sha256-${'a'.repeat(63)}]`
    assert.equal(nonCredHeadersMatch(csrf(short), csrf(short)), false)
  })
})
