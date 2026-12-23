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
import { verifyCompositeReceipt } from '../src/server/composite-receipt.ts'
import type { CompositeProofReceipt, HostTranscriptEntry } from '../src/server/composite-receipt.ts'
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
import { controlArmBound } from '../src/server/kernel/oracles/protocol-state-readback.ts'
import type { ImpactStep } from '../src/server/proof-receipt.ts'
import { OOB_DIRECT_TARGET } from '../src/server/verify/coding-prove/oob-round-drain.ts'
import {
  buildOobCustodyCausalRequest,
  settleOobCustodyCausal,
  type OobCausalHostRound,
} from '../src/server/verify/coding-prove/prove-causal-oob-producer.ts'
import { readOnlyPremises } from './helpers/mass-assign-premise.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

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
  ...over,
})
const hdr = (h: Record<string, string>): SealedRequestPlanes['headers'] => ({
  requestHeaders: h,
  attestedAuthHeaders: [],
})
const NONE = { kind: 'none' } as const
const ONE = { kind: 'one_value' } as const
const ANY_OP = { kind: 'any_operation', principal: 'same' } as const
const READBACK = { kind: 'any_operation', principal: 'other' } as const
const OTHER_BODY = { kind: 'other_body' } as const
const DENIED = { kind: 'denied_control', principal: 'same' } as const

describe('sameTargetExceptValue: every sealed request plane binds (@kernel)', () => {
  it('clean twins: reordered query keys, unreserved escapes, credentials and one varied value bind', () => {
    const p = planes()
    assert.equal(sameTargetExceptValue(p, planes(), NONE), true)
    const reordered = planes({ pathAndQuery: '/api/items/i-1?lang=e%6E&view=full' })
    assert.equal(sameTargetExceptValue(p, reordered, NONE), true)
    // One rotated session credential binds (the pinned rotated-cookie clean twin); cookie order never matters.
    const otherCred = planes({
      headers: hdr({ 'x-org-id': 'org-a', authorization: 'Bearer b' }),
    })
    assert.equal(sameTargetExceptValue(p, otherCred, NONE), true)
    const jar = (cookie: string) => planes({ headers: hdr({ 'x-org-id': 'org-a', cookie }) })
    assert.equal(sameTargetExceptValue(jar('sid=s1; org=a'), jar('org=a; sid=s2'), NONE), true)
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

function oobRound(direct: DirectShape): OobCausalHostRound {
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
  step: { actor: MEMBER, ...s } as ImpactStep,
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
    // A credentialed denied control may add a carrier the probe omits, never drop or swap the probe's selector.
    assert.equal(sameTargetExceptValue(added, p, DENIED), false)
    assert.equal(sameTargetExceptValue(p, added, DENIED), true)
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
      ctrl({ cookie: 'sid=s-1; current_org=org-a', 'x-org-id': 'org-a', 'x-otp': '000000' }),
      ctrl({}),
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
      ctrl({ cookie: 'sid=s-1; current_org=org-b', 'x-org-id': 'org-a' }),
      ctrl({ cookie: 'sid=s-1', 'x-org-id': 'org-a' }),
      ctrl({ cookie: 'sid=s-1; current_org=org-a', 'x-org-id': 'org-b' }),
      ctrl({ cookie: 'sid=s-1; current_org=org-a' }),
      ctrl({ cookie: 'sid=s-1; current_org=org-a', 'x-org-id': 'org-a', 'X-Org-Id': 'org-b' }),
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
    assert.equal(controlArmBound(probe as never, unbound[2] as never, 'other'), false)
    assert.equal(controlArmBound(probe as never, query as never, 'other'), false)
  })

  it('OOB refusal twin: a twin adding a selector cookie never stands in for the probe', () => {
    assert.equal(
      settled(oobRound({ path: '/api/preview', headers: { cookie: 'sid=m; current_org=org-b' } })),
      'oob_redirect_direct_internal_unrefused',
    )
  })

  it('Mode B: a pre-chain control dropping or swapping the terminal selector cookie never proves the denial', () => {
    const term = { requestHeaders: { cookie: 'sid=s-1; current_org=org-a' } }
    assert.equal(modeB(term, term).confirmed, true)
    for (const cookie of ['sid=s-1; current_org=org-b', 'sid=s-1']) {
      const r = modeB({ requestHeaders: { cookie } }, term)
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

describe('r305-route-keyed-binding-cookie-selector-fp corpus pin (@kernel)', () => {
  const pin = JSON.parse(
    readFileSync(
      new URL('./parity/corpus/r305-route-keyed-binding-cookie-selector-fp.json', import.meta.url),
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
