/**
 * @kernel c60-4198fac91a / c60-c02f9f85c1: control / twin / readback pairing binds every sealed request plane
 * (`sameTargetExceptValue`), never a route, template or family alone.
 *
 * A request header that selects the read object (an org / tenant selector), a query key or a body field can differ
 * on a paired arm while the route matches, so the arm reads or refuses a different object than the probe's. Each
 * consumer below pins the FP (selector divergence rejects) beside its clean twin (same selector on both arms confirms):
 * `authority_twin_mass_assign` readbacks, the OOB direct-internal refusal twin (host fact log -> sealed facts ->
 * adapter -> kernel), and the composite Mode B pre-chain denied control. Zero internal mocks.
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
const ANY_OP = { kind: 'any_operation' } as const

describe('sameTargetExceptValue: every sealed request plane binds (@kernel)', () => {
  it('clean twins: reordered query keys, unreserved escapes, credentials and one varied value bind', () => {
    const p = planes()
    assert.equal(sameTargetExceptValue(p, planes(), NONE), true)
    const reordered = planes({ pathAndQuery: '/api/items/i-1?lang=e%6E&view=full' })
    assert.equal(sameTargetExceptValue(p, reordered, NONE), true)
    const otherCred = planes({
      headers: hdr({ 'x-org-id': 'org-a', authorization: 'Bearer b' }),
    })
    assert.equal(sameTargetExceptValue(p, otherCred, NONE), true)
    const carrier = planes({ body: '{"mode":"fetch","url":"http://10.0.0.9/s"}' })
    assert.equal(sameTargetExceptValue(p, carrier, ONE), true)
    const getRead = planes({ method: 'GET', body: '' })
    assert.equal(sameTargetExceptValue(p, getRead, ANY_OP), true)
  })

  it('FP: a selector header, query key or body field divergence never binds', () => {
    const p = planes()
    const header = planes({ headers: hdr({ 'x-org-id': 'org-b', authorization: 'Bearer a' }) })
    const extraHeader = planes({
      headers: hdr({ 'x-org-id': 'org-a', 'x-tenant': 't-2', authorization: 'Bearer a' }),
    })
    const query = planes({ pathAndQuery: '/api/items/i-1?view=full&lang=en&org=b' })
    for (const varied of [NONE, ONE, ANY_OP])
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
function modeB(pre: Partial<ImpactStep>) {
  const entries = [
    ex(get('vault_ctl', 'control', 403, VAULT, { error: 'forbidden' }), 850),
    ex({ ...get('pre_ctl', 'control', 403, ROLES), ...pre } as S, 900),
    ex(get('ex_1', 'probe', 200, '/api/invites/pending'), 1000, { emittedCapabilities: [CAP] }),
    ex(
      { id: 'ex_2', arm: 'probe', method: 'POST', status: 200, route: ROLES, pathAndQuery: ROLES },
      1500,
      {
        consumedCapabilities: [CAP],
      },
    ),
    ex(get('rb', 'control', 200, ROLES, { role: 'admin' }), 1800),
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
