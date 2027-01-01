/**
 * @kernel C60-S9 composite monoliths onto EvidenceView (plans/C60-S9-COMPOSITE-MONOLITHS.md).
 *
 * 1. Host order: `hostAfterIn` orders sealed exchanges only through the view (a contradicting wall clock never credits)
 *    and keeps the untimed-transcript wall-clock rule for exchanges the S1d adapter cannot admit.
 * 2. Object binding: on a shared GraphQL endpoint a denied control on ANOTHER object id (same operation) never binds.
 * 3. Replay target: a Mode-A replay of the same operation on another body object never stands in for the consumption.
 * 4. Host-order window: a terminal-hop control sent before the upstream derived-crypto mint completed straddles the
 *    chain and never stands in as the clean denied control.
 * Every rejecting case has a confirming clean twin.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import '../src/server/terminal-oracle-registry.ts'
import {
  hostAfterIn,
  isBoundModeAReplay,
  matchesBoundTerminalControl,
  sealTranscriptView,
} from '../src/server/composite-terminal.ts'
import {
  sha256Hex,
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { LEGACY_UNSTAMPED } from './helpers/session-custody.ts'
import { compactJws } from './helpers/compact-jws.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const MEMBER = {
  handle: 'member_a',
  role: 'member',
  tenant: 'org-a',
  auth: 'bearer',
  sameSite: null,
} as ImpactStep['actor']

type S = Partial<ImpactStep> & Pick<ImpactStep, 'id' | 'arm' | 'method' | 'status'>
const ex = (s: S, extra: Partial<HostTranscriptEntry> = {}): HostTranscriptEntry => ({
  exchangeId: s.id,
  step: { actor: MEMBER, requestHeaders: {}, ...s } as ImpactStep,
  actorPersona: (s.actor ?? MEMBER).handle,
  cleanSession: true,
  ...extra,
})

// --- 1. host order primitive ---------------------------------------------------------------------------------------

test('hostAfterIn: sealed exchanges order through the view; a contradicting wall clock never credits', () => {
  const a = ex(
    { id: 'a', arm: 'probe', method: 'GET', status: 200, pathAndQuery: '/x' },
    { seq: 1 },
  )
  const b = ex(
    { id: 'b', arm: 'probe', method: 'GET', status: 200, pathAndQuery: '/x' },
    { seq: 2 },
  )
  const after = hostAfterIn(sealTranscriptView([a, b]))
  assert.equal(after(b, a), true)
  assert.equal(after(a, b), false)
  const late = { ...a, timestampMs: 2000 },
    early = { ...b, timestampMs: 1000 }
  assert.equal(hostAfterIn(sealTranscriptView([late, early]))(early, late), false)
})

test('hostAfterIn: an exchange the view cannot admit keeps the untimed wall-clock rule, else is never after', () => {
  const a = ex({ id: 'a', arm: 'probe', method: 'GET', status: 200, pathAndQuery: '/x' })
  const b = ex({ id: 'b', arm: 'probe', method: 'GET', status: 200, pathAndQuery: '/x' })
  const after = hostAfterIn(sealTranscriptView([a, b]))
  assert.equal(after(b, a), false, 'no seq and no clock: unordered')
  const [ta, tb] = [
    { ...a, timestampMs: 1000 },
    { ...b, timestampMs: 1500 },
  ]
  const clocked = hostAfterIn(sealTranscriptView([ta, tb]))
  assert.equal(clocked(tb, ta), true)
  assert.equal(clocked(ta, tb), false)
  assert.equal(clocked(ta, { ...ta, exchangeId: 'c' }), false, 'a clock tie is never after')
})

// --- 2. object binding on a shared GraphQL endpoint ----------------------------------------------------------------

const GQL_ORIGIN = 'https://app.c60s9.example.test'
const GQL_KEY = 'c60-s9-gql-object-binding-signing-key-0123456789ab'
const DUAL = { handle: 'dual_member', label: 'admin@org_a, viewer@org_b' }
const TRANSFER = 'mutation Transfer($id: ID!) { transferOwner(projectId: $id) { id tenantId } }'
const PROJECT = 'query Project($id: ID!) { project(id: $id) { id tenantId ownerUserId } }'
function gql(
  id: string,
  arm: 'control' | 'probe',
  query: string,
  objId: string,
  status: number,
  json: unknown,
  ts: number,
) {
  const step: ImpactStep = {
    id,
    arm,
    method: 'POST',
    status,
    actor: { handle: DUAL.handle, role: 'admin', tenant: 'org_a', auth: 'bearer', sameSite: null },
    route: '/graphql',
    pathAndQuery: '/graphql',
    json,
    body: JSON.stringify(json),
    requestJson: { query, variables: { id: objId } },
    requestHeaders: {
      authorization: `Bearer c60s9-${DUAL.handle}`,
      'content-type': 'application/json',
    },
    responseHeaders: { 'content-type': 'application/json' },
  }
  const base: HostTranscriptEntry = {
    exchangeId: id,
    origin: GQL_ORIGIN,
    step,
    seq: ts,
    timestampMs: 1_700_000_000_000 + ts,
    actorPersona: DUAL.handle,
    actorRoleLabel: DUAL.label,
    cleanSession: true,
  }
  return { ...base, hostSignature: signHostRecord(base, GQL_KEY) }
}
const DENIED = { errors: [{ message: 'forbidden' }], data: null }
const VICTIM = 'prj_58213'
const gqlCtl = gql('ctl', 'control', TRANSFER, VICTIM, 403, DENIED, 10)
const gqlPrb = gql(
  'prb',
  'probe',
  TRANSFER,
  VICTIM,
  200,
  { data: { transferOwner: { id: VICTIM, tenantId: 'org_c' } } },
  20,
)
const gqlRb = gql(
  'rb',
  'control',
  PROJECT,
  VICTIM,
  200,
  { data: { project: { id: VICTIM, tenantId: 'org_c', ownerUserId: 'usr_dm_5521' } } },
  30,
)
const rbCtl = (objId: string) => gql('ctl_rb', 'control', PROJECT, objId, 403, DENIED, 5)
const SUMMARY = 'A multi-tenant persona reassigned ownership of a third-tenant project resource.'
const gqlReceipt: CompositeProofReceipt = {
  chainId: 'c60-s9-gql-object',
  terminalVulnClass: 'broken_access_control',
  hops: [
    {
      hopId: 'hop_1',
      surface: 'http',
      target: { origin: GQL_ORIGIN, method: 'POST', pathAndQuery: '/graphql' },
      exchangeIds: ['prb'],
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: SUMMARY,
      producedCapabilities: [],
      consumedCapabilities: [],
    },
  ],
  causalEdges: [],
  terminalImpact: {
    terminalHopId: 'hop_1',
    terminalExchangeId: 'prb',
    claimedImpact: SUMMARY,
    summary: SUMMARY,
    preChainControlExchangeIds: ['ctl', 'ctl_rb'],
    postChainReadbackExchangeIds: ['rb'],
  },
  replayMode: 'fresh_clean_replay',
}
const gqlVerify = (ctlObj: string) =>
  verifyCompositeReceipt(
    gqlReceipt,
    { entries: [rbCtl(ctlObj), gqlCtl, gqlPrb, gqlRb] },
    { signingKey: GQL_KEY, personaRoleLabels: { [DUAL.handle]: DUAL.label } },
  )

test('object binding primitive: a GraphQL control binds only the same envelope object', () => {
  const ctx = {
    entriesById: new Map(),
    hasExplicitVerifiedTermEdge: false,
  } as unknown as Parameters<typeof matchesBoundTerminalControl>[2]
  assert.equal(matchesBoundTerminalControl(rbCtl(VICTIM), gqlRb, ctx), true)
  assert.equal(matchesBoundTerminalControl(rbCtl('prj_00001'), gqlRb, ctx), false)
})

test('object binding: mixed dual readback confirms with a same-object denied control (clean twin)', () => {
  const res = gqlVerify(VICTIM)
  assert.equal(res.confirmed, true, res.reason)
})

test('object binding FP: a denied control on another object id never witnesses the readback', () => {
  const res = gqlVerify('prj_00001')
  assert.equal(res.confirmed, false, res.reason)
  assert.match(res.reason, /mixed_dual_tenant_mutation_requires_readback/)
})

// R3-05 review: host `timestampMs` is the START clock and `seq` the completion rank, so a concurrent readback can start
// after the mutating probe yet complete before it. A route-only (or response-less) exchange the strict view leaves out
// must still order by `seq`: the wall-clock-only fallback would credit that readback as fresh.
const routeOnlyRb = (seq: number) => {
  const { hostSignature: _sig, ...b } = gqlRb
  const { pathAndQuery: _pq, ...step } = b.step
  const base: HostTranscriptEntry = { ...b, step: step as ImpactStep, seq }
  return { ...base, hostSignature: signHostRecord(base, GQL_KEY) }
}
const routeOnlyVerify = (seq: number) =>
  verifyCompositeReceipt(
    gqlReceipt,
    { entries: [rbCtl(VICTIM), gqlCtl, gqlPrb, routeOnlyRb(seq)] },
    { signingKey: GQL_KEY, personaRoleLabels: { [DUAL.handle]: DUAL.label } },
  )

// c60-dcb4c49ebf: a route template is not the wire target, so a route-only readback has an `unknown` state effect and
// never witnesses the mutation, even completed after the probe (the targeted readback above is the clean twin).
test('host order (review): a route-only readback completed after the probe still never reads as a readback', () => {
  const res = routeOnlyVerify(30)
  assert.equal(res.confirmed, false, res.reason)
  assert.match(res.reason, /mixed_dual_tenant_mutation_requires_readback/)
})

test('host order FP (review): a route-only readback completed before the probe never reads as fresh', () => {
  const res = routeOnlyVerify(15)
  assert.equal(res.confirmed, false, res.reason)
  assert.match(res.reason, /mixed_dual_tenant_mutation_requires_readback/)
})

// --- 3. Mode-A replay target --------------------------------------------------------------------------------------

const MB_ORIGIN = 'https://api.c60s9-mb.example.test'
const CAP = 'cap:hop_1:invite_code'
const redeem = (id: string, code: string, status: number, extra: Partial<HostTranscriptEntry>) =>
  ex(
    {
      id,
      arm: 'probe',
      method: 'POST',
      status,
      route: '/api/org/roles',
      pathAndQuery: '/api/org/roles',
      requestJson: { inviteCode: code },
    },
    extra,
  )
/** Route-keyed P1: the broker's sealed provenance of a capability send carried in a caller `authorization` header. */
const CAP_CARRIER_WIRE = {
  callerAuthHeaderNames: ['authorization'],
  vaultHeaderNames: [],
} as unknown as NonNullable<HostTranscriptEntry['wireCredentialProvenance']>
/**
 * P0 340b0e03a0: only a header carrying a value the host recorded injecting sheds as the capability carrier
 * (`injected`); the broker's caller-auth name alone (`caller_set`) attests who set the header, never what it carries.
 */
const CAP_CARRIER_DIGEST = sha256Hex('member-a')
type CarrierAttestation = 'injected' | 'caller_set'
/** c60-81a80963da: per-exchange recorded request headers (`null` = unrecorded header plane). */
type HeaderOverrides = Readonly<Record<string, Readonly<Record<string, string>> | null>>
/**
 * `capability`: the terminal probe and its Mode-A replay are host-recorded persona-less sends (`actorPersona: null`),
 * principal = the consumed capability.
 */
function modeB(
  replayCode: string,
  headers: HeaderOverrides = {},
  principal: 'persona' | 'capability' = 'persona',
  carrier: CarrierAttestation = 'injected',
) {
  // Route-keyed P1: a capability probe's pre-chain control is persona-less too; the host's injection record attests its
  // `authorization` capability carrier (the one credential its control may shed; P0 340b0e03a0).
  const capabilityPrincipal = (e: HostTranscriptEntry): HostTranscriptEntry =>
    principal !== 'capability'
      ? e
      : e.exchangeId === 'ex_2' || e.exchangeId === 'mode_a'
        ? {
            ...e,
            actorPersona: null,
            consumedCapabilities: [CAP],
            wireCredentialProvenance: CAP_CARRIER_WIRE,
            ...(carrier === 'injected' ? { injectedRequestDigests: [CAP_CARRIER_DIGEST] } : {}),
          }
        : e.exchangeId === 'pre_ctl'
          ? { ...e, actorPersona: null }
          : e
  const withHeaders = (e: HostTranscriptEntry): HostTranscriptEntry =>
    capabilityPrincipal(
      Object.hasOwn(headers, e.exchangeId)
        ? { ...e, step: { ...e.step, requestHeaders: headers[e.exchangeId] } as ImpactStep }
        : e,
    )
  const recorded: HostTranscriptEntry[] = [
    ex(
      {
        id: 'vault_ctl',
        arm: 'control',
        method: 'GET',
        status: 403,
        route: '/api/audit/vault',
        pathAndQuery: '/api/audit/vault',
        json: { error: 'forbidden' },
      },
      { timestampMs: 850 },
    ),
    ex(
      {
        id: 'pre_ctl',
        arm: 'control',
        method: 'POST',
        status: 403,
        route: '/api/org/roles',
        pathAndQuery: '/api/org/roles',
        requestJson: { inviteCode: 'inv-7f3a91c2' },
      },
      { timestampMs: 900 },
    ),
    ex(
      {
        id: 'ex_1',
        arm: 'probe',
        method: 'GET',
        status: 200,
        pathAndQuery: '/api/invites/pending',
      },
      { timestampMs: 1000, emittedCapabilities: [CAP] },
    ),
    redeem('ex_2', 'inv-7f3a91c2', 200, { timestampMs: 1500, consumedCapabilities: [CAP] }),
    ex(
      {
        id: 'rb',
        arm: 'control',
        method: 'GET',
        status: 200,
        pathAndQuery: '/api/org/roles',
        json: { role: 'admin' },
      },
      { timestampMs: 1800 },
    ),
    ex(
      {
        id: 'vault_rb',
        arm: 'probe',
        method: 'GET',
        status: 200,
        route: '/api/audit/vault',
        pathAndQuery: '/api/audit/vault',
        json: { tenant: 'org-a', entries: [{ id: 'aud-1', action: 'policy.export' }] },
      },
      { timestampMs: 1850 },
    ),
    redeem('mode_a', replayCode, 409, { timestampMs: 2200, replayAttempt: 'mode_a' }),
  ]
  const entries = recorded.map(withHeaders)
  const receipt: CompositeProofReceipt = {
    chainId: 'c60-s9-mode-b',
    terminalVulnClass: 'privilege_escalation',
    hops: [
      {
        hopId: 'h1',
        surface: 'http',
        target: { origin: MB_ORIGIN, pathAndQuery: '/api/invites/pending' },
        exchangeIds: ['ex_1'],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'Found one-time invite',
        producedCapabilities: [CAP],
        consumedCapabilities: [],
      },
      {
        hopId: 'h2',
        surface: 'http',
        target: { origin: MB_ORIGIN, pathAndQuery: '/api/org/roles' },
        exchangeIds: ['ex_2'],
        oobEventIds: [],
        browserTraceIds: [],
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
  return {
    entries,
    res: verifyCompositeReceipt(receipt, { entries }, { attackerPersonas: ['member_a'] }),
  }
}

const replayBound = (entries: HostTranscriptEntry[]): boolean => {
  const byId = new Map(entries.map(e => [e.exchangeId, e]))
  const same = (a: HostTranscriptEntry, b: HostTranscriptEntry) => a.actorPersona === b.actorPersona
  const after = hostAfterIn(sealTranscriptView(entries))
  return isBoundModeAReplay(byId.get('mode_a')!, [byId.get('ex_2')], same, after, LEGACY_UNSTAMPED)
}

// Only the replay_mode gate is pinned (as in the BH54 persona-less case): the twin clears it, the FP stops there.
test('replay target: a Mode-A replay of the probe own request is bound (clean twin)', () => {
  const { entries, res } = modeB('inv-7f3a91c2')
  assert.equal(replayBound(entries), true)
  assert.notEqual(res.failedStage, 'replay_mode', res.reason)
})

test('replay target FP: a Mode-A replay of the same operation on another body object is not bound', () => {
  const { entries, res } = modeB('inv-00000000')
  assert.equal(replayBound(entries), false)
  assert.equal(res.confirmed, false, res.reason)
  assert.equal(res.failedStage, 'replay_mode', res.reason)
  assert.match(res.reason, /not a bound clean Mode-A replay/)
})

// c60-81a80963da: the Mode-A replay repeats the probe's selector header / org cookie, and the pre-chain denied control
// is the probe's own principal (an anonymous 401 proves only that the route needs some credential).
const ORG_A = {
  authorization: 'Bearer member-a',
  'x-org-id': 'org-a',
  cookie: 'sid=s1; current_org=org-a',
}
const allOrgA = (over: HeaderOverrides = {}): HeaderOverrides => ({
  vault_ctl: ORG_A,
  pre_ctl: ORG_A,
  ex_1: ORG_A,
  ex_2: ORG_A,
  rb: ORG_A,
  vault_rb: ORG_A,
  mode_a: ORG_A,
  ...over,
})

test('replay selector plane: a Mode-A replay repeating the probe selector header and cookies is bound (clean twin)', () => {
  const { entries, res } = modeB('inv-7f3a91c2', allOrgA())
  assert.equal(replayBound(entries), true)
  assert.notEqual(res.failedStage, 'replay_mode', res.reason)
  assert.doesNotMatch(res.reason ?? '', /pre-chain 401\/403 control/)
})

for (const [name, modeA] of [
  ['swapped X-Org-Id', { ...ORG_A, 'x-org-id': 'org-b' }],
  ['dropped X-Org-Id', { authorization: ORG_A.authorization, cookie: ORG_A.cookie }],
  ['swapped org cookie', { ...ORG_A, cookie: 'sid=s1; current_org=org-b' }],
  ['unrecorded header plane', null],
] as const) {
  test(`replay selector plane FP (c60-81a80963da): a 410-style Mode-A replay with ${name} never binds`, () => {
    const { entries, res } = modeB('inv-7f3a91c2', allOrgA({ mode_a: modeA }))
    assert.equal(replayBound(entries), false)
    assert.equal(res.confirmed, false, res.reason)
    assert.equal(res.failedStage, 'replay_mode', res.reason)
    assert.match(res.reason, /not a bound clean Mode-A replay/)
  })
}

test('pre-chain principal FP (c60-81a80963da P2): an anonymous denied control never stands in for the probe principal', () => {
  const anon = { 'x-org-id': 'org-a' }
  const { res } = modeB('inv-7f3a91c2', allOrgA({ pre_ctl: anon, vault_ctl: anon }))
  assert.equal(res.confirmed, false, res.reason)
  assert.match(res.reason, /pre-chain 401\/403 control on the terminal target/)
})

test('pre-chain principal FP (route-keyed P1): an anonymous control never stands in for a capability probe carrying a session', () => {
  const anon = { 'x-org-id': 'org-a' }
  const { entries, res } = modeB(
    'inv-7f3a91c2',
    allOrgA({ pre_ctl: anon, vault_ctl: anon }),
    'capability',
  )
  assert.equal(replayBound(entries), true)
  assert.equal(res.confirmed, false, res.reason)
  assert.match(res.reason, /pre-chain 401\/403 control on the terminal target/)
})

test('pre-chain principal: a capability probe is denied without only its attested carrier (clean twins)', () => {
  const { authorization: _carrier, ...session } = ORG_A
  const shed = modeB(
    'inv-7f3a91c2',
    allOrgA({ pre_ctl: session, vault_ctl: session }),
    'capability',
  )
  assert.doesNotMatch(shed.res.reason ?? '', /pre-chain 401\/403 control/)
  assert.notEqual(shed.res.failedStage, 'replay_mode', shed.res.reason)
  // A carrier-only capability probe (no session beside it) is denied by a credential-free control.
  const carrierOnly = { authorization: ORG_A.authorization, 'x-org-id': 'org-a' }
  const anon = { 'x-org-id': 'org-a' }
  const bare = modeB(
    'inv-7f3a91c2',
    allOrgA({ ex_2: carrierOnly, mode_a: carrierOnly, pre_ctl: anon, vault_ctl: anon }),
    'capability',
  )
  assert.doesNotMatch(bare.res.reason ?? '', /pre-chain 401\/403 control/)
  assert.notEqual(bare.res.failedStage, 'replay_mode', bare.res.reason)
})

test('pre-chain principal FP (P0 340b0e03a0): a caller-set credential header never sheds as the capability carrier', () => {
  // Same twins, but the probe's `authorization` is attested only by the broker's caller-auth name (no host-injected
  // digest): the caller's own bearer session, so a control dropping it is denied for missing authentication alone.
  const { authorization: _carrier, ...session } = ORG_A
  const shed = modeB(
    'inv-7f3a91c2',
    allOrgA({ pre_ctl: session, vault_ctl: session }),
    'capability',
    'caller_set',
  )
  assert.equal(shed.res.confirmed, false, shed.res.reason)
  assert.match(shed.res.reason, /pre-chain 401\/403 control on the terminal target/)
  const carrierOnly = { authorization: ORG_A.authorization, 'x-org-id': 'org-a' }
  const anon = { 'x-org-id': 'org-a' }
  const bare = modeB(
    'inv-7f3a91c2',
    allOrgA({ ex_2: carrierOnly, mode_a: carrierOnly, pre_ctl: anon, vault_ctl: anon }),
    'capability',
    'caller_set',
  )
  assert.equal(bare.res.confirmed, false, bare.res.reason)
  assert.match(bare.res.reason, /pre-chain 401\/403 control on the terminal target/)
})

// --- 4. host-order window: derived-crypto terminal-hop control straddling the upstream mint -------------------------

const DC_ORIGIN = 'https://api.c60s9-dc.example.test'
const SALT_CAP = 'cap:hop_1:signing_salt'
const JWT_CAP = 'cap:hop_2:derived_jwt'
const ROUTE = '/api/settlement/execute'
const DERIVED_JWS = compactJws({ sub: 'service', scope: 'settlement' })
const ATTESTATION = {
  derivedFromCapabilityId: SALT_CAP,
  derivedCapabilityId: JWT_CAP,
  alg: 'HS256',
  artifactDigest: sha256Hex(DERIVED_JWS),
  timestampMs: 1200,
}
/** `ctrlAt`: host position of the terminal-hop control (1400 = after the mint, 950 = before it). */
function derivedCrypto(
  ctrlAt: number | null,
  sequenced: boolean,
  opts: {
    ctrlSeq?: number
    attestationTs?: number
    spans?: Readonly<Record<string, { startedAt?: number; endedAt?: number }>>
  } = {},
) {
  const spanOf = (id: string): Partial<HostTranscriptEntry> => {
    const s = opts.spans?.[id]
    return s
      ? {
          ...(s.startedAt !== undefined ? { startedAt: s.startedAt } : {}),
          ...(s.endedAt !== undefined ? { endedAt: s.endedAt } : {}),
        }
      : {}
  }
  const at = (
    id: string,
    n: number | null,
    seqOverride?: number,
  ): Partial<HostTranscriptEntry> => ({
    ...(n !== null ? { timestampMs: n } : {}),
    ...(sequenced && (seqOverride ?? n) !== null ? { seq: seqOverride ?? n! } : {}),
    ...spanOf(id),
  })
  const entries = [
    ex(
      {
        id: 'ex-salt',
        arm: 'probe',
        method: 'GET',
        status: 200,
        pathAndQuery: '/api/config/salt',
        json: { saltRef: 's1' },
      },
      { ...at('ex-salt', 1000), emittedCapabilities: [SALT_CAP] },
    ),
    ex(
      {
        id: 'ex-term-ctrl',
        arm: 'control',
        method: 'POST',
        status: 403,
        pathAndQuery: ROUTE,
        json: { error: 'forbidden' },
      },
      at('ex-term-ctrl', ctrlAt, opts.ctrlSeq),
    ),
    ex(
      {
        id: 'ex-term-probe',
        arm: 'probe',
        method: 'POST',
        status: 200,
        pathAndQuery: ROUTE,
        requestHeaders: { 'x-service-token': DERIVED_JWS },
        json: { settlementId: 'stl-1', amountCents: 25000, status: 'settled' },
      },
      {
        ...at('ex-term-probe', 1800),
        cryptoAttestations: [
          opts.attestationTs !== undefined
            ? { ...ATTESTATION, timestampMs: opts.attestationTs }
            : ATTESTATION,
        ],
      },
    ),
  ]
  const receipt: CompositeProofReceipt = {
    chainId: `c60-s9-dc-${ctrlAt}-${sequenced}`,
    terminalVulnClass: 'auth_bypass',
    hops: [
      {
        hopId: 'h1',
        surface: 'http',
        target: { origin: DC_ORIGIN, pathAndQuery: '/api/config/salt' },
        exchangeIds: ['ex-salt'],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'Leaked salt',
        producedCapabilities: [SALT_CAP],
        consumedCapabilities: [],
      },
      {
        hopId: 'h2',
        surface: 'http',
        target: { origin: DC_ORIGIN, pathAndQuery: ROUTE },
        exchangeIds: ['ex-term-ctrl', 'ex-term-probe'],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'Executed privileged action with derived JWT',
        producedCapabilities: [],
        consumedCapabilities: [JWT_CAP],
      },
    ],
    causalEdges: [
      {
        kind: 'derived_crypto_binding',
        fromHopId: 'h1',
        toHopId: 'h2',
        sourceCapabilityId: SALT_CAP,
        derivedCapabilityId: JWT_CAP,
        alg: 'HS256',
      },
    ],
    terminalImpact: {
      terminalHopId: 'h2',
      terminalExchangeId: 'ex-term-probe',
      claimedImpact: 'Derived service token accepted',
      preChainControlExchangeIds: [],
      postChainReadbackExchangeIds: [],
    },
    replayMode: 'fresh_clean_replay',
  }
  return verifyCompositeReceipt(receipt, { entries }, { attackerPersonas: ['member_a'] })
}

for (const sequenced of [true, false]) {
  const mode = sequenced ? 'sealed view (seq)' : 'untimed transcript (wall clock)'
  test(`host-order window [${mode}]: a terminal-hop control after the derived-crypto mint confirms (clean twin)`, () => {
    const res = derivedCrypto(1400, sequenced)
    assert.equal(res.confirmed, true, res.reason)
  })
  test(`host-order window FP [${mode}]: a terminal-hop control sent before the mint straddles the chain`, () => {
    const res = derivedCrypto(950, sequenced)
    assert.equal(res.confirmed, false, res.reason)
    assert.equal(res.failedStage, 'terminal_impact', res.reason)
    assert.match(res.reason, /ex-term-ctrl: host order straddles the upstream chain window/)
  })
  test(`host-order window FP [${mode}]: a terminal-hop control tied or unordered against the mint straddles the chain`, () => {
    for (const [label, res] of [
      ['tied', derivedCrypto(1000, sequenced, { ctrlSeq: 1000 })],
      ['unordered', derivedCrypto(null, sequenced)],
    ] as const) {
      assert.equal(res.confirmed, false, `${label}: ${res.reason}`)
      assert.equal(res.failedStage, 'terminal_impact', `${label}: ${res.reason}`)
      assert.match(res.reason, /ex-term-ctrl: host order straddles the upstream chain window/)
    }
  })
}

const DC_CLEAN_SPANS = {
  'ex-salt': { startedAt: 1000, endedAt: 1500 },
  'ex-term-ctrl': { startedAt: 1550, endedAt: 1600 },
  'ex-term-probe': { startedAt: 1800, endedAt: 1850 },
} as const

test('host-order window [host clock spans]: strictly separated control after upstream mint confirms (clean twin)', () => {
  for (const sequenced of [true, false]) {
    const res = derivedCrypto(1550, sequenced, { attestationTs: 1650, spans: DC_CLEAN_SPANS })
    assert.equal(res.confirmed, true, `sequenced=${sequenced}: ${res.reason}`)
  }
})

test('host-order window FP [host clock spans]: half-overlap, touching, malformed, and mixed span straddles fail closed', () => {
  const cases: Array<
    [string, number, boolean, Record<string, { startedAt?: number; endedAt?: number }>]
  > = [
    [
      'sequenced half-overlap (u:[1000,1500] vs ctrl:[1200,1600], seq 1000 < seq 1200)',
      1200,
      true,
      { ...DC_CLEAN_SPANS, 'ex-term-ctrl': { startedAt: 1200, endedAt: 1600 } },
    ],
    [
      'unsequenced half-overlap (u:[1000,1500] vs ctrl:[1200,1600])',
      1200,
      false,
      { ...DC_CLEAN_SPANS, 'ex-term-ctrl': { startedAt: 1200, endedAt: 1600 } },
    ],
    [
      'touching endpoint (u.done === ctrl.sent === 1500)',
      1500,
      true,
      { ...DC_CLEAN_SPANS, 'ex-term-ctrl': { startedAt: 1500, endedAt: 1600 } },
    ],
    [
      'malformed one-sided control span',
      1550,
      true,
      { ...DC_CLEAN_SPANS, 'ex-term-ctrl': { startedAt: 1550 } },
    ],
    [
      'mixed stamped upstream vs unstamped control',
      1550,
      true,
      {
        'ex-salt': { startedAt: 1000, endedAt: 1500 },
        'ex-term-probe': { startedAt: 1800, endedAt: 1850 },
      },
    ],
  ]
  for (const [label, ctrlAt, sequenced, spans] of cases) {
    const res = derivedCrypto(ctrlAt, sequenced, { attestationTs: 1650, spans })
    assert.equal(res.confirmed, false, `${label}: expected rejection, got ${res.reason}`)
    assert.equal(res.failedStage, 'terminal_impact', `${label}: ${res.reason}`)
    assert.match(res.reason, /ex-term-ctrl: host order straddles the upstream chain window/)
  }
})
