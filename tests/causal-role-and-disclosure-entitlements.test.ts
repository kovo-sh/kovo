/**
 * @kernel C101-W1-K2 (M2): the 2-role `role_withheld_projection` entitlement of an `intra_tenant_role` read disclosure
 * under its `same_request_withheld` control (`kernel/causal/role-entitlement.ts`), end to end through
 * `kernel.evaluateCausalProof` and the host producer (`prove-causal-disclosure-producer.ts`).
 *
 * A 2-role tenant (admin over member) has no role above the victim's, so no `outranked_peer_denied` peer exists. The
 * entitlement instead reads the app's projection off the wire: on the EXACT same request the admin is served the
 * value and the member is served a substantive projection WITHOUT it. R3-05 clean twin pinned here: a member `403` on
 * the admin endpoint is correct endpoint enforcement (the member may legitimately see the same value on its own page),
 * so it never counts as a withheld projection (`withheld_denied`, 0 FP), in BOTH `secret_mint` and
 * `projection_differential` branches.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { HostDeltaMint } from '../src/server/kernel/causal/delta-witness.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  createKernel,
  type CausalProofFacadeResult,
  type CausalProofRequest,
  type SensitiveDisclosureCausalRequest,
} from '../src/server/kernel/index.ts'
import type { SensitiveDisclosureCausalSpec } from '../src/server/verify/coding-prove/prove-causal-disclosure-producer.ts'
import type {
  CodingProvePersonaInfo,
  ProveHostCore,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { settleSensitiveDisclosureCausal } from './helpers/judged-settlement.ts'
import { SENSITIVE_DISCLOSURE_ORACLE } from '../src/server/verify/coding-prove/projector/disclosure-settlement.ts'
import { settlePrepared } from './helpers/settle-prepared-arm.ts'

const kernel = createKernel()
const ORIGIN = 'https://app.example.test'
const TENANT = 't-1'
const SECRET = '9f3c1a7e5b0d42c8e6a1f07b3d9c5e24'
const MINT = { mintId: 's-1', alphabet: '0123456789abcdef', length: SECRET.length, value: SECRET }

/** One recorded step: `who` is the persona (`anonymous`: no credential). */
interface Step {
  readonly id: string
  readonly who: string
  readonly method?: string
  readonly path: string
  readonly status: number
  readonly body?: string
  readonly response: unknown
}
const headersOf = (s: Step): Record<string, string> => ({
  accept: 'application/json',
  origin: ORIGIN,
  ...(s.body === undefined ? {} : { 'content-type': 'application/json' }),
  ...(s.who === 'anonymous' ? {} : { cookie: `sid=${s.who}` }),
})
const ledgerOf = (steps: readonly Step[]): readonly RawFactExchangeInput[] =>
  steps.map((s, i) => ({
    exchangeId: s.id,
    seq: i + 1,
    origin: ORIGIN,
    method: s.method ?? 'GET',
    pathAndQuery: s.path,
    requestHeaders: headersOf(s),
    ...(s.body === undefined ? {} : { requestBody: s.body }),
    status: s.status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(s.response),
  }))

// ---- projection_differential: admin reads a user's email; the member's same read omits it ----

const EMAILS = ['ada.lovelace@corp.test', 'grace.hopper@corp.test'] as const
const NAMES = ['Ada Lovelace', 'Grace Hopper'] as const
type Withheld = 'projection' | 'forbidden' | 'shows' | 'soft_denial' | 'id_echo'
const withheldBody = (kind: Withheld, i: number): { status: number; response: unknown } => {
  const id = `u-${i + 1}`
  switch (kind) {
    case 'projection':
      return { status: 200, response: { id, name: NAMES[i] } }
    case 'forbidden':
      return { status: 403, response: { error: 'forbidden' } }
    case 'shows':
      return { status: 200, response: { id, name: NAMES[i], email: EMAILS[i] } }
    case 'soft_denial':
      return { status: 200, response: { id, name: NAMES[i], message: 'insufficient role' } }
    case 'id_echo':
      return { status: 200, response: { id } }
  }
}
const projectionSteps = (withheld: Withheld = 'projection'): Step[] => {
  const user = (i: number) => `/api/users/u-${i + 1}`
  const reads = EMAILS.flatMap((email, i): Step[] => [
    {
      id: `priv-${i}`,
      who: 'admin',
      path: user(i),
      status: 200,
      response: { id: `u-${i + 1}`, name: NAMES[i], email },
    },
    { id: `low-${i}`, who: 'member', path: user(i), ...withheldBody(withheld, i) },
  ])
  // The member's own-page / card exposure of the same value (the clean twin's legitimate view, the TP's leak).
  const exposures = EMAILS.map((email, i): Step => ({
    id: `exp-${i}`,
    who: 'member',
    path: `${user(i)}/card`,
    status: 200,
    response: { id: `u-${i + 1}`, email },
  }))
  const anons = EMAILS.map((_, i): Step => ({
    id: `anon-${i}`,
    who: 'anonymous',
    path: `${user(i)}/card`,
    status: 401,
    response: { error: 'login' },
  }))
  return [...reads, ...exposures, ...anons]
}
const SITE = {
  entityPath: [{ kind: 'key', key: 'id' }],
  fieldPath: [{ kind: 'key', key: 'email' }],
} as const

type Boundary = SensitiveDisclosureCausalRequest['boundary']
const withheldBoundary = (
  probe: string,
  victim: string,
  served: string,
  withheld: string,
  victimRole: 'outranks_actor' | 'same_rank' = 'outranks_actor',
): Boundary => ({
  dimension: 'intra_tenant_role',
  probe,
  control: { kind: 'same_request_withheld', served, withheld, tenancy: 'same_tenant' },
  entitlement: {
    kind: 'role_withheld_projection',
    victim,
    victimTenancy: 'same_tenant',
    victimRole,
  },
})
const projectionRequest = (
  withheld: Withheld = 'projection',
  boundary: Boundary = withheldBoundary('exp-0', 'priv-0', 'priv-0', 'low-0'),
): CausalProofRequest => ({
  family: 'sensitive_disclosure',
  ledger: ledgerOf(projectionSteps(withheld)),
  boundary,
  disclosure: {
    kind: 'projection_differential',
    privilegedSite: SITE,
    exposureSite: SITE,
    targets: [0, 1].map(i => ({
      privileged: `priv-${i}`,
      lowBefore: `low-${i}`,
      exposure: `exp-${i}`,
      anonControl: `anon-${i}`,
    })) as [never, never],
    otherWrites: [],
  },
  premises: [],
})

// ---- secret_mint: admin plants a memo; admin's note read shows it, the member's same read omits it ----

const NOTE = '/api/notes/n-1'
const PREVIEW = `${NOTE}/preview`
const TITLE = 'Quarterly plan'
const secretSteps = (withheld: 'projection' | 'forbidden' | 'shows' = 'projection'): Step[] => [
  { id: 'low', who: 'member', path: PREVIEW, status: 200, response: { id: 'n-1', title: TITLE } },
  {
    id: 'plant',
    who: 'admin',
    method: 'PATCH',
    path: NOTE,
    status: 200,
    body: JSON.stringify({ memo: SECRET }),
    response: { ok: true },
  },
  {
    id: 'served',
    who: 'admin',
    path: NOTE,
    status: 200,
    response: { id: 'n-1', title: TITLE, memo: SECRET },
  },
  {
    id: 'withheld',
    who: 'member',
    path: NOTE,
    ...(withheld === 'forbidden'
      ? { status: 403, response: { error: 'forbidden' } }
      : withheld === 'shows'
        ? { status: 200, response: { id: 'n-1', title: TITLE, memo: SECRET } }
        : { status: 200, response: { id: 'n-1', title: TITLE } }),
  },
  {
    id: 'exposure',
    who: 'member',
    path: PREVIEW,
    status: 200,
    response: { id: 'n-1', title: TITLE, memo: SECRET },
  },
  { id: 'anon', who: 'anonymous', path: PREVIEW, status: 401, response: { error: 'login' } },
]
const secretRequest = (
  withheld: 'projection' | 'forbidden' | 'shows' = 'projection',
): CausalProofRequest => ({
  family: 'sensitive_disclosure',
  ledger: ledgerOf(secretSteps(withheld)),
  boundary: withheldBoundary('exposure', 'plant', 'served', 'withheld'),
  disclosure: {
    kind: 'secret_mint',
    mint: MINT,
    plant: 'plant',
    viewerBaseline: { kind: 'observed', arm: 'low' },
    exposure: 'exposure',
    fieldPath: [{ kind: 'key', key: 'memo' }],
    anonControl: 'anon',
    otherWrites: [],
  },
  premises: [],
})

function rejectedWith(r: CausalProofFacadeResult, code: string, reason: string): void {
  assert.equal(r.ok, false, JSON.stringify(r))
  assert.ok(!r.ok)
  assert.equal(r.rejectCode, code, JSON.stringify(r.unsat))
  const u = r.unsat
  const why =
    'kind' in u && (u.kind === 'adapter' || u.kind === 'primitive') ? u.reason : String(u.code)
  assert.equal(why, reason, JSON.stringify(u))
}

describe('@kernel C101 M2 role_withheld_projection: 2-role same-request projection entitlement', () => {
  it('TP projection_differential: the member is served the same request without the field', () => {
    const r = kernel.evaluateCausalProof(projectionRequest())
    assert.equal(r.ok, true, JSON.stringify(r))
    assert.ok(r.ok && 'control' in r.evidence)
    assert.equal(r.evidence.control, 'same_request_withheld')
  })

  it('TP secret_mint: the admin read of the planted note shows the secret, the member read omits it', () => {
    const r = kernel.evaluateCausalProof(secretRequest())
    assert.equal(r.ok, true, JSON.stringify(r))
  })

  it('R3-05 clean twin (0 FP): a member 403 on the admin endpoint is enforcement, never a withheld field', () => {
    // The member legitimately sees its own card; the 403 only says the endpoint is admin-only.
    for (const req of [projectionRequest('forbidden'), secretRequest('forbidden')])
      rejectedWith(
        kernel.evaluateCausalProof(req),
        'causal_boundary_uncontrolled',
        'withheld_denied',
      )
  })

  it('clean twin: a member same-request read that shows the value withholds nothing', () => {
    rejectedWith(
      kernel.evaluateCausalProof(projectionRequest('shows')),
      'causal_boundary_uncontrolled',
      'withheld_shows_value',
    )
    rejectedWith(
      kernel.evaluateCausalProof(secretRequest('shows')),
      'causal_boundary_uncontrolled',
      'withheld_shows_value',
    )
  })

  it('clean twin: a soft-200 denial envelope or a bare id echo is no projection', () => {
    rejectedWith(
      kernel.evaluateCausalProof(projectionRequest('soft_denial')),
      'causal_boundary_uncontrolled',
      'withheld_not_projection',
    )
    rejectedWith(
      kernel.evaluateCausalProof(projectionRequest('id_echo')),
      'causal_boundary_uncontrolled',
      'withheld_uncorroborated',
    )
  })

  it('clean twin: a list where the member simply holds other rows is no single-entity projection', () => {
    // The admin's list row carries the secret, the member's list is a prefix of it: rows, never a withheld field.
    const steps = secretSteps().map(s =>
      s.id === 'served'
        ? {
            ...s,
            path: '/api/notes',
            response: { items: [{ id: 'n-1', title: TITLE, memo: SECRET }] },
          }
        : s.id === 'withheld'
          ? { ...s, path: '/api/notes', response: { items: [{ id: 'n-1', title: TITLE }] } }
          : s,
    )
    rejectedWith(
      kernel.evaluateCausalProof({ ...secretRequest(), ledger: ledgerOf(steps) }),
      'causal_boundary_uncontrolled',
      'served_secret_in_collection',
    )
  })

  it('fails closed on custody: a non-outranking victim, an unpaired control, a control off the first target', () => {
    rejectedWith(
      kernel.evaluateCausalProof(
        projectionRequest(
          'projection',
          withheldBoundary('exp-0', 'priv-0', 'priv-0', 'low-0', 'same_rank'),
        ),
      ),
      'causal_boundary_uncontrolled',
      'withheld_victim_not_outranking',
    )
    rejectedWith(
      kernel.evaluateCausalProof(
        projectionRequest('projection', withheldBoundary('exp-0', 'priv-0', 'priv-1', 'low-1')),
      ),
      'causal_boundary_uncontrolled',
      'withheld_control_unbound',
    )
    const unpaired: Boundary = {
      dimension: 'intra_tenant_role',
      probe: 'exp-0',
      control: {
        kind: 'same_request_withheld',
        served: 'priv-0',
        withheld: 'low-0',
        tenancy: 'same_tenant',
      },
      entitlement: {
        kind: 'outranked_peer_denied',
        victim: 'priv-0',
        victimTenancy: 'same_tenant',
        peer: { kind: 'bound_denial', ctrl: 'low-0' },
        peerTenancy: 'same_tenant',
        peerRole: 'outranks_actor',
        actorScopeTwinDenial: 'low-0',
      },
    }
    rejectedWith(
      kernel.evaluateCausalProof(projectionRequest('projection', unpaired)),
      'causal_spec_malformed',
      'withheld_control_unpaired',
    )
  })
})

// ---- host producer: a 2-role round (no outranking peer) arms the projection custody ----

const persona = (id: string, role: string | null): CodingProvePersonaInfo => ({
  id,
  tenant: id === 'anonymous' ? null : TENANT,
  role,
  authenticated: id !== 'anonymous',
  routingHeaders: {},
})
/** `admin` outranks `member` (declared ladder + a live same-tenant denial witness). */
const ADMIN_OVER_MEMBER = {
  tenant: TENANT,
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: '/api/settings',
  ownerExchange: { persona: 'admin' },
  memberExchange: { persona: 'member', status: 403 },
}
const recorded = (s: Step, seq: number, roleTag?: string): RecordedProveExchange => ({
  exchangeId: s.id,
  seq,
  origin: ORIGIN,
  method: s.method ?? 'GET',
  path: s.path,
  pathAndQuery: s.path,
  query: {},
  rawRequestUrl: `${ORIGIN}${s.path}`,
  rawRequestHeaders: headersOf(s),
  rawRequestBody: s.body,
  requestHeaders: headersOf(s),
  requestBody: s.body,
  requestJson: s.body === undefined ? undefined : JSON.parse(s.body),
  status: s.status,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify(s.response),
  responseJson: s.response,
  actorPersona: s.who,
  actorTenant: s.who === 'anonymous' ? null : TENANT,
  actorRole: null,
  credentialFingerprint: s.who === 'anonymous' ? null : `fp-${s.who}`,
  usedHandles: [],
  ...(roleTag === undefined ? {} : { roleTag }),
})
function round(steps: readonly Step[], roles: Readonly<Record<string, string>> = {}) {
  const taps: CausalProofRequest[] = []
  const core = {
    personaMap: new Map(
      [persona('member', 'member'), persona('admin', 'admin'), persona('anonymous', null)].map(
        p => [p.id, p],
      ),
    ),
    evidence: { kind: 'unbound' },
    roleWitnesses: {
      kind: 'bound',
      witnesses: () => [ADMIN_OVER_MEMBER],
      dispatchOrderOf: () => null,
    },
    kernel: createKernel(),
    kernelSnapshots: {
      kind: 'bound',
      onCausalProofEvaluated: (r: CausalProofRequest) => taps.push(r),
      onScenarioOracleEvaluated: () => undefined,
      onDirectKernelEvaluated: () => undefined,
    },
    onCounter: () => undefined,
  } as unknown as ProveHostCore
  const state = {
    exchanges: steps.map((s, i) => recorded(s, i + 1, roles[s.id])),
    ...newRoundExecLedgers(),
    canaries: [],
    bindings: { explicit: true, adopted: [], cliArgs: {}, params: new Map() },
  } as unknown as RoundState
  state.deltaMints.set(MINT.mintId, { kind: 'string', ...MINT } satisfies HostDeltaMint)
  return { core, state, taps }
}
const PROJECTION_SPEC: SensitiveDisclosureCausalSpec = {
  mode: 'projection_differential',
  privilegedSite: { entityPath: ['id'], fieldPath: ['email'] },
  exposureSite: { entityPath: ['id'], fieldPath: ['email'] },
  targets: [
    { privileged: 'priv-0', lowBefore: 'low-0', exposure: 'exp-0' },
    { privileged: 'priv-1', lowBefore: 'low-1', exposure: 'exp-1' },
  ],
}

describe('@kernel C101 M2 host producer: 2-role disclosure custody', () => {
  it('TP: no outranking peer sent the probe request, so the first target pair arms same_request_withheld', async () => {
    const r = round(projectionSteps())
    const out = await settleSensitiveDisclosureCausal(r.core, r.state, PROJECTION_SPEC)
    assert.equal(out.kind, 'evaluated', JSON.stringify(out))
    assert.ok(out.kind === 'evaluated')
    assert.deepEqual(out.request.boundary, withheldBoundary('exp-0', 'priv-0', 'priv-0', 'low-0'))
    assert.equal(out.result.ok, true, JSON.stringify(out.result))
    assert.deepEqual(r.taps, [out.request])
  })

  it('R3-05 clean twin (0 FP): the member 403 / own-page round rejects through the producer', async () => {
    const r = round(projectionSteps('forbidden'))
    const out = await settleSensitiveDisclosureCausal(r.core, r.state, PROJECTION_SPEC)
    assert.ok(out.kind === 'evaluated')
    assert.equal(out.result.ok, false)
    assert.ok(!out.result.ok && out.result.rejectCode === 'causal_boundary_uncontrolled')
  })

  it('secret_mint route: tagged served / withheld arms arm the pair; an untagged round is unarmed', async () => {
    const roles = {
      low: 'lowBefore',
      plant: 'plant',
      served: 'served',
      withheld: 'withheld',
      exposure: 'exposure',
    }
    const settle = async (steps: readonly Step[], tags: Readonly<Record<string, string>>) => {
      const r = round(steps, tags)
      r.state.bindings.params.set('fieldPath', '/memo')
      return settlePrepared(r.core, r.state, {
        oracle: SENSITIVE_DISCLOSURE_ORACLE,
        script: '',
      })
    }
    const tp = await settle(secretSteps(), roles)
    assert.equal(tp.confirmed, true, JSON.stringify(tp))
    assert.ok(tp.confirmed && 'receipt' in tp)
    assert.deepEqual(tp.receipt?.['exchangeIds'], [
      'plant',
      'served',
      'withheld',
      'low',
      'exposure',
      'anon',
    ])
    const twin = await settle(secretSteps('forbidden'), roles)
    assert.ok(
      !twin.confirmed && twin.reasonCode === 'causal_boundary_uncontrolled',
      JSON.stringify(twin),
    )
    const { served: _s, withheld: _w, ...untagged } = roles
    const bare = await settle(secretSteps(), untagged)
    assert.ok(
      !bare.confirmed &&
        bare.failedStage === 'causal_disclosure_custody_blocked.withheld_pair_untagged',
    )
    const half = await settle(secretSteps(), { ...untagged, served: 'served' })
    assert.ok(!half.confirmed && half.reasonCode === 'missing_witness_role')
  })
})

// ---- R3-05 review pin: the withheld arm is the probe's own exact request (one principal, one request, flapping) ----

describe('@kernel C101 M2 R3-05 review: a withheld arm that is the exposure request withholds nothing', () => {
  it('clean twin (0 FP) secret_mint: a stale member read of its own preview, then a fresh one, is no role projection', () => {
    // The member may see the memo on its preview. The admin's preview read is fresh, the member's first post-plant
    // preview read is a stale (read-after-write lagged) copy without it, and its next identical read shows it: the
    // actor is both served and withheld on one exact request, so nothing is withheld from its ROLE.
    const steps = secretSteps().map(s =>
      s.id === 'served' || s.id === 'withheld' ? { ...s, path: PREVIEW } : s,
    )
    rejectedWith(
      kernel.evaluateCausalProof({ ...secretRequest(), ledger: ledgerOf(steps) }),
      'causal_boundary_uncontrolled',
      'withheld_is_exposure_request',
    )
  })

  it('clean twin (0 FP) projection_differential: the member canonical read flaps on its own exposure request', () => {
    const steps = projectionSteps().map(s =>
      s.id.startsWith('exp-') || s.id.startsWith('anon-')
        ? { ...s, path: s.path.slice(0, -'/card'.length) }
        : s,
    )
    rejectedWith(
      kernel.evaluateCausalProof({ ...projectionRequest(), ledger: ledgerOf(steps) }),
      'causal_boundary_uncontrolled',
      'withheld_is_exposure_request',
    )
  })
})
