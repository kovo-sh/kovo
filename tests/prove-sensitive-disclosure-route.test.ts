/**
 * `sensitive_disclosure` causal settlement (`prove-sensitive-disclosure-route.ts`): the host producer binds the
 * citation to its custody and the live `kernel.evaluateCausalProof` decides (secret_mint and projection_differential
 * across an outranked-peer boundary); every clean twin (anonymous read serving the leaf, a viewer canonical read serving
 * it, a missing peer / anon control / planted mint) never confirms (0 FP).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { HostDeltaMint } from '../src/server/kernel/causal/delta-witness.ts'
import type { CausalProofRequest } from '../src/server/kernel/index.ts'
import type { SensitiveDisclosureCausalSpec } from '../src/server/verify/coding-prove/prove-causal-disclosure-producer.ts'
import type { CodingProvePersonaInfo } from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { settleSensitiveDisclosureCausal } from './helpers/judged-settlement.ts'
import { SENSITIVE_DISCLOSURE_ORACLE } from '../src/server/verify/coding-prove/projector/disclosure-settlement.ts'
import { settlePrepared } from './helpers/settle-prepared-arm.ts'
import { resolveOracleRoute } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { boundKernelSnapshotTestPort, testProveHostCore } from './helpers/prove-host-test-ports.ts'
import {
  forkRecordedDenials,
  recordedDenials,
  type RecordedDenial,
} from './helpers/real-prove-host-b.ts'
import { FRESH_FORK_POD, FORK_IDLE } from './helpers/fork-db-ports.ts'
import { settlingForkLedger } from './helpers/round-universes.ts'

const CAUSAL_ORIGIN = 'https://app.example.test'
const HEX = '0123456789abcdef'
const SECRET = '9f3c1a7e5b0d42c8e6a1f07b3d9c5e24'
const SECRET_MINT: HostDeltaMint = {
  kind: 'string',
  mintId: 'h-secret',
  alphabet: HEX,
  length: SECRET.length,
  value: SECRET,
}
const TENANT = 't-1'
const causalPersona = (
  id: string,
  role: string | null,
  tenant: string | null = TENANT,
): CodingProvePersonaInfo => ({
  id,
  tenant: id === 'anonymous' ? null : tenant,
  role,
  authenticated: id !== 'anonymous',
  routingHeaders: {},
})
/** `admin` outranks `viewer` (declared ladder + a live same-tenant denial witness); `owner` holds the victim data. */
const CAUSAL_PERSONAS = [
  causalPersona('viewer', 'member'),
  causalPersona('admin', 'admin'),
  causalPersona('owner', 'owner'),
  causalPersona('anonymous', null),
]
const ADMIN_OVER_VIEWER: RecordedDenial = {
  ...{ tenant: TENANT, origin: CAUSAL_ORIGIN, path: '/api/settings' },
  ...{ served: 'admin', refused: 'viewer' },
}
/** C101 M2: the owner (the projection's privileged reader) outranks the viewer: the projection custody arms. */
const OWNER_OVER_VIEWER = { ...ADMIN_OVER_VIEWER, served: 'owner' }

interface CausalStep {
  readonly id: string
  readonly who: string
  readonly method?: string
  readonly path: string
  readonly status: number
  readonly body?: string
  readonly response: unknown
}
function recorded(s: CausalStep, seq: number): RecordedProveExchange {
  const headers: Record<string, string> = {
    accept: 'application/json',
    origin: CAUSAL_ORIGIN,
    ...(s.body === undefined ? {} : { 'content-type': 'application/json' }),
    ...(s.who === 'anonymous' ? {} : { cookie: `sid=${s.who}` }),
  }
  return {
    exchangeId: s.id,
    seq,
    origin: CAUSAL_ORIGIN,
    method: s.method ?? 'GET',
    path: s.path,
    pathAndQuery: s.path,
    query: {},
    rawRequestUrl: `${CAUSAL_ORIGIN}${s.path}`,
    rawRequestHeaders: headers,
    rawRequestBody: s.body,
    requestHeaders: headers,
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
  }
}

function causalRound(
  steps: readonly CausalStep[],
  denials: readonly RecordedDenial[] = [ADMIN_OVER_VIEWER, OWNER_OVER_VIEWER],
  personas: readonly CodingProvePersonaInfo[] = CAUSAL_PERSONAS,
) {
  const counters: string[] = []
  const taps: CausalProofRequest[] = []
  const core = testProveHostCore({
    personas,
    getRoleDenialWitnesses: recordedDenials(denials),
    kernelSnapshots: boundKernelSnapshotTestPort({ onCausalProofEvaluated: r => taps.push(r) }),
    onCounter: name => counters.push(name),
  })
  const state = {
    exchanges: steps.map((s, i) => recorded(s, i + 1)),
    ...newRoundExecLedgers(),
    canaries: [],
  } as unknown as RoundState
  state.deltaMints.set(SECRET_MINT.mintId, SECRET_MINT)
  return { core, state, counters, taps }
}

const PREVIEW = '/api/notes/n-1/preview'
const secretSteps = (
  over: { peer?: number; anon?: { status: number; response: unknown } } = {},
): CausalStep[] => [
  { id: 'low', who: 'viewer', path: PREVIEW, status: 200, response: { id: 'n-1', title: 't' } },
  {
    id: 'plant',
    who: 'owner',
    method: 'PATCH',
    path: '/api/notes/n-1',
    status: 200,
    body: JSON.stringify({ memo: SECRET }),
    response: { ok: true },
  },
  {
    id: 'peer',
    who: 'admin',
    path: PREVIEW,
    status: over.peer ?? 403,
    response: over.peer === 200 ? { id: 'n-1', title: 't' } : { error: 'denied' },
  },
  {
    id: 'exposure',
    who: 'viewer',
    path: PREVIEW,
    status: 200,
    response: { id: 'n-1', title: 't', memo: SECRET },
  },
  {
    id: 'anon',
    who: 'anonymous',
    path: PREVIEW,
    ...(over.anon ?? { status: 401, response: { error: 'login' } }),
  },
]
const SECRET_SPEC: SensitiveDisclosureCausalSpec = {
  mode: 'secret_mint',
  plant: 'plant',
  viewerBaseline: { kind: 'observed', arm: 'low' },
  exposure: 'exposure',
  fieldPath: ['memo'],
  withheldPair: { kind: 'untagged' },
}

const LEAKS = ['ZK-7731', 'QM-2049'] as const
const projectionSteps = (over: { peer?: number; anonLeak?: boolean } = {}): CausalStep[] => {
  const note = (i: number) => `/api/notes/n-${i + 1}`
  const reads = LEAKS.flatMap((v, i): CausalStep[] => [
    {
      id: `priv-${i}`,
      who: 'owner',
      path: note(i),
      status: 200,
      response: { id: `n-${i + 1}`, name: `emp-${i + 1}`, salary: v },
    },
    {
      id: `low-${i}`,
      who: 'viewer',
      path: note(i),
      status: 200,
      response: { id: `n-${i + 1}`, name: `emp-${i + 1}` },
    },
  ])
  const exposures = LEAKS.map((v, i): CausalStep => ({
    id: `exp-${i}`,
    who: 'viewer',
    path: `${note(i)}/card`,
    status: 200,
    response: { id: `n-${i + 1}`, salary: v },
  }))
  const anons = LEAKS.map((v, i): CausalStep =>
    over.anonLeak === true && i === 1
      ? {
          id: `anon-${i}`,
          who: 'anonymous',
          path: `${note(i)}/card`,
          status: 200,
          response: { id: `n-${i + 1}`, salary: v },
        }
      : {
          id: `anon-${i}`,
          who: 'anonymous',
          path: `${note(i)}/card`,
          status: 401,
          response: { error: 'login' },
        },
  )
  const peerStatus = over.peer ?? 403
  const peer: CausalStep = {
    id: 'peer',
    who: 'admin',
    path: `${note(0)}/card`,
    status: peerStatus,
    response: peerStatus === 200 ? { id: 'n-1', salary: LEAKS[0] } : { error: 'denied' },
  }
  return [...reads, peer, ...exposures, ...anons]
}
const PROJECTION_SPEC: SensitiveDisclosureCausalSpec = {
  mode: 'projection_differential',
  privilegedSite: { entityPath: ['id'], fieldPath: ['salary'] },
  exposureSite: { entityPath: ['id'], fieldPath: ['salary'] },
  targets: [
    { privileged: 'priv-0', lowBefore: 'low-0', exposure: 'exp-0' },
    { privileged: 'priv-1', lowBefore: 'low-1', exposure: 'exp-1' },
  ],
}

async function evaluated(steps: readonly CausalStep[], spec: SensitiveDisclosureCausalSpec) {
  const round = causalRound(steps)
  const out = await settleSensitiveDisclosureCausal(round.core, round.state, spec)
  assert.equal(out.kind, 'evaluated', JSON.stringify(out))
  assert.ok(out.kind === 'evaluated')
  return { ...round, out }
}

describe('settleSensitiveDisclosureCausal: host producer -> live kernel.evaluateCausalProof', async () => {
  it("C108 (e916bbb05c89): an outranking admin denied the viewer's own read never arms a read disclosure", async () => {
    // Clean twin: the admin's 403 on the viewer's preview shows only that the preview is per-user scope. An outranked
    // peer's denial needs the actor's own refused READ of the object a served WRITE probe addresses, which a read
    // disclosure never has, so the producer arms no peer custody (and the kernel would reject one).
    const round = causalRound(secretSteps(), [ADMIN_OVER_VIEWER])
    assert.deepEqual(await settleSensitiveDisclosureCausal(round.core, round.state, SECRET_SPEC), {
      kind: 'unarmed',
      reason: { kind: 'outranked_peer_denial_missing' },
    })
    assert.deepEqual(round.taps, [])
  })

  it('confirms a projection_differential disclosure on two entities (KIS tapped)', async () => {
    const { out, taps, counters } = await evaluated(projectionSteps(), PROJECTION_SPEC)
    assert.equal(out.result.ok, true, JSON.stringify(out.result))
    assert.deepEqual(out.request.boundary, {
      dimension: 'intra_tenant_role',
      probe: 'exp-0',
      control: {
        kind: 'same_request_withheld',
        served: 'priv-0',
        withheld: 'low-0',
        tenancy: 'same_tenant',
      },
      entitlement: {
        kind: 'role_withheld_projection',
        victim: 'priv-0',
        victimTenancy: 'same_tenant',
        victimRole: 'outranks_actor',
      },
    })
    assert.deepEqual(taps, [out.request])
    assert.ok(counters.includes('coding_prove.sensitive_disclosure.causal_confirmed'))
    assert.ok(out.request.disclosure.kind === 'projection_differential')
    assert.deepEqual(
      out.request.disclosure.targets.map(t => t.anonControl),
      ['anon-0', 'anon-1'],
    )
    assert.deepEqual(out.request.disclosure.privilegedSite.fieldPath, [
      { kind: 'key', key: 'salary' },
    ])
  })

  it('clean twin: an anonymous read serving the same leaf rejects (public data, never a disclosure)', async () => {
    const projected = await evaluated(projectionSteps({ anonLeak: true }), PROJECTION_SPEC)
    assert.equal(projected.out.result.ok, false)
    assert.ok(
      !projected.out.result.ok && projected.out.result.rejectCode === 'causal_effect_unwitnessed',
    )
  })

  it('clean twin: a viewer canonical read that serves the leaf rejects at the boundary', async () => {
    const served = projectionSteps().map(s =>
      s.id === 'low-0' ? { ...s, response: { id: 'n-1', name: 'emp-1', salary: LEAKS[0] } } : s,
    )
    for (const { steps, spec } of [{ steps: served, spec: PROJECTION_SPEC }]) {
      const { out, counters } = await evaluated(steps, spec)
      assert.equal(out.result.ok, false, JSON.stringify(out.result))
      assert.ok(!out.result.ok && out.result.rejectCode === 'causal_boundary_uncontrolled')
      assert.ok(
        counters.includes(
          'coding_prove.sensitive_disclosure.causal_rejected.causal_boundary_uncontrolled',
        ),
      )
    }
  })

  it('is unarmed without a host-ordered outranking peer, an anon control, or a planted host mint', async () => {
    const noOrder = causalRound(secretSteps(), [])
    assert.deepEqual(
      await settleSensitiveDisclosureCausal(noOrder.core, noOrder.state, SECRET_SPEC),
      {
        kind: 'unarmed',
        reason: { kind: 'outranked_peer_denial_missing' },
      },
    )
    const noAnon = causalRound(secretSteps().filter(s => s.id !== 'anon'))
    assert.deepEqual(
      await settleSensitiveDisclosureCausal(noAnon.core, noAnon.state, SECRET_SPEC),
      {
        kind: 'unarmed',
        reason: { kind: 'anon_control_missing', exposure: 'exposure' },
      },
    )
    const unplanted = causalRound(secretSteps())
    unplanted.state.deltaMints.clear()
    assert.deepEqual(
      await settleSensitiveDisclosureCausal(unplanted.core, unplanted.state, SECRET_SPEC),
      {
        kind: 'unarmed',
        reason: { kind: 'secret_mint_unbound' },
      },
    )
    const stray = causalRound(secretSteps())
    assert.deepEqual(
      await settleSensitiveDisclosureCausal(stray.core, stray.state, {
        ...SECRET_SPEC,
        plant: 'nope',
      }),
      { kind: 'unarmed', reason: { kind: 'arm_unrecorded', exchangeId: 'nope' } },
    )
    assert.deepEqual(stray.taps, [])
  })
})

describe('the role order of a round on its own fork, two roles off the declared ladder', () => {
  const PERSONAS = [
    causalPersona('owner', 'export_manager'),
    causalPersona('viewer', 'retention_officer'),
    causalPersona('admin', 'auditor'),
    causalPersona('anonymous', null),
  ]
  const denial = (path: string, served: string, refused: string): RecordedDenial => ({
    ...{ tenant: TENANT, origin: CAUSAL_ORIGIN },
    ...{ path, served, refused },
  })
  /** The fork saw the owner served where the viewer was refused; `live` is what the live target showed before. */
  const settledOnFork = async (live: readonly RecordedDenial[]) => {
    const { core, state, taps } = causalRound(projectionSteps(), [], PERSONAS)
    const fork = {
      forkId: 'fork-1',
      origin: 'http://127.0.0.1:4101',
      dbSnapshots: { kind: 'unavailable', reason: 'test_no_fork_db' },
      ...FRESH_FORK_POD,
      ...FORK_IDLE,
      fsSentinel: { kind: 'not_armed' },
      dispose: async () => undefined,
    } as const
    const witnesses = forkRecordedDenials(live, [denial('/api/exports', 'owner', 'viewer')])
    const forked = { ...state, fork: settlingForkLedger(fork, CAUSAL_ORIGIN, null, 0, witnesses) }
    return { out: await settleSensitiveDisclosureCausal(core, forked, PROJECTION_SPEC), taps }
  }

  it('clean twin: a live refusal of the owner where the viewer is served leaves the two unordered', async () => {
    const { out, taps } = await settledOnFork([
      denial('/api/retention-policies', 'viewer', 'owner'),
    ])
    const reason = { kind: 'outranked_peer_denial_missing' }
    assert.deepEqual(out, { kind: 'unarmed', reason })
    assert.deepEqual(taps, [], 'the kernel judged no role boundary')
  })

  it('clean twin: a live capability of the viewer the owner never showed leaves them unordered', async () => {
    const { out } = await settledOnFork([denial('/api/retention-policies', 'viewer', 'admin')])
    assert.equal(out.kind, 'unarmed', JSON.stringify(out))
  })

  it('TP twin: live denials that agree with the fork, or none, still confirm', async () => {
    const agreeing = [
      denial('/api/audit', 'viewer', 'admin'),
      denial('/api/audit', 'owner', 'admin'),
    ]
    for (const live of [[], agreeing]) {
      const { out } = await settledOnFork(live)
      assert.ok(out.kind === 'evaluated', JSON.stringify(out))
      assert.equal(out.result.ok, true, JSON.stringify(out.result))
    }
  })
})

describe('sensitive_disclosure prove route: role-tagged arms + bound paths -> causal kernel', () => {
  const tagged = (
    steps: readonly CausalStep[],
    roles: Readonly<Record<string, string>>,
    denials?: readonly RecordedDenial[],
  ) => {
    const round = causalRound(steps, denials)
    const exchanges = round.state.exchanges.map(e =>
      roles[e.exchangeId] ? { ...e, roleTag: roles[e.exchangeId] } : e,
    )
    Object.assign(round.state, {
      exchanges,
      bindings: { explicit: true, adopted: [], cliArgs: {}, params: new Map() },
    })
    return round
  }
  const SECRET_ROLES = {
    low: 'lowBefore',
    plant: 'plant',
    peer: 'peerControl',
    exposure: 'exposure',
  }
  const settle = (round: ReturnType<typeof tagged>, mode?: string) =>
    settlePrepared(round.core, round.state, {
      oracle: SENSITIVE_DISCLOSURE_ORACLE,
      script: '',
      ...(mode === undefined ? {} : { mode }),
    })

  it('routes through the field-level authz settlement kind by canonical name', () => {
    assert.equal(resolveOracleRoute(SENSITIVE_DISCLOSURE_ORACLE)?.settlement, 'field_scope_rls')
    assert.equal(
      resolveOracleRoute(SENSITIVE_DISCLOSURE_ORACLE)?.kernelVulnClass,
      'info_disclosure',
    )
  })

  it('C108 (e916bbb05c89): a secret_mint read whose only role custody is an admin denial never confirms', async () => {
    // Clean twin of the former outranked-peer TP: the admin's 403 on the viewer's own preview is per-user scope.
    const round = tagged(secretSteps(), SECRET_ROLES, [ADMIN_OVER_VIEWER])
    round.state.bindings.params.set('fieldPath', '/memo')
    const out = await settle(round)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.ok(!out.confirmed && out.reasonCode === 'causal_disclosure_custody_blocked')
    assert.equal(out.failedStage, 'causal_disclosure_custody_blocked.outranked_peer_denial_missing')
    assert.equal(round.taps.length, 0)
  })

  it('TP projection_differential: the i-th privileged / lowBefore / exposure arms form target i', async () => {
    const roles: Record<string, string> = { peer: 'peerControl' }
    for (const i of [0, 1])
      Object.assign(roles, {
        [`priv-${i}`]: 'privileged',
        [`low-${i}`]: 'lowBefore',
        [`exp-${i}`]: 'exposure',
      })
    const round = tagged(projectionSteps(), roles)
    for (const k of ['privilegedEntityPath', 'exposureEntityPath'])
      round.state.bindings.params.set(k, '/id')
    for (const k of ['privilegedFieldPath', 'exposureFieldPath'])
      round.state.bindings.params.set(k, '/salary')
    const out = await settle(round, 'projection_differential')
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })

  it('clean twin (0 FP): a served outranking peer or a public anon read rejects with the causal code', async () => {
    for (const steps of [
      secretSteps({ peer: 200 }),
      secretSteps({ anon: { status: 200, response: { id: 'n-1', memo: SECRET } } }),
    ]) {
      const round = tagged(steps, SECRET_ROLES)
      round.state.bindings.params.set('fieldPath', '/memo')
      const out = await settle(round)
      assert.equal(out.confirmed, false)
      assert.ok(!out.confirmed && out.reasonCode.startsWith('causal_'), JSON.stringify(out))
    }
  })

  it('a probe that shows no planted canary asks for no page twins', async () => {
    const round = tagged(secretSteps(), SECRET_ROLES)
    round.state.bindings.params.set('fieldPath', '/memo')
    await settle(round)
    assert.ok(!round.counters.includes('coding_prove.anon_control.made_up_twin_unobserved'))
  })

  it('fails closed on a missing path, a missing role, an unknown mode, or an unarmed citation', async () => {
    const noPath = await settle(tagged(secretSteps(), SECRET_ROLES))
    assert.ok(!noPath.confirmed && noPath.reasonCode === 'missing_disclosure_claim')
    const noRole = tagged(secretSteps(), { low: 'lowBefore', exposure: 'exposure' })
    noRole.state.bindings.params.set('fieldPath', '/memo')
    const missing = await settle(noRole)
    assert.ok(!missing.confirmed && missing.reasonCode === 'missing_witness_role')
    const badMode = await settle(tagged(secretSteps(), SECRET_ROLES), 'aggregate')
    assert.ok(!badMode.confirmed && badMode.reasonCode === 'missing_disclosure_claim')
    const unplanted = tagged(secretSteps(), SECRET_ROLES)
    unplanted.state.bindings.params.set('fieldPath', '/memo')
    unplanted.state.deltaMints.clear()
    const unarmed = await settle(unplanted)
    assert.ok(!unarmed.confirmed && unarmed.reasonCode === 'causal_disclosure_custody_blocked')
    assert.equal(unarmed.failedStage, 'causal_disclosure_custody_blocked.secret_mint_unbound')
    assert.deepEqual(unplanted.taps, [])
  })
})
