/**
 * KOVO-NEXT-F2 Rung-1 (<5s, $0, real 127.0.0.1 loopback apps, no LLM) pins:
 *   (1) flat-admin dominance: a `ROLE_ADMIN` probe persona's recorded read `403` is replayed by its same-tenant
 *       `ROLE_SUPER_ADMIN` peer (both vaulted `admin`: the declared ladder cannot order them), the live ledger pairs the
 *       loopback exchange and the production witness order (wire Rules 1, 2, 4) resolves the live premise; clean twins
 *       (the peer refused too; one shared raw role label; a flat sub-admin tier) resolve nothing (0 FP);
 *   (2) the one-shot parent-collection `GET` witness pair (owner, then member; once per run) on a no-ancestor-pair miss,
 *       and its clean twin (the owner refused: no member read is ever sent);
 *   (3) the read-framing witness also arms a query-framed GET probe on a dominance-pair miss;
 *   (4) a sibling-shape miss replays ancestor-prefix reads only;
 *   (5) the `OpenGoal` engine names `NeedFreshRebracket` for a `control_first_anon_missing` transition gap and
 *       `NeedRoleDominanceWitness` for a dominance-miss premise gap; the production table declines both (no host
 *       broker re-sends a probe; the settlement's own broker arms the RBAC pair), so the verdict is never re-judged;
 *   (6) CONTROL_FIRST arms a setup-less owner-canary round (its planted anchor's kernel cites a pre-probe anon control),
 *       and still skips a round with an in-round owner `victimSetup`.
 */
import { runDeclaredLoop } from './helpers/opengoal-loop.ts'
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, test, type TestContext } from 'node:test'
import { randomBytes } from 'node:crypto'
import type { PersonaPrivilege } from '../src/domain/persona.ts'
import { newRoleWitnessAttempts } from '../src/server/verify/coding-prove/choreography/role-witness-attempts.ts'
import { createPersonaRankPort } from '../src/server/core/auth/persona-rank.ts'
import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import { createRoleWitnessPort } from '../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import {
  LiveRoleDenialLedger,
  type LiveRoleDenialExchange,
} from '../src/server/engine/live-role-denial-ledger.ts'
import {
  ensureParentCollectionWitness,
  ensurePreProbeRoleWitness,
} from '../src/server/verify/coding-prove/choreography/families/rbac-witnesses.choreography.ts'
import type { AutoArmerPlan } from '../src/server/verify/coding-prove/choreography/arm-plan.ts'
import {
  goalStateOf,
  settlementTacticTableOf,
} from '../src/server/verify/coding-prove/choreography/spine.ts'
import {
  settlementBrokersOf,
  type SettlementBrokerPorts,
} from '../src/server/verify/coding-prove/choreography/dischargers.ts'
import type {
  CausalArm,
  PreProbeHop,
} from '../src/server/verify/coding-prove/choreography/control-arm-builders.ts'
import { runPreProbeSpine } from '../src/server/verify/coding-prove/choreography/pre-probe-spine.ts'
import { settleCanarylessCausalWrite } from './helpers/judged-settlement.ts'
import type { CodingProvePersonaInfo } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { completeRbacCausalArms } from '../src/server/verify/coding-prove/choreography/families/rbac-witnesses.choreography.ts'
import type { RbacMemberAlivePort } from '../src/server/verify/coding-prove/prove-rbac-replay-peers.ts'
import { brokerDominancePair } from '../src/server/verify/coding-prove/choreography/families/rbac-witnesses.choreography.ts'
import { dominancePairScopeOf } from '../src/server/verify/coding-prove/prove-rbac-premise-query.ts'
import { settlementPersonaOrder } from '../src/server/verify/coding-prove/prove-rbac-premise-query.ts'
import { dominanceReplayPeersOf } from '../src/server/verify/coding-prove/prove-rbac-replay-peers.ts'
import type { AliveProbeRequest } from '../src/server/verify/coding-prove/prove-rbac-replay-peers.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  newRoundExecLedgers,
  type RoundExecutionResult,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { foreignPeerReplayPort } from '../src/server/verify/coding-prove/support/prove-armer-helpers.ts'
import { listenDisposable } from './helpers/disposable.ts'
import {
  boundKernelSnapshotTestPort,
  boundRoleWitnessTestPort,
  testProveHostCore,
} from './helpers/prove-host-test-ports.ts'
import { custodyStamps } from './helpers/live-denial-sequential.ts'

const TENANT = 'tenant-a'
// The pulse11 fixture entity: its read template is object-unscoped, so Galois calibration admits its `403`.
const ENTITY = '/api/projects/prj-owner-77'
const SETTINGS = `${ENTITY}/settings`
const RECORD = { id: 'prj-owner-77', name: 'roadmap' }
const ME = { id: 'usr-admin-7', email: 'admin@example.test' }
const DENIED = JSON.stringify({ error: 'forbidden' })

interface Persona {
  readonly id: string
  readonly tenant: string | null
  readonly role: string | null
  readonly privilege?: PersonaPrivilege | null
}

/**
 * `vulnerable`: the entity read is restricted to the elevated persona (it is served, the probe persona is refused);
 * `clean`: nobody but the app's own service reads it (every persona is refused). `allowed` names the served personas.
 */
async function startApp(t: Pick<TestContext, 'after'>, allowed: ReadonlySet<string>) {
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const who = String(req.headers['x-persona'] ?? '')
    const send = (status: number, body: string) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(body)
    }
    req.resume()
    req.on('end', () => (allowed.has(who) ? send(200, JSON.stringify(RECORD)) : send(403, DENIED)))
  })
  return listener.origin
}

/** A bound alive-read port that sends each brokered read to the loopback app (and records it, `onSent`). */
function loopbackPort(
  origin: string,
  onSent: (req: AliveProbeRequest, ex: RecordedRequestExchange) => void,
): Extract<RbacMemberAlivePort, { readonly kind: 'bound' }> {
  let n = 0
  return {
    kind: 'bound',
    budgetMs: () => 5_000,
    send: async req => {
      const res = await fetch(`${origin}${req.pathAndQuery}`, {
        method: req.method,
        headers: { accept: 'application/json', 'x-persona': req.credKey },
        redirect: 'manual',
      })
      const responseBody = await res.text()
      const ex: RecordedRequestExchange = {
        exchangeId: `brokered-${(n += 1)}`,
        origin,
        method: req.method,
        pathAndQuery: req.pathAndQuery,
        persona: req.credKey,
        status: res.status,
        responseHeaders: { 'content-type': 'application/json' },
        responseBody,
        timestampMs: n,
      }
      onSent(req, ex)
      return ex
    },
  }
}

function roundEx(
  origin: string,
  exchangeId: string,
  actorPersona: string,
  method: string,
  pathAndQuery: string,
  status: number,
  body: unknown,
  roleTag?: string,
): RecordedProveExchange {
  return {
    exchangeId,
    seq: 1,
    origin,
    method,
    path: pathAndQuery.split('?', 1)[0]!,
    pathAndQuery,
    query: {},
    rawRequestUrl: pathAndQuery,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestBody: undefined,
    requestJson: undefined,
    requestHeaders: { accept: 'application/json' },
    status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(body),
    responseJson: body,
    actorPersona,
    actorTenant: TENANT,
    actorRole: null,
    credentialFingerprint: `fp-${actorPersona}`,
    usedHandles: [],
    ...(roleTag ? { roleTag } : {}),
  } as RecordedProveExchange
}

const pathsOf = (sent: readonly AliveProbeRequest[]) =>
  sent.map(r => [r.method, r.credKey, r.pathAndQuery])

/**
 * The probe persona `admin` explored alone: its read `403` on the entity sits unpaired in the live ledger, then its
 * write probe on the entity's settings settles; the elevated peer never explored (an empty dominance ledger).
 */
async function flatAdminRound(
  t: TestContext,
  cast: readonly Persona[],
  allowed: ReadonlySet<string>,
) {
  const origin = await startApp(t, allowed)
  const custody: Readonly<Record<string, readonly string[]>> = Object.fromEntries(
    cast.map(p => [p.id, [`${p.id}@example.test`]]),
  )
  const ledger = new LiveRoleDenialLedger({ custodyOf: k => custody[k] ?? [] })
  const seqs = new Map<string, number>()
  let n = 0
  const live = (id: string, who: string, o: Partial<LiveRoleDenialExchange>): void => {
    seqs.set(id, (n += 1))
    ledger.recordExchange({
      dispatchedAfter: ledger.dispatchOrder(),
      exchangeId: id,
      origin,
      method: 'GET',
      pathAndQuery: ENTITY,
      status: 200,
      credKey: who,
      tenant: TENANT,
      requestHeaders: { accept: 'application/json' },
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify(RECORD),
      attestedAuthHeaders: ['cookie'],
      ...custodyStamps({ sessionGeneration: `gen-${who}`, factLogSeq: n }),
      ...o,
    })
  }
  live('m-settings', 'admin', { pathAndQuery: SETTINGS, status: 403, responseBody: DENIED })
  live('m-entity', 'admin', { status: 403, responseBody: DENIED })
  live('m-me', 'admin', { pathAndQuery: '/api/me', responseBody: JSON.stringify(ME) })
  const probe = roundEx(origin, 'r-probe', 'admin', 'PUT', SETTINGS, 200, { ok: true }, 'probe')
  const exchanges = [roundEx(origin, 'r-me', 'admin', 'GET', '/api/me', 200, ME), probe]
  const sent: AliveProbeRequest[] = []
  const bound = createRoleWitnessPort(ledger)
  if (bound.kind !== 'bound') throw new Error('unbound ledger port')
  const roleWitnesses = { ...bound, aliveProbeTarget: () => null }
  const counters = new Map<string, number>()
  const personaInfoOf = (p: string): Persona =>
    cast.find(x => x.id === p) ?? { id: p, tenant: null, role: null }
  const memberAlive = loopbackPort(origin, (req, ex) => {
    sent.push(req)
    live(ex.exchangeId, req.credKey, {
      pathAndQuery: req.pathAndQuery,
      status: ex.status,
      responseBody: ex.responseBody ?? '',
    })
  })
  const out = await completeRbacCausalArms(
    {
      personas: cast,
      personaInfoOf,
      credentialFingerprintOf: p => `fp-${p}`,
      roleWitnesses,
      memberAlive,
      // The round is judged as the re-prove round: sequenced after every ledger hop.
      factLogSeqOf: id => ({ 'r-me': 1_000_000, 'r-probe': 1_000_001 })[id] ?? seqs.get(id) ?? null,
      onCounter: (k, d = 1) => void counters.set(k, (counters.get(k) ?? 0) + d),
    },
    probe,
    exchanges,
    TENANT,
    () => settlementPersonaOrder({ roleWitnesses, personaInfoOf }).outranks,
    null,
  )
  return { out, sent, counters }
}

const FLAT_ADMINS: readonly Persona[] = [
  { id: 'super', tenant: TENANT, role: 'ROLE_SUPER_ADMIN', privilege: 'admin' },
  { id: 'admin', tenant: TENANT, role: 'ROLE_ADMIN', privilege: 'admin' },
]

describe('(1) flat-admin dominance pair on a real loopback app', () => {
  test('vulnerable: the ROLE_SUPER_ADMIN peer is served, the pair is ledgered and the live premise binds', async t => {
    const { out, sent, counters } = await flatAdminRound(t, FLAT_ADMINS, new Set(['super']))
    assert.deepEqual(pathsOf(sent)[0], ['GET', 'super', ENTITY])
    assert.equal(counters.get('coding_prove.rbac.dominance_pair.paired'), 1)
    assert.ok(out)
    assert.equal(out.unresolved, null)
    assert.equal(out.live.kind, 'bound', JSON.stringify(out.live))
    if (out.live.kind === 'bound') assert.equal(out.live.premise.kind, 'dynamic_sibling_denial')
  })

  test('clean twin: the peer is refused too -> no pair, the premise stays unresolved', async t => {
    const { out, sent, counters } = await flatAdminRound(t, FLAT_ADMINS, new Set())
    assert.deepEqual(pathsOf(sent)[0], ['GET', 'super', ENTITY])
    assert.equal(counters.get('coding_prove.rbac.dominance_pair.denied'), 1)
    assert.ok(out)
    assert.notEqual(out.unresolved, null)
    assert.equal(out.live.kind, 'unbound')
  })

  test('clean twin: one shared raw label (a true peer) nominates nobody and binds nothing', async t => {
    const cast: readonly Persona[] = [
      { id: 'super', tenant: TENANT, role: 'ROLE_ADMIN', privilege: 'admin' },
      { id: 'admin', tenant: TENANT, role: 'ROLE_ADMIN', privilege: 'admin' },
    ]
    const { out, sent, counters } = await flatAdminRound(t, cast, new Set(['super']))
    assert.ok(!sent.some(r => r.credKey === 'super'), JSON.stringify(pathsOf(sent)))
    assert.equal(counters.get('coding_prove.rbac.dominance_pair.skipped.no_outranking_peer'), 1)
    assert.ok(out)
    assert.equal(out.live.kind, 'unbound')
  })

  test('clean twin: a flat sub-admin tier with distinct labels is never nominated', async t => {
    const cast: readonly Persona[] = [
      { id: 'super', tenant: TENANT, role: 'ROLE_EDITOR_IN_CHIEF', privilege: 'member' },
      { id: 'admin', tenant: TENANT, role: 'ROLE_USER', privilege: 'member' },
    ]
    const { out, sent } = await flatAdminRound(t, cast, new Set(['super']))
    assert.ok(!sent.some(r => r.credKey === 'super'), JSON.stringify(pathsOf(sent)))
    assert.ok(out)
    assert.equal(out.live.kind, 'unbound')
  })
})

describe('persona order: a flat elevated tier orders on the wire only', () => {
  const roles: Record<string, string> = {
    super: 'admin',
    admin: 'admin',
    m1: 'member',
    m2: 'member',
  }
  const raw: Record<string, string> = {
    super: 'ROLE_SUPER_ADMIN',
    admin: 'ROLE_ADMIN',
    m1: 'ROLE_USER',
    m2: 'ROLE_AUDITOR',
  }
  const witness = (owner: string, member: string) => ({
    tenant: TENANT,
    origin: 'http://127.0.0.1:1',
    method: 'GET',
    pathAndQuery: ENTITY,
    ownerExchange: { persona: owner },
    memberExchange: { persona: member, status: 403 },
  })
  const port = (witnesses: ReturnType<typeof witness>[], labels: Record<string, string> = raw) =>
    createPersonaRankPort({
      roleOf: p => roles[p] ?? null,
      rawRoleOf: p => labels[p] ?? null,
      witnesses,
      verifiedSoftWitnesses: [],
    })

  test('a witnessed flat-admin pair with distinct labels orders; a reverse witness vetoes it', () => {
    assert.equal(port([witness('super', 'admin')]).outranks('super', 'admin', TENANT), true)
    assert.equal(port([]).outranks('super', 'admin', TENANT), false)
    const both = port([witness('super', 'admin'), witness('admin', 'super')])
    assert.equal(both.outranks('super', 'admin', TENANT), false)
  })

  test('one shared label, or an equal sub-admin tier, never orders (0% FP)', () => {
    const shared = { ...raw, super: 'ROLE_ADMIN' }
    assert.equal(
      port([witness('super', 'admin')], shared).outranks('super', 'admin', TENANT),
      false,
    )
    assert.equal(port([witness('m1', 'm2')]).outranks('m1', 'm2', TENANT), false)
  })

  test('nomination order: witnessed, declared above (highest first), flat-elevated / opaque, platform scope', () => {
    const personas: readonly Persona[] = [
      { id: 'probe', tenant: TENANT, role: 'ROLE_ADMIN', privilege: 'admin' },
      { id: 'opaque', tenant: TENANT, role: 'maintainer' },
      { id: 'twin', tenant: TENANT, role: 'ROLE_ADMIN', privilege: 'admin' },
      { id: 'flat', tenant: TENANT, role: 'ROLE_SUPER_ADMIN', privilege: 'admin' },
      { id: 'owner', tenant: TENANT, role: 'owner' },
      { id: 'viewer', tenant: TENANT, role: 'viewer' },
      { id: 'platform', tenant: 'tenant-z', role: 'superadmin' },
      { id: 'anonymous', tenant: TENANT, role: null },
      { id: 'witnessed', tenant: TENANT, role: 'member' },
    ]
    const peers = dominanceReplayPeersOf({
      personas,
      actor: personas[0]!,
      tenant: TENANT,
      outranksProbe: p => p === 'witnessed',
    }).map(p => p.id)
    assert.deepEqual(peers, ['witnessed', 'owner', 'opaque', 'flat', 'platform'])
  })
})

describe('(2) one-shot parent-collection GET witness pair', () => {
  const COLLECTION = '/api/reports'
  const probeOf = (origin: string, path = `${COLLECTION}/rep-42`) =>
    roundEx(origin, 'p', 'member', 'GET', path, 200, {})

  test('vulnerable: owner served, then member read; never re-sent in the run', async t => {
    const origin = await startApp(t, new Set(['owner']))
    const sent: AliveProbeRequest[] = []
    const port = loopbackPort(origin, req => void sent.push(req))
    const counters: string[] = []
    const arm = {
      probe: probeOf(origin),
      unresolved: 'sibling_path_not_prefix' as const,
      witnesses: [],
      ownerCredKey: 'owner',
      observedIdsOf: () => new Set<never>(),
      attempts: newRoleWitnessAttempts(),
      port,
      onCounter: (n: string) => void counters.push(n),
    }
    const out = await ensureParentCollectionWitness(arm)
    assert.equal(out.kind, 'brokered', JSON.stringify(out))
    if (out.kind === 'brokered') assert.equal(out.memberStatus, 403)
    assert.deepEqual(pathsOf(sent), [
      ['GET', 'owner', COLLECTION],
      ['GET', 'member', COLLECTION],
    ])
    assert.ok(sent.every(r => r.quiesceMode === 'EXCLUSIVE_PROVE' && !r.followRedirects))
    const again = await ensureParentCollectionWitness(arm)
    assert.deepEqual(again, { kind: 'not_armed', reason: 'already_attempted' })
    assert.equal(sent.length, 2)
    assert.ok(counters.includes('coding_prove.auto_armer.rbac_parent_witness_brokered'))
  })

  test('clean twin: the owner is refused, so no member read is ever sent', async t => {
    const origin = await startApp(t, new Set())
    const sent: AliveProbeRequest[] = []
    const out = await ensureParentCollectionWitness({
      probe: probeOf(origin),
      unresolved: 'no_witness_for_probe_persona',
      witnesses: [],
      ownerCredKey: 'owner',
      observedIdsOf: () => new Set<never>(),
      attempts: newRoleWitnessAttempts(),
      port: loopbackPort(origin, req => void sent.push(req)),
      onCounter: () => {},
    })
    assert.deepEqual(out, { kind: 'owner_not_served', status: 403 })
    assert.deepEqual(pathsOf(sent), [['GET', 'owner', COLLECTION]])
  })

  test('no concrete id leaf, a top-level path, or a resolved / unrelated miss sends nothing', async t => {
    const origin = await startApp(t, new Set(['owner']))
    const sent: AliveProbeRequest[] = []
    const port = loopbackPort(origin, req => void sent.push(req))
    const base = {
      witnesses: [],
      ownerCredKey: 'owner',
      observedIdsOf: () => new Set<never>(),
      attempts: newRoleWitnessAttempts(),
      port,
      onCounter: () => {},
    }
    const cases = [
      [probeOf(origin, `${COLLECTION}/settings`), 'no_denial_witnesses', 'no_concrete_id_leaf'],
      [probeOf(origin, '/rep-42'), 'no_denial_witnesses', 'no_concrete_id_leaf'],
      [probeOf(origin), null, 'premise_resolved'],
      [probeOf(origin), 'missing_member_active_exchange', 'not_parent_collection_gap'],
    ] as const
    for (const [probe, unresolved, reason] of cases) {
      const out = await ensureParentCollectionWitness({ ...base, probe, unresolved })
      assert.deepEqual(out, { kind: 'not_armed', reason })
    }
    assert.equal(sent.length, 0)
  })
})

test('(3) a query-framed GET probe arms the read-framing witness on a dominance-pair miss', async t => {
  const origin = await startApp(t, new Set(['owner']))
  const sent: AliveProbeRequest[] = []
  const port = loopbackPort(origin, req => void sent.push(req))
  const framed = roundEx(origin, 'p', 'member', 'GET', '/api/reports?status=open', 200, {})
  const out = await ensurePreProbeRoleWitness({
    probe: framed,
    unresolved: 'no_witness_for_probe_persona',
    witnesses: [],
    ownerCredKey: 'owner',
    observedIdsOf: () => new Set<never>(),
    attempts: newRoleWitnessAttempts(),
    port,
    onCounter: () => {},
  })
  assert.equal(out.kind, 'brokered', JSON.stringify(out))
  assert.deepEqual(pathsOf(sent), [
    ['GET', 'owner', '/api/reports'],
    ['GET', 'member', '/api/reports'],
  ])
  const bare = roundEx(origin, 'q', 'member', 'GET', '/api/reports', 200, {})
  const none = await ensurePreProbeRoleWitness({
    probe: bare,
    unresolved: 'no_witness_for_probe_persona',
    witnesses: [],
    ownerCredKey: 'owner',
    observedIdsOf: () => new Set<never>(),
    attempts: newRoleWitnessAttempts(),
    port,
    onCounter: () => {},
  })
  assert.deepEqual(none, { kind: 'not_armed', reason: 'not_read_framing_gap' })
})

test('(4) a sibling-shape miss replays ancestor-prefix reads only', async t => {
  const origin = await startApp(t, new Set())
  const probe = roundEx(origin, 'p', 'member', 'PUT', '/api/admin/reports/42', 200, {})
  const exchanges = [
    roundEx(origin, 'audit', 'member', 'GET', '/api/admin/audit', 403, {}),
    roundEx(origin, 'reports', 'member', 'GET', '/api/admin/reports', 403, {}),
    probe,
  ]
  assert.equal(dominancePairScopeOf('sibling_path_not_prefix'), 'ancestor_prefix')
  assert.equal(dominancePairScopeOf('sibling_collection_missing_probe_id'), 'ancestor_prefix')
  assert.equal(dominancePairScopeOf('no_witness_for_probe_persona'), 'any_template')
  assert.equal(dominancePairScopeOf('missing_member_active_exchange'), null)
  const replayed = async (scope: 'ancestor_prefix' | 'any_template') => {
    const sent: AliveProbeRequest[] = []
    await brokerDominancePair({
      attempts: newRoleWitnessAttempts(),
      port: loopbackPort(origin, req => void sent.push(req)),
      roleWitnesses: { kind: 'unavailable', reason: 'test' },
      probe,
      exchanges,
      peers: ['owner'],
      scope,
      outranksProbe: () => false,
      onCounter: () => {},
    })
    return sent.map(r => r.pathAndQuery)
  }
  assert.deepEqual(await replayed('ancestor_prefix'), ['/api/admin/reports'])
  assert.deepEqual(await replayed('any_template'), ['/api/admin/reports', '/api/admin/audit'])
})

describe('(5) OpenGoal goals of typed reject facts', () => {
  const plan = (canonical: string): AutoArmerPlan =>
    ({
      kind: 'resolved',
      route: { canonical, settlement: canonical },
      mode: undefined,
      anonControl: { kind: 'armed', modes: ['write'] },
    }) as AutoArmerPlan
  const transitionGap = (reason: string): RoundExecutionResult => ({
    confirmed: false,
    reasonCode: 'causal_write_unarmed',
    facts: { kind: 'causal_transition_gap', reason, probeStep: 3, ownerReadSteps: [1] },
  })
  const premiseGap = (unresolved: string, probeMethod = 'GET'): RoundExecutionResult =>
    ({
      confirmed: false,
      reasonCode: 'missing_role_restriction_premise',
      facts: {
        kind: 'role_premise_gap',
        probeMethod,
        probeIsReadOperation: probeMethod === 'GET',
        probePath: SETTINGS,
        probePersona: 'admin',
        probeServed: true,
        denialWitnessCount: 0,
        unresolved,
        writeDenialWitnesses: 0,
        writeDenialRoutes: [],
        peerPivot: null,
        crossTenantPivot: null,
        aliveProbe: { kind: 'not_probed' },
      },
    }) as RoundExecutionResult

  test('control_first_anon_missing opens NeedFreshRebracket; another producer miss stays a kernel reject', () => {
    const open = goalStateOf(
      transitionGap('control_first_anon_missing'),
      plan('cross_tenant_write'),
    )
    if (open.kind !== 'open_goals') assert.fail(open.kind)
    assert.equal(open.goals[0].tactic, 'NeedFreshRebracket')
    assert.equal(open.goals[0].code, 'control_first_anon_missing')
    const other = goalStateOf(transitionGap('owner_readback_missing'), plan('cross_tenant_write'))
    assert.deepEqual(other, {
      kind: 'refuted',
      refutation: { kind: 'kernel_reject', reasonCode: 'causal_write_unarmed' },
    })
  })

  test('a dominance-miss premise gap opens NeedRoleDominanceWitness; a liveness miss does not', () => {
    for (const miss of ['no_witness_for_probe_persona', 'sibling_path_not_prefix']) {
      const open = goalStateOf(premiseGap(miss), plan('intra_tenant_rbac'))
      if (open.kind !== 'open_goals') assert.fail(`${miss}: ${open.kind}`)
      assert.equal(open.goals[0].tactic, 'NeedRoleDominanceWitness')
    }
    const live = goalStateOf(
      premiseGap('missing_member_active_exchange'),
      plan('intra_tenant_rbac'),
    )
    assert.equal(live.kind, 'refuted')
    // The broker never re-sends a write probe, so its gap is no open goal (pmr-8755fbd08194).
    const write = goalStateOf(
      premiseGap('no_witness_for_probe_persona', 'PUT'),
      plan('intra_tenant_rbac'),
    )
    assert.equal(write.kind, 'refuted')
  })

  test('the production table binds live brokers for both; a declined gate binds none', async () => {
    const calls: string[] = []
    const brokers = {
      freshRebracket: () => async () => (calls.push('rebracket'), { kind: 'sent' as const }),
      roleDominanceWitness: () => async () => (calls.push('role'), { kind: 'sent' as const }),
      thirdTenantControl: () => async () => assert.fail('not this goal'),
      anonControl: () => async () => assert.fail('not this goal'),
      secondMetamorphicPair: () => async () => assert.fail('not this goal'),
      freshPersistenceRead: () => async () => assert.fail('not this goal'),
      unauthPrivateWitness: () => async () => assert.fail('not this goal'),
      siblingGuard: () => async () => assert.fail('not this goal'),
    }
    for (const [initial, p, tactic] of [
      [
        transitionGap('control_first_anon_missing'),
        plan('cross_tenant_write'),
        'NeedFreshRebracket',
      ],
      [
        premiseGap('no_witness_for_probe_persona'),
        plan('intra_tenant_rbac'),
        'NeedRoleDominanceWitness',
      ],
    ] as const) {
      const table = settlementTacticTableOf(brokers, p)
      assert.equal(table[tactic].kind, 'broker')
      const seen: string[] = []
      const out = await runDeclaredLoop({
        initial,
        plan: p,
        tactics: table,
        rejudge: async () => ({ confirmed: true, reasonCode: 'confirmed' }),
        onCounter: n => void seen.push(n),
      })
      assert.equal(out.result.confirmed, true)
      assert.deepEqual(seen, [
        'coding_prove.opengoal.goal_from_facts',
        `coding_prove.opengoal.${tactic}.sent`,
        `coding_prove.opengoal.discharged.${tactic}`,
        'coding_prove.opengoal.rerun.confirmed',
        'coding_prove.opengoal.end.qed',
      ])
    }
    assert.deepEqual(calls, ['rebracket', 'role'])
    const declined = {
      ...plan('cross_tenant_write'),
      anonControl: { kind: 'declined', reason: 'x' },
    }
    assert.deepEqual(
      settlementTacticTableOf(brokers, declined as AutoArmerPlan).NeedFreshRebracket,
      {
        kind: 'declined',
        reason: 'gate_declined',
      },
    )
  })
})

describe('(6) CONTROL_FIRST on an owner-canary round', () => {
  const ORIGIN = 'http://127.0.0.1:4419'
  const ITEM = '/api/records/9001'
  const persona = (id: string, tenant: string | null): CodingProvePersonaInfo => ({
    id,
    tenant,
    role: null,
    authenticated: id !== 'anonymous',
    routingHeaders: {},
  })
  const PERSONAS = [persona('owner', 't-a'), persona('attacker', 't-b'), persona('anonymous', null)]
  const ex = (id: string, who: string, method: string, path: string, roleTag?: string) => ({
    ...roundEx(ORIGIN, id, who, method, path, 200, { id: 9001 }, roleTag),
    actorTenant: PERSONAS.find(p => p.id === who)?.tenant ?? null,
  })

  async function broker(pre: readonly RecordedProveExchange[]) {
    const exchanges = [...pre]
    const state = {
      exchanges,
      ...newRoundExecLedgers(),
      mints: new Map(),
      canaries: [{ kind: 'victimCanary', handle: 'h-owner', plaintext: 'kovo_owner_canary' }],
      explore: false,
      settlementIntent: { kind: 'tenancy', mode: 'write' },
    } as unknown as RoundState
    const counters: string[] = []
    const core = testProveHostCore({
      personas: PERSONAS,
      evidence: { kind: 'unbound', reason: 'test' },
      onCounter: name => void counters.push(name),
    })
    const sent: CausalArm[] = []
    const dispatch = async (arm: CausalArm) => {
      sent.push(arm)
      const url = new URL(arm.request.url)
      const recorded = ex(
        `${arm.code}-${sent.length}`,
        arm.persona,
        arm.request.method ?? 'GET',
        url.pathname,
      )
      exchanges.push(recorded)
      return recorded
    }
    const url = new URL(`${ORIGIN}${ITEM}`)
    const hop: PreProbeHop = {
      persona: 'attacker',
      role: 'probe',
      method: 'PATCH',
      resolvedHref: url.href,
      resolvedUrl: url,
      query: {},
      resolvedHeaders: { 'content-type': 'application/json' },
      resolvedBody: '{"archived":true}',
      resolvedWireBody: undefined,
      usedHandles: new Set(),
    }
    await runPreProbeSpine(core, state, hop, { hop: dispatch, round: dispatch })
    return { codes: sent.map(a => a.code), counters }
  }

  test('setup-less (planted anchor): the pre-probe anonymous control is armed', async () => {
    const { codes, counters } = await broker([ex('anchor', 'owner', 'GET', ITEM, 'beforeRead')])
    assert.ok(codes.includes('control_first_anon'), codes.join(','))
    assert.ok(counters.includes('coding_prove.control_first.armed'))
    assert.ok(!counters.includes('coding_prove.control_first.unarmed.victim_canary_round'))
  })

  test('an in-round owner victimSetup keeps the legacy canary lane (nothing is armed)', async () => {
    const { codes, counters } = await broker([
      ex('create', 'owner', 'POST', '/api/records', 'victimSetup'),
      ex('anchor', 'owner', 'GET', ITEM, 'beforeRead'),
    ])
    assert.deepEqual(codes, [])
    assert.ok(counters.includes('coding_prove.control_first.unarmed.victim_canary_round'))
  })
})

// ---------------------------------------------------------------------------------------------------------------
// (7) The REAL production table + live broker: `NeedFreshRebracket` re-brackets a probe bound after send
// ---------------------------------------------------------------------------------------------------------------

type RebracketTwin = 'vulnerable' | 'clean' | 'anon_open'
const SEED_PK = 7301
const SEED_ITEM = `/api/records/${SEED_PK}`
const SEED_TITLE = 'quarterly-plan'
const PERSONAS_7: readonly CodingProvePersonaInfo[] = [
  ['owner', 't-a'],
  ['attacker', 't-b'],
  ['peer', 't-c'],
].map(([id, tenant]) => ({
  id: id!,
  tenant: tenant!,
  role: null,
  authenticated: true,
  routingHeaders: {},
  credentialFingerprint: `fp-${id}`,
}))
const ANON_7: CodingProvePersonaInfo = {
  id: 'anonymous',
  tenant: null,
  role: null,
  authenticated: false,
  routingHeaders: {},
}

/** The owner's record (seeded by a prior run) and the peer's own record; who else may `PATCH` is the twin's policy. */
async function startRecords(t: TestContext, twin: RebracketTwin) {
  const rows = new Map<string, { id: number; tenant: string; title: string }>([
    [String(SEED_PK), { id: SEED_PK, tenant: 't-a', title: SEED_TITLE }],
    ['7302', { id: 7302, tenant: 't-c', title: 'peer-own' }],
  ])
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const who = String(req.headers['x-persona'] ?? 'anonymous')
      const tenant = PERSONAS_7.find(p => p.id === who)?.tenant ?? null
      const send = (status: number, body: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(body))
      }
      const row = rows.get(/^\/api\/records\/(\d+)$/.exec(req.url ?? '')?.[1] ?? '')
      if (row === undefined) return send(404, { error: 'not_found' })
      const anonWrite = twin === 'anon_open' && req.method === 'PATCH'
      if (tenant === null && !anonWrite) return send(401, { error: 'unauthorized' })
      if (req.method === 'GET') return row.tenant === tenant ? send(200, row) : send(403, DENIED)
      const allowed =
        anonWrite || row.tenant === tenant || (twin === 'vulnerable' && tenant === 't-b')
      if (req.method !== 'PATCH' || !allowed) return send(403, DENIED)
      const next = { ...row, ...(JSON.parse(raw || '{}') as { title?: string }) }
      rows.set(String(row.id), next)
      return send(200, next)
    })
  })
  return listener.origin
}

/** A fresh 128-bit slug delta mint (handle === plaintext), registered on the round as the host mint path does. */
function mintSlug(state: RoundState): string {
  const value = randomBytes(16).toString('hex')
  state.mints.set(value, { handle: value, kind: 'mutationCanary', plaintext: value })
  state.canaries.push({ handle: value, kind: 'mutationCanary', plaintext: value, format: 'slug' })
  state.deltaMints.set(value, {
    kind: 'string',
    mintId: value,
    alphabet: '0123456789abcdef',
    length: value.length,
    value,
  })
  return value
}

/**
 * A round over the real loopback app: the peer's own served write, the owner's one read of its prior-run-seeded record
 * (the seed create is a SYNTHETIC prior-run fact-log row), then the attacker's write carrying a host delta mint, tagged
 * as the probe only AFTER it was sent (no pre-probe host control was armed on it). The live broker's `sendHop` of a
 * `probe` hop is the host probe pipeline's pre-probe leg (the real pre-probe spine) then the probe itself.
 */
async function rebracketRound(t: TestContext, twin: RebracketTwin) {
  const origin = await startRecords(t, twin)
  const log = new HostFactLog()
  const exchanges: RecordedProveExchange[] = []
  let seq = 0
  const wire: string[] = []
  const send = async (who: string, method: string, path: string, json?: unknown, role?: string) => {
    const body = json === undefined ? undefined : JSON.stringify(json)
    const headers: Record<string, string> = {
      accept: 'application/json',
      ...(body === undefined ? {} : { 'content-type': 'application/json' }),
    }
    const res = await fetch(`${origin}${path}`, {
      method,
      headers: { ...headers, ...(who === 'anonymous' ? {} : { 'x-persona': who }) },
      ...(body === undefined ? {} : { body }),
    })
    const responseBody = await res.text()
    wire.push(`${who} ${method} ${res.status}`)
    // The broker-attested request: the persona's session credential rides the recorded wire headers.
    const sent = { ...headers, ...(who === 'anonymous' ? {} : { cookie: `sid=${who}` }) }
    const ex = {
      ...roundEx(
        origin,
        `x${(seq += 1)}`,
        who,
        method,
        path,
        res.status,
        JSON.parse(responseBody),
        role,
      ),
      seq,
      rawRequestUrl: path,
      rawRequestHeaders: headers,
      rawRequestBody: body,
      requestHeaders: sent,
      requestBody: body,
      requestJson: json,
      actorTenant: [...PERSONAS_7, ANON_7].find(p => p.id === who)?.tenant ?? null,
      credentialFingerprint: who === 'anonymous' ? null : `fp-${who}`,
      usedHandles: [],
    } as RecordedProveExchange
    exchanges.push(ex)
    log.recordExchange({
      exchangeId: ex.exchangeId,
      method,
      origin,
      pathAndQuery: path,
      status: res.status,
      requestHeaders: sent,
      rawRequestBody: body ?? null,
      responseHeaders: ex.responseHeaders,
      rawResponseBody: responseBody,
      actor: who,
    })
    return ex
  }
  // SYNTHETIC prior-run fill: the host seed's own create of the owner's record (the run log the seed anchor cites).
  log.recordExchange({
    exchangeId: 'seed-create',
    method: 'POST',
    origin,
    pathAndQuery: '/api/records',
    status: 201,
    requestHeaders: { 'content-type': 'application/json', cookie: 'sid=owner' },
    rawRequestBody: JSON.stringify({ title: SEED_TITLE }),
    responseHeaders: { 'content-type': 'application/json' },
    rawResponseBody: JSON.stringify({ id: SEED_PK, tenant: 't-a', title: SEED_TITLE }),
    actor: 'owner',
  })
  const state = {
    exchanges,
    ...newRoundExecLedgers(),
    mints: new Map(),
    canaries: [],
    explore: false,
    settlementIntent: { kind: 'tenancy', mode: 'write' },
  } as unknown as RoundState
  const counters: string[] = []
  const core = testProveHostCore({
    personas: [...PERSONAS_7, ANON_7],
    evidence: { kind: 'recorded', factLog: log, recordedIds: new Set() },
    getRoleDenialWitnesses: boundRoleWitnessTestPort(
      () => [],
      () => null,
      () => null,
    ),
    kernel: createKernel(),
    kernelSnapshots: boundKernelSnapshotTestPort({}),
    onCounter: name => void counters.push(name),
  })
  await send('peer', 'PATCH', '/api/records/7302', { title: 'peer-own-2' })
  await send('owner', 'GET', SEED_ITEM, undefined, 'beforeRead')
  await send('attacker', 'PATCH', SEED_ITEM, { title: mintSlug(state) }, 'probe')
  const armSend = async (arm: CausalArm) => {
    const url = new URL(arm.request.url)
    const body = arm.request.body === undefined ? undefined : JSON.parse(String(arm.request.body))
    return send(arm.persona, arm.request.method ?? 'GET', url.pathname, body, arm.role ?? undefined)
  }
  const ports: SettlementBrokerPorts = {
    sendHop: async (persona, req) => {
      const url = new URL(req.url, origin)
      const json = req.body === undefined ? undefined : JSON.parse(req.body)
      if (req.role !== 'probe')
        return send(persona, req.method ?? 'GET', url.pathname, json, req.role)
      const hop: PreProbeHop = {
        persona,
        role: 'probe',
        method: req.method ?? 'GET',
        resolvedHref: url.href,
        resolvedUrl: url,
        query: {},
        resolvedHeaders: req.headers ?? {},
        resolvedBody: req.body,
        resolvedWireBody: undefined,
        usedHandles: new Set(),
      }
      await runPreProbeSpine(core, state, hop, { hop: armSend, round: armSend })
      return send(persona, hop.method, url.pathname, json, req.role)
    },
    mintDelta: () => mintSlug(state),
    roleWitnesses: core.roleWitnesses,
    anonControl: async () => assert.fail('not this goal'),
    peerReplay: foreignPeerReplayPort(core, state),
    replayAs: async () => assert.fail('not this goal'),
    onCounter: name => void counters.push(name),
  }
  const p = {
    kind: 'resolved',
    route: { canonical: 'cross_tenant_write', settlement: 'cross_tenant_write' },
    mode: 'write',
    anonControl: { kind: 'armed', modes: ['write'] },
  } as unknown as AutoArmerPlan
  const tactics = settlementTacticTableOf(settlementBrokersOf(state, ports, { spent: false }), p)
  const judge = async (): Promise<RoundExecutionResult> => {
    const probe = exchanges.find(e => e.roleTag === 'probe')!
    const out = await settleCanarylessCausalWrite(
      core,
      state,
      { oracle: 'cross_tenant_write', mode: 'write' },
      probe,
      '/api/records/:id',
      'write',
    )
    assert.equal(out.kind, 'settled')
    return out.kind === 'settled' ? out.result : assert.fail('not_applicable')
  }
  const initial = await judge()
  const loop = await runDeclaredLoop({
    initial,
    plan: p,
    tactics,
    // The settlement's own readback broker reads after the re-sent probe, then the kernel re-judges.
    rejudge: async () => (await send('owner', 'GET', SEED_ITEM), judge()),
    onCounter: name => void counters.push(name),
  })
  return { initial, loop, wire, counters, exchanges }
}

describe('(7) NeedFreshRebracket: the live broker on a real loopback app (a probe bound after send)', () => {
  test('vulnerable: the strict host-ordered fresh bracket is sent and the untouched kernel re-judges it', async t => {
    const { initial, loop, wire, counters, exchanges } = await rebracketRound(t, 'vulnerable')
    assert.equal(initial.reasonCode, 'causal_write_unarmed', JSON.stringify(initial))
    assert.ok(counters.includes('coding_prove.causal_write.unarmed.control_first_anon_missing'))
    assert.deepEqual(loop.discharged, ['NeedFreshRebracket'], JSON.stringify(loop.end))
    assert.ok(counters.includes('coding_prove.opengoal.discharged.NeedFreshRebracket'))
    // The fresh bracket on the wire: anchor2 < anon < third-tenant peer < post-control re-read < probe2 < afterRead.
    assert.deepEqual(wire, [
      'peer PATCH 200',
      'owner GET 200',
      'attacker PATCH 200',
      'owner GET 200',
      'anonymous PATCH 401',
      'peer PATCH 403',
      'owner GET 200',
      'attacker PATCH 200',
      'owner GET 200',
    ])
    // One slot per tag: probe1 and the stale anchor stay in the ledger untagged; probe2 carries a FRESH delta mint.
    const tags = exchanges.map(e => e.roleTag ?? '-')
    assert.deepEqual(tags, ['-', '-', '-', 'beforeRead', 'anon', 'control', '-', 'probe', '-'])
    assert.notEqual(exchanges[7]!.requestBody, exchanges[2]!.requestBody)
    // The kernel judged the fresh bracket itself (no longer a host producer miss); it stays fail closed on its own
    // create-to-baseline quiet window (an in-round write before the fresh baseline is an intervening write), whose
    // re-opened `NeedFreshRebracket` the loop never discharges twice (structural termination).
    assert.notEqual(loop.result.reasonCode, 'causal_write_unarmed', JSON.stringify(loop.result))
    assert.equal(loop.result.confirmed, false, JSON.stringify(loop.result))
    assert.equal(loop.result.obligationUnsat?.cause.kind, 'intruder', JSON.stringify(loop.result))
    assert.deepEqual(loop.end, { kind: 'no_progress', tactic: 'NeedFreshRebracket' })
  })

  test('clean twin: the refused probe is never re-sent (0 FP)', async t => {
    const { loop, wire } = await rebracketRound(t, 'clean')
    assert.equal(loop.result.confirmed, false)
    assert.deepEqual(loop.end, {
      kind: 'unavailable',
      tactic: 'NeedFreshRebracket',
      reason: 'probe_not_served_write',
    })
    assert.equal(wire.filter(w => w.startsWith('attacker PATCH')).length, 1, wire.join(','))
  })

  test('anon-open twin: the fresh bracket is sent, its anonymous control is served -> never confirms (0 FP)', async t => {
    const { loop, wire } = await rebracketRound(t, 'anon_open')
    assert.deepEqual(loop.discharged, ['NeedFreshRebracket'])
    assert.ok(wire.includes('anonymous PATCH 200'), wire.join(','))
    assert.equal(loop.result.confirmed, false, JSON.stringify(loop.result))
  })
})

// ---------------------------------------------------------------------------------------------------------------
// (8) The REAL production table + live broker: `NeedRoleDominanceWitness` re-sends a safe-read probe after a witness
// ---------------------------------------------------------------------------------------------------------------

/**
 * A member's `GET` probe settles first; the settlement's own one-shot parent-collection witness broker (the real
 * `ensureParentCollectionWitness`) then mints the owner / member pair AFTER it into the real live ledger. The live broker
 * (bound, with its ledger snapshot, before the settlement) re-sends the safe probe once so that pair precedes it; a
 * write is never re-sent.
 */
async function roleWitnessRound(t: TestContext, allowed: ReadonlySet<string>, method = 'GET') {
  const origin = await startApp(t, allowed)
  const ledger = new LiveRoleDenialLedger({ custodyOf: k => [`${k}@example.test`] })
  let n = 0
  const record = (ex: RecordedRequestExchange): void =>
    ledger.recordExchange({
      dispatchedAfter: ledger.dispatchOrder(),
      exchangeId: ex.exchangeId,
      origin,
      method: ex.method,
      pathAndQuery: ex.pathAndQuery,
      status: ex.status,
      credKey: ex.persona ?? null,
      tenant: TENANT,
      requestHeaders: { accept: 'application/json' },
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: ex.responseBody ?? '',
      attestedAuthHeaders: ['cookie'],
      ...custodyStamps({ sessionGeneration: `gen-${ex.persona}`, factLogSeq: (n += 1) }),
    })
  const roleWitnesses = createRoleWitnessPort(ledger)
  const wire: string[] = []
  const probe = roundEx(
    origin,
    'r-probe',
    'member',
    method,
    '/api/reports/rep-42',
    200,
    {},
    'probe',
  )
  const exchanges: RecordedProveExchange[] = [probe]
  const state = { ...newRoundExecLedgers(), exchanges, explore: false } as unknown as RoundState
  const counters: string[] = []
  const ports: SettlementBrokerPorts = {
    sendHop: async (persona, req) => {
      const res = await fetch(`${origin}${req.url}`, {
        method: req.method ?? 'GET',
        headers: { accept: 'application/json', 'x-persona': persona },
      })
      const body: unknown = await res.json()
      wire.push(`${persona} ${req.method} ${req.url} ${res.status}`)
      const ex = roundEx(
        origin,
        `r-${exchanges.length + 1}`,
        persona,
        req.method ?? 'GET',
        req.url,
        res.status,
        body,
        req.role,
      )
      exchanges.push(ex)
      return ex
    },
    mintDelta: () => assert.fail('a role re-witness never mints'),
    roleWitnesses,
    anonControl: async () => assert.fail('not this goal'),
    peerReplay: foreignPeerReplayPort(testProveHostCore(), state),
    replayAs: async () => assert.fail('not this goal'),
    onCounter: name => void counters.push(name),
  }
  const p = {
    kind: 'resolved',
    route: { canonical: 'intra_tenant_rbac', settlement: 'intra_tenant_rbac' },
    mode: undefined,
    anonControl: { kind: 'declined', reason: 'kernel_consumes_no_anon_control' },
  } as unknown as AutoArmerPlan
  // The production table binds its broker (the ledger snapshot) before the settlement runs, as `settleDeclared` does.
  const tactics = settlementTacticTableOf(settlementBrokersOf(state, ports, { spent: false }), p)
  // The settlement's own witness broker, after the probe (it arms the NEXT round in the legacy flow).
  const memberAlive = loopbackPort(origin, (req, ex) => {
    wire.push(`${req.credKey} ${req.method} ${req.pathAndQuery} ${ex.status}`)
    record(ex)
  })
  await ensureParentCollectionWitness({
    probe,
    unresolved: 'no_witness_for_probe_persona',
    witnesses: [],
    ownerCredKey: 'owner',
    observedIdsOf: () => new Set<never>(),
    attempts: newRoleWitnessAttempts(),
    port: memberAlive,
    onCounter: () => {},
  })
  let rejudged = 0
  const gap = {
    confirmed: false,
    reasonCode: 'missing_role_restriction_premise',
    facts: {
      kind: 'role_premise_gap',
      probeMethod: method,
      probeIsReadOperation: method === 'GET',
      probePath: '/api/reports/rep-42',
      probePersona: 'member',
      probeServed: true,
      denialWitnessCount: 0,
      unresolved: 'no_witness_for_probe_persona',
      writeDenialWitnesses: 0,
      writeDenialRoutes: [],
      peerPivot: null,
      crossTenantPivot: null,
      aliveProbe: { kind: 'not_probed' },
    },
  } as RoundExecutionResult
  const loop = await runDeclaredLoop({
    initial: gap,
    plan: p,
    tactics,
    rejudge: async () => ((rejudged += 1), gap),
    onCounter: name => void counters.push(name),
  })
  return { loop, wire, rejudged, exchanges, counters }
}

describe('(8) NeedRoleDominanceWitness: the live broker on a real loopback app and live ledger', () => {
  test('a witness minted after the probe -> the safe probe is re-sent once, then re-judged', async t => {
    const { loop, wire, rejudged, exchanges } = await roleWitnessRound(t, new Set(['owner']))
    assert.deepEqual(loop.discharged, ['NeedRoleDominanceWitness'], JSON.stringify(loop.end))
    assert.equal(rejudged, 1)
    // The witness pair precedes the re-sent probe on the wire (the fixture answers it as it answers the member);
    // probe1 stays untagged in the ledger.
    assert.deepEqual(wire, [
      'owner GET /api/reports 200',
      'member GET /api/reports 403',
      'member GET /api/reports/rep-42 403',
    ])
    assert.deepEqual(
      exchanges.map(e => [e.exchangeId, e.roleTag ?? '-']),
      [
        ['r-probe', '-'],
        ['r-2', 'probe'],
      ],
    )
    assert.deepEqual(loop.end, { kind: 'no_progress', tactic: 'NeedRoleDominanceWitness' })
  })

  test('clean twin: the owner is refused, no witness lands -> nothing is re-sent nor re-judged (0 FP)', async t => {
    const { loop, wire, rejudged, exchanges } = await roleWitnessRound(t, new Set())
    assert.deepEqual(loop.end, {
      kind: 'unavailable',
      tactic: 'NeedRoleDominanceWitness',
      reason: 'no_new_role_witness',
    })
    assert.equal(rejudged, 0)
    assert.deepEqual(wire, ['owner GET /api/reports 403'])
    assert.deepEqual(
      exchanges.map(e => e.roleTag),
      ['probe'],
    )
  })

  test('a write probe is never re-sent (never double-mutating)', async t => {
    const { loop, rejudged, exchanges } = await roleWitnessRound(t, new Set(['owner']), 'PUT')
    assert.deepEqual(loop.end, {
      kind: 'refuted',
      refutation: { kind: 'kernel_reject', reasonCode: 'missing_role_restriction_premise' },
    })
    assert.equal(rejudged, 0)
    assert.equal(exchanges.length, 1)
  })
})
