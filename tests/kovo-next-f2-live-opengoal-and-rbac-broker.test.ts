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
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, test, type TestContext } from 'node:test'
import type { PersonaPrivilege } from '../src/domain/persona.ts'
import { createPersonaRankPort } from '../src/server/core/auth/persona-rank.ts'
import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import { createRoleWitnessPort } from '../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import {
  LiveRoleDenialLedger,
  type LiveRoleDenialExchange,
} from '../src/server/engine/live-role-denial-ledger.ts'
import {
  ensureParentCollectionWitness,
  ensurePreProbeRoleWitness,
} from '../src/server/verify/coding-prove/auto-armer/families/rbac.ts'
import type { AutoArmerPlan } from '../src/server/verify/coding-prove/auto-armer/types.ts'
import {
  goalStateOf,
  runOpenGoalTactics,
  settlementTacticTableOf,
} from '../src/server/verify/coding-prove/opengoal-tactic-engine.ts'
import type { CausalArm } from '../src/server/verify/coding-prove/prove-arm-plan.ts'
import { brokerControlFirstWriteArms } from '../src/server/verify/coding-prove/prove-control-first-arms.ts'
import type {
  CodingProvePersonaInfo,
  ProveHostCore,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { PreProbeHop } from '../src/server/verify/coding-prove/prove-pre-probe-arms.ts'
import { completeRbacCausalArms } from '../src/server/verify/coding-prove/prove-rbac-arm-broker.ts'
import type { RbacMemberAlivePort } from '../src/server/verify/coding-prove/prove-rbac-cutover-wiring.ts'
import {
  brokerDominancePair,
  dominancePairScopeOf,
} from '../src/server/verify/coding-prove/prove-rbac-dominance-pair.ts'
import { settlementPersonaOrder } from '../src/server/verify/coding-prove/prove-rbac-premise-query.ts'
import { dominanceReplayPeersOf } from '../src/server/verify/coding-prove/prove-rbac-replay-peers.ts'
import type { AliveProbeRequest } from '../src/server/verify/coding-prove/prove-rbac-witness-plumbing.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  newRoundExecLedgers,
  type RoundExecutionResult,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { listenDisposable } from './helpers/disposable.ts'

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
      sessionGeneration: `gen-${who}`,
      factLogSeq: n,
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
    const base = { witnesses: [], ownerCredKey: 'owner', port, onCounter: () => {} }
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
      runScope: {},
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
  const premiseGap = (unresolved: string): RoundExecutionResult =>
    ({
      confirmed: false,
      reasonCode: 'missing_role_restriction_premise',
      facts: {
        kind: 'role_premise_gap',
        probeMethod: 'PUT',
        probePath: SETTINGS,
        probePersona: 'admin',
        denialWitnessCount: 0,
        unresolved,
        writeDenialWitnesses: 0,
        writeDenialRoutes: [],
        autoGuardUnresolved: null,
        peerPivot: null,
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
  })

  test('the production table declines both: the verdict stands verbatim and is never re-judged', async () => {
    for (const [initial, p, end] of [
      [
        transitionGap('control_first_anon_missing'),
        plan('cross_tenant_write'),
        'declined.NeedFreshRebracket.no_host_broker',
      ],
      [
        premiseGap('no_witness_for_probe_persona'),
        plan('intra_tenant_rbac'),
        'declined.NeedRoleDominanceWitness.brokered_in_settlement',
      ],
    ] as const) {
      let rejudged = 0
      const seen: string[] = []
      const out = await runOpenGoalTactics({
        initial,
        plan: p,
        tactics: settlementTacticTableOf(p),
        rejudge: async () => {
          rejudged += 1
          return { confirmed: true, reasonCode: 'confirmed' }
        },
        onCounter: n => void seen.push(n),
      })
      assert.equal(out.result, initial)
      assert.equal(rejudged, 0)
      assert.deepEqual(seen, [`coding_prove.opengoal.end.${end}`])
    }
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
    const core = {
      personaMap: new Map(PERSONAS.map(p => [p.id, p])),
      hostPersonaSessions: new Map(),
      attestedCredentials: new Map(),
      evidence: { kind: 'unbound', reason: 'test' },
      onCounter: (name: string) => counters.push(name),
    } as unknown as ProveHostCore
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
    }
    await brokerControlFirstWriteArms(core, state, hop, { round: dispatch, control: dispatch })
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
