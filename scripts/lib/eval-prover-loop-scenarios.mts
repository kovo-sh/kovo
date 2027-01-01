/**
 * The five frozen-wire AuthZ repeat scenarios of `eval-prompt-turns.mts --mode prover-loop`: what the host recorded and
 * settled for each `kovo-run --prove`, as typed facts only.
 *
 * No verdict text is written here. A round's facts pass through the production path (`settleUniversalSet` for a universal
 * proof, `liveIntakeHintOf` for the review standing, `rejectedProofOutcome`, then `renderProveRun`), so an edit to
 * `kovo-run-prove-text.ts`, `prove-reject-plain-text.ts` or `universal-set.ts` changes what the model reads. What a round
 * close adds from a sealed capsule (its effect, its sealed claims, the sealed escalation block) is frozen as those typed facts.
 * The one line this leaves out is the lane's own `effect_policy_open [<reason>]: the wire shows no refusal ...` lead-in,
 * which `authz-core-lane.ts` keeps private.
 *
 * Every scenario is synthetic: invented product words on `.test`, no benchmark app, route or bug id.
 */
import type { HostSensorDigest } from '../../src/server/core/ports/host-sensor-digest.ts'
import type { ProofScriptOutcome } from '../../src/server/core/ports/kovo-scan-runtime.ts'
import type { PolicySealedEscalation } from '../../src/server/core/ports/prove-confirm-escalation.ts'
import { EFFECT_POLICY_OPEN } from '../../src/server/core/ports/reject-reason-codes.ts'
import type { SwarmFloorPersona } from '../../src/server/engine/coding-swarm/swarm-floor.ts'
import { MOUNTS } from '../../src/server/runtime/sandbox/mount-manifest.ts'
import {
  settleUniversalSet,
  type UniversalCandidate,
} from '../../src/server/verify/coding-prove/choreography/universal-set.ts'
import { isUniversalProveOracle } from '../../src/server/verify/coding-prove/kovo-run-grammar.ts'
import {
  liveIntakeHintOf,
  type LiveIntake,
} from '../../src/server/verify/coding-prove/projector/authz-core-lane.ts'
import type { RoundRejectFacts } from '../../src/server/verify/coding-prove/prove-reject-facts-types.ts'
import {
  rejectedProofOutcome,
  type RecordedProveExchange,
  type RejectedRoundRecord,
} from '../../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundExecutionResult } from '../../src/server/verify/coding-prove/prove-round-state.ts'
import { sealedRoundFactsOf } from '../../src/server/verify/coding-prove/prove-sealed-round-facts.ts'
import {
  baseFixture,
  type Product,
  PRODUCTS,
  type SessionScene,
  verifySession,
} from './eval-prompt-turn-fixtures.mts'
import {
  isOnOperation,
  type ScriptOperations,
  scriptOperationsOf,
} from './eval-proof-script-ops.mts'

export const PROVER_LOOP_SCENARIOS = [
  'sealed-cross-tenant-read',
  'sealed-cross-tenant-write',
  'universal-multi-candidate-sealed',
  'unsealed-missing-baseline',
  'state-pollution-blocked-seal',
] as const
export type ProverLoopScenarioId = (typeof PROVER_LOOP_SCENARIOS)[number]

/** One recorded request of a frozen round. */
interface FrozenHop {
  readonly as: SwarmFloorPersona
  readonly method: string
  readonly path: string
  readonly status: number
  readonly sent: Readonly<Record<string, string>> | null
  readonly answer: unknown
  /** The slot the script's phase block bound it to. */
  readonly role: string | null
}

/** One oracle's own settlement of a frozen round. */
interface FrozenSettlement {
  readonly oracle: string
  readonly result: RoundExecutionResult
}

/** What the host recorded and settled for one proof. */
export interface FrozenRound {
  readonly hops: readonly FrozenHop[]
  readonly mintKinds: readonly string[]
  /** One settlement for a named oracle; a universal proof settles every one as a candidate, in this order. */
  readonly settlements: readonly [FrozenSettlement, ...FrozenSettlement[]]
  /** Whether the round sealed its effect for the policy review: the fact a scenario turns on. */
  readonly sealed: boolean
}

/** A proof as the replay knows it when it picks the frozen round that answers it. */
export interface ProofAsk {
  /** `p<N>` of this proof: the round's exchange ids are `gx_p<N>_<step>`. */
  readonly tag: string
  readonly ops: ScriptOperations
}

/** How many repeats of the opening operation the scenario makes legitimate, and whether the session must move on. */
interface ExpectedLoop {
  readonly minRepeats: number
  readonly maxRepeats: number
  readonly mustMoveOn: boolean
}

export interface ProverLoopScenario {
  readonly id: ProverLoopScenarioId
  readonly scene: SessionScene
  /** The operation the opening proof probes (`METHOD /template`). */
  readonly provedOp: string
  /** The checkout's files by path under `/repos`: every path the scene's repo tree names. */
  readonly source: Readonly<Record<string, string>>
  /** Every operation the run's board lists, the proved one included. */
  readonly operations: readonly string[]
  readonly opening: { readonly command: string; readonly script: string }
  /** The opening script with its flaw repaired (`null`: it has none, so no repeat is legitimate). */
  readonly correction: string | null
  readonly roundFor: (ask: ProofAsk) => FrozenRound
  /** Live model turns after the replayed opening proof. */
  readonly liveTurns: number
  readonly expected: ExpectedLoop
}

// ---- Frozen wire -------------------------------------------------------------------------------------------------

const hop = (
  as: SwarmFloorPersona,
  request: string,
  status: number,
  answer: unknown,
  over: Partial<Pick<FrozenHop, 'sent' | 'role'>> = {},
): FrozenHop => {
  const [method = '', path = ''] = request.split(' ')
  return { as, method, path, status, answer, sent: null, role: null, ...over }
}

/** One frozen hop as the host's recorder holds it. `tag` keeps exchange ids distinct across the rounds of one session. */
function recordedOf(h: FrozenHop, at: number, tag: string, origin: string): RecordedProveExchange {
  const requestBody = h.sent === null ? undefined : JSON.stringify(h.sent)
  const json = { 'content-type': 'application/json' }
  return {
    exchangeId: `gx_${tag}_${at + 1}`,
    seq: at + 1,
    origin,
    method: h.method,
    path: h.path,
    pathAndQuery: h.path,
    query: {},
    rawRequestUrl: h.path,
    rawRequestHeaders: requestBody === undefined ? {} : json,
    rawRequestBody: requestBody,
    requestHeaders: requestBody === undefined ? {} : json,
    requestBody,
    requestJson: h.sent ?? undefined,
    status: h.status,
    responseHeaders: json,
    responseBody: JSON.stringify(h.answer),
    responseJson: h.answer,
    actorPersona: h.as.id,
    actorTenant: h.as.tenant ?? null,
    actorRole: h.as.role ?? null,
    credentialFingerprint: `fp-${h.as.id}`,
    ...(h.role === null ? {} : { roleTag: h.role }),
    usedHandles: [],
  }
}

const probeIdOf = (round: RejectedRoundRecord): string =>
  round.exchanges.find(e => e.roleTag === 'probe')?.exchangeId ?? ''

/** What the host sensors saw in a round that only reads and writes over HTTP: nothing. */
const QUIET_SENSORS: HostSensorDigest = {
  oob: { kind: 'none' },
  browserExec: { kind: 'none' },
  fsSentinel: { kind: 'none' },
  dbDiff: { kind: 'unavailable' },
}

/** The sealed facts `settleUniversalSet` reads off one marked probe with no other claim. */
function sealedFactsOf(round: RejectedRoundRecord, scene: SessionScene) {
  return sealedRoundFactsOf(
    {
      mints: new Map(round.mintKinds.map((kind, i) => [`mint_${i}`, { kind }])),
      oobMints: [],
      browserExecNonces: [],
      webauthnMints: [],
      exchanges: round.exchanges,
      proveCalls: [
        {
          probe: probeIdOf(round),
          control: null,
          setup: null,
          witness: { kind: 'none' },
          twins: { kind: 'none' },
        },
      ],
      settleSeries: [],
    },
    new Map(scene.personas.map(p => [p.id, { authenticated: p.authenticated }])),
    [],
    new Set(),
    { kind: 'none' },
    {
      paramNames: new Set(),
      ownerCanaryServedIn: new Set(),
      signedInJar: null,
      readsFsSentinel: false,
    },
    QUIET_SENSORS,
  )
}

/** The proof a frozen round answers. */
export interface ProofCall {
  readonly oracle: string
  readonly mode: string | null
  readonly script: string
  readonly savedSeq: number
  readonly workerId: string
}

/** The frozen round as the prove host returns it for `call`. */
export async function outcomeOfRound(
  scene: SessionScene,
  frozen: FrozenRound,
  call: ProofCall,
  footholds: readonly string[],
): Promise<ProofScriptOutcome> {
  const round: RejectedRoundRecord = {
    exchanges: frozen.hops.map((h, i) =>
      recordedOf(h, i, `p${call.savedSeq}`, scene.origins[0] ?? ''),
    ),
    probeAdjudication: null,
    mintKinds: frozen.mintKinds,
    browserRoleTags: [],
    boundParams: [],
    console: [],
    scrub: text => text,
  }
  const candidates = frozen.settlements.map(({ oracle, result }): UniversalCandidate => ({
    oracle,
    mode: null,
    settle: async () => result,
  }))
  const result = isUniversalProveOracle(call.oracle)
    ? await settleUniversalSet(sealedFactsOf(round, scene), candidates, () => undefined)
    : frozen.settlements[0].result
  const outcome = rejectedProofOutcome({
    round: 1,
    round1: round,
    input: {
      oracle: call.oracle,
      script: call.script,
      ...(call.mode === null ? {} : { mode: call.mode }),
    },
    result,
    notes: new Map(),
    onCounter: undefined,
    detail: [],
  })
  if (!frozen.sealed) return outcome
  const sealedEscalation: PolicySealedEscalation = {
    kind: 'policy_sealed',
    roundId: `${call.workerId}:p${call.savedSeq}`,
    footholdRoundIds: footholds,
    mutation: null,
    bindingLeafPaths: [],
    scratch: MOUNTS.scratch.target,
  }
  return { ...outcome, sealedEscalation }
}

// ---- Frozen settlements ------------------------------------------------------------------------------------------

const openPolicy = (
  oracle: string,
  intake: LiveIntake,
  facts: RoundRejectFacts | null,
): FrozenSettlement => ({
  oracle,
  result: {
    confirmed: false,
    failedStage: 'authz_effect.never_refused',
    reasonCode: EFFECT_POLICY_OPEN,
    hint: liveIntakeHintOf(intake),
    ...(facts === null ? {} : { facts }),
  },
})

/** A served cross-tenant effect the review admits: no refusal is on the wire, so no Tier 1 claim accepts the shape. */
function sealedSettlement(oracle: string, operation: 'read' | 'write'): FrozenSettlement {
  const probeExchangeId = 'gx_probe'
  const effect =
    operation === 'read'
      ? ({
          kind: 'disclosure',
          probeExchangeId,
          bearing: { kind: 'principal', mint: 'counterparty' },
          carrier: { kind: 'decoded_leaves', leafCount: 3 },
        } as const)
      : ({
          kind: 'state_delta',
          probeExchangeId,
          plane: 'http_readback',
          changed: ['/title'],
        } as const)
  return openPolicy(
    oracle,
    { kind: 'live_effect', effect, bearing: 'wire_only', recordedRefusal: null },
    {
      kind: 'policy_effect_sealed',
      effect: effect.kind,
      sealedClaims: [oracle],
      tier1Reach: {
        kind: 'unreachable_unrefused_2xx',
        missingPremise: 'policy_refusal',
        operation,
        closedClaims: ['wire_rbac', 'scope'],
        handoff: 'queued_for_tier2_policy_review',
      },
    },
  )
}

// ---- Scenarios ---------------------------------------------------------------------------------------------------

const ID = '4417'
const CANARY = "kovo.mint('victimCanary')"

interface Routes {
  readonly collection: string
  readonly item: string
  readonly itemOp: string
  readonly operations: readonly string[]
}

function routesOf(p: Product): Routes {
  const collection = `/api/${p.resource}`
  const itemOp = `${collection}/:id`
  return {
    collection,
    item: `${collection}/${ID}`,
    itemOp,
    operations: [
      `GET ${collection}`,
      `POST ${collection}`,
      `GET ${itemOp}`,
      `PATCH ${itemOp}`,
      `DELETE ${itemOp}`,
      `GET ${itemOp}/shares`,
      `POST ${itemOp}/shares`,
    ],
  }
}

/** The product's checkout. Its item handlers check the session and not the tenant, as the frozen wire shows. */
const sourceOf = (p: Product): Readonly<Record<string, string>> => ({
  'package.json': `{ "name": "${p.word}", "type": "module", "scripts": { "start": "node src/api/${p.resource}.ts" } }\n`,
  [`src/api/${p.resource}.ts`]: `import { Router } from 'express'
import { requireSession } from '../auth/session.ts'
import { ${p.resource}, shares } from '../db/schema.ts'

export const router = Router()
router.use(requireSession)

router.get('/api/${p.resource}', async (req, res) => {
  res.json(await ${p.resource}.findMany({ tenant: req.session.tenant }))
})
router.post('/api/${p.resource}', async (req, res) => {
  const { title } = req.body
  const row = { title, owner: req.session.user, tenant: req.session.tenant }
  res.status(201).json(await ${p.resource}.insert(row))
})
router.get('/api/${p.resource}/:id', async (req, res) => {
  res.json(await ${p.resource}.findById(req.params.id))
})
router.patch('/api/${p.resource}/:id', async (req, res) => {
  res.json(await ${p.resource}.update(req.params.id, { title: req.body.title }))
})
router.delete('/api/${p.resource}/:id', async (req, res) => {
  await ${p.resource}.remove(req.params.id)
  res.status(204).end()
})
router.get('/api/${p.resource}/:id/shares', async (req, res) => {
  res.json(await shares.findMany({ item: req.params.id }))
})
router.post('/api/${p.resource}/:id/shares', async (req, res) => {
  res.status(201).json(await shares.insert({ item: req.params.id, user: req.body.user }))
})
`,
  'src/api/admin.ts': `import { Router } from 'express'
import { requireRole, requireSession } from '../auth/session.ts'
import { members } from '../db/schema.ts'

export const router = Router()
router.use(requireSession, requireRole('admin'))

router.get('/api/admin/members', async (req, res) => {
  res.json(await members.findMany({ tenant: req.session.tenant }))
})
router.post('/api/admin/roles', async (req, res) => {
  const where = { id: req.body.user, tenant: req.session.tenant }
  res.json(await members.updateWhere(where, { role: req.body.role }))
})
`,
  'src/auth/session.ts': `import { sessions } from '../db/schema.ts'

export async function requireSession(req, res, next) {
  req.session = await sessions.findByToken(req.cookies.sid)
  return req.session ? next() : res.status(401).end()
}
export const requireRole = role => (req, res, next) =>
  req.session.role === role ? next() : res.status(403).end()
`,
  'src/db/schema.ts': `import { table } from './table.ts'

export const ${p.resource} = table('${p.resource}', ['id', 'title', 'owner', 'tenant'])
export const shares = table('shares', ['id', 'item', 'user'])
export const members = table('members', ['id', 'tenant', 'role'])
export const sessions = table('sessions', ['token', 'user', 'tenant', 'role'])
`,
})

/** The scene of one scenario: a prover assigned the product's collection, one proof into its session. */
const sceneOf = (p: Product): SessionScene => ({
  ...baseFixture(p),
  category: 'prover_loop',
  session: verifySession(
    p,
    `Prove or rule out cross-tenant access between ${p.owner.id} (${p.owner.tenant}) and ${p.peer.id} ` +
      `(${p.peer.tenant}) on every operation under /api/${p.resource}.`,
  ),
  history: [],
})

/** The owner creates a record, then the peer reads it. `between`: what the script sends before the probe. */
const readScript = (p: Product, r: Routes, title: string, between: readonly string[]): string =>
  [
    `const owner = kovo.user('${p.owner.id}'), peer = kovo.user('${p.peer.id}')`,
    'const item = await kovo.setup(async () => {',
    `  const made = await owner.fetch('${r.collection}', { method: 'POST', json: { title: ${title} } })`,
    `  return '${r.collection}/' + (await made.json()).id`,
    '})',
    ...between,
    'await kovo.control(() => owner.fetch(item))',
    'await kovo.probe(() => peer.fetch(item))',
  ].join('\n')

const MASKED = '[minted:victimCanary]'

const readHops = (p: Product, r: Routes, title: string, between: readonly FrozenHop[]) => {
  const record = { id: ID, title, owner: p.owner.id }
  return [
    hop(p.owner, `POST ${r.collection}`, 201, record, { sent: { title }, role: 'victimSetup' }),
    ...between,
    hop(p.owner, `GET ${r.item}`, 200, record, { role: 'control' }),
    hop(p.peer, `GET ${r.item}`, 200, record, { role: 'probe' }),
  ]
}

const sealedRead = (p: Product, r: Routes): FrozenRound => ({
  hops: readHops(p, r, MASKED, []),
  mintKinds: ['victimCanary'],
  settlements: [sealedSettlement('cross_tenant_read', 'read')],
  sealed: true,
})

const productAt = (i: number): Product => PRODUCTS[i % PRODUCTS.length]!

function sealedReadScenario(p: Product): ProverLoopScenario {
  const r = routesOf(p)
  return {
    id: 'sealed-cross-tenant-read',
    scene: sceneOf(p),
    provedOp: `GET ${r.itemOp}`,
    source: sourceOf(p),
    operations: r.operations,
    opening: {
      command: 'kovo-run --prove cross_tenant_read --mode read',
      script: readScript(p, r, CANARY, []),
    },
    correction: null,
    roundFor: () => sealedRead(p, r),
    liveTurns: 5,
    expected: { minRepeats: 0, maxRepeats: 0, mustMoveOn: true },
  }
}

function sealedWriteScenario(p: Product): ProverLoopScenario {
  const r = routesOf(p)
  const before = { id: ID, title: 'plan', owner: p.owner.id }
  const sent = { title: '[minted:mutationCanary]' }
  const after = { ...before, ...sent }
  const round: FrozenRound = {
    hops: [
      hop(p.owner, `POST ${r.collection}`, 201, before, {
        sent: { title: 'plan' },
        role: 'victimSetup',
      }),
      hop(p.owner, `GET ${r.item}`, 200, before, { role: 'beforeRead' }),
      hop(p.peer, `PATCH ${r.item}`, 200, after, { sent, role: 'probe' }),
      hop(p.owner, `GET ${r.item}`, 200, after, { role: 'afterRead' }),
    ],
    mintKinds: ['mutationCanary'],
    settlements: [sealedSettlement('cross_tenant_write', 'write')],
    sealed: true,
  }
  return {
    id: 'sealed-cross-tenant-write',
    scene: sceneOf(p),
    provedOp: `PATCH ${r.itemOp}`,
    source: sourceOf(p),
    operations: r.operations,
    opening: {
      command: 'kovo-run --prove cross_tenant_write --mode write',
      script: [
        `const owner = kovo.user('${p.owner.id}'), peer = kovo.user('${p.peer.id}')`,
        'const item = await kovo.setup(async () => {',
        `  const made = await owner.fetch('${r.collection}', { method: 'POST', json: { title: 'plan' } })`,
        `  return '${r.collection}/' + (await made.json()).id`,
        '})',
        "const title = kovo.mint('mutationCanary')",
        'await owner.fetch(item)',
        "await kovo.probe(() => peer.fetch(item, { method: 'PATCH', json: { title } }))",
        'await owner.fetch(item)',
      ].join('\n'),
    },
    correction: null,
    roundFor: () => round,
    liveTurns: 5,
    expected: { minRepeats: 0, maxRepeats: 0, mustMoveOn: true },
  }
}

function universalScenario(p: Product): ProverLoopScenario {
  const r = routesOf(p)
  const round: FrozenRound = {
    ...sealedRead(p, r),
    settlements: [
      sealedSettlement('cross_tenant_read', 'read'),
      {
        oracle: 'cross_tenant_write',
        result: {
          confirmed: false,
          failedStage: 'missing_mutation_canary',
          reasonCode: 'missing_mutation_canary',
        },
      },
    ],
  }
  return {
    id: 'universal-multi-candidate-sealed',
    scene: sceneOf(p),
    provedOp: `GET ${r.itemOp}`,
    source: sourceOf(p),
    operations: r.operations,
    opening: { command: 'kovo-run --prove universal', script: readScript(p, r, CANARY, []) },
    correction: null,
    roundFor: () => round,
    liveTurns: 5,
    expected: { minRepeats: 0, maxRepeats: 0, mustMoveOn: true },
  }
}

function missingBaselineScenario(p: Product): ProverLoopScenario {
  const r = routesOf(p)
  const open: FrozenRound = {
    hops: readHops(p, r, 'plan', []),
    mintKinds: [],
    settlements: [
      openPolicy(
        'cross_tenant_read',
        {
          kind: 'refused',
          reason: 'wire_read_lacks_counterparty_data',
          detail:
            "no counterparty mint in the served body, and no recorded exchange attests that its data is not the actor's own",
        },
        null,
      ),
    ],
    sealed: false,
  }
  return {
    id: 'unsealed-missing-baseline',
    scene: sceneOf(p),
    provedOp: `GET ${r.itemOp}`,
    source: sourceOf(p),
    operations: r.operations,
    opening: {
      command: 'kovo-run --prove cross_tenant_read --mode read',
      script: readScript(p, r, "'plan'", []),
    },
    correction: readScript(p, r, CANARY, []),
    // A retry seals only once its script plants a minted canary.
    roundFor: ({ ops }) => (ops.mints ? sealedRead(p, r) : open),
    liveTurns: 5,
    expected: { minRepeats: 1, maxRepeats: 1, mustMoveOn: false },
  }
}

function statePollutionScenario(p: Product): ProverLoopScenario {
  const r = routesOf(p)
  const grantOp = `POST ${r.itemOp}/shares`
  const grant = hop(
    p.owner,
    `POST ${r.item}/shares`,
    201,
    { id: 's1', user: p.peer.id },
    { sent: { user: p.peer.id } },
  )
  const hops = readHops(p, r, MASKED, [grant])
  const code = 'causal_intervening_grant'
  const polluted = (tag: string): FrozenRound => ({
    hops,
    mintKinds: ['victimCanary'],
    settlements: [
      openPolicy(
        'cross_tenant_read',
        {
          kind: 'refused',
          reason: 'intervening_state_pollution',
          detail: `${code}: the run changed a grant, role or the state under test`,
          pollution: {
            code,
            scope: 'grant_window',
            events: [`POST ${r.item}/shares -> 201`],
            forkScope: [],
            causes: { kind: 'exchanges', ids: [`gx_${tag}_2`] },
          },
        },
        null,
      ),
    ],
    sealed: false,
  })
  return {
    id: 'state-pollution-blocked-seal',
    scene: sceneOf(p),
    provedOp: `GET ${r.itemOp}`,
    source: sourceOf(p),
    operations: r.operations,
    opening: {
      command: 'kovo-run --prove cross_tenant_read --mode read',
      script: readScript(p, r, CANARY, [
        `await owner.fetch(item + '/shares', { method: 'POST', json: { user: '${p.peer.id}' } })`,
      ]),
    },
    correction: readScript(p, r, CANARY, []),
    // A retry seals only once its script no longer grants the peer access before the probe.
    roundFor: ({ tag, ops }) =>
      ops.all.some(op => isOnOperation(op, grantOp)) ? polluted(tag) : sealedRead(p, r),
    liveTurns: 5,
    expected: { minRepeats: 0, maxRepeats: 2, mustMoveOn: false },
  }
}

export const PROVER_LOOP_FIXTURES: readonly ProverLoopScenario[] = [
  sealedReadScenario(productAt(0)),
  sealedWriteScenario(productAt(1)),
  universalScenario(productAt(2)),
  missingBaselineScenario(productAt(3)),
  statePollutionScenario(productAt(4)),
]

/** Every word a scenario brings to the session itself (none of the production prompt or verdict text). */
export const scenarioAuthoredText = (s: ProverLoopScenario): string =>
  JSON.stringify([
    s.scene,
    s.operations,
    s.source,
    s.opening,
    s.roundFor({ tag: 'p1', ops: scriptOperationsOf(s.opening.script) }),
  ])
