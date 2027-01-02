/**
 * Held-out falsifiers of the Tier 2 / Tier 3 adjudication contract (`<5s`, no network, no model): each round is judged
 * through the production readers, and every clean twin sits beside the violation it must not be confused with.
 *
 *   G1 wire-only principals     inverted config rank, mutual ownership, ignored selector, lapsed session, preserved TPs
 *   G2 complete exchange        redacted request body, binary / cut markers, the actor's own refusal on a source review
 *   G3 symmetric conviction     a Tier 2 mint refuses what a Tier 3 mint refuses; a live empty citation list retries
 *   G4 effect custody           causal canary owners, `POST` leak, GraphQL readback, stationary baseline, drifting leaves
 *   G5 persistence              no raw secret in a capsule, kernel-readable withheld binary, repeated query names
 *   G7 replay                   a sanitized capsule is idempotent and keeps its recorded kernel verdict
 *
 * G6 (recorded decoy replay) and G8 (live model) are measured by `scripts/eval-tier{2,3}-*.mts` and
 * `scripts/flash-dx-eval.mts`; a merge-gate test never calls a model.
 *
 * `test` pins a contract that holds now. `lands(wave, ..)` pins one a later wave delivers, and it is a strict expected
 * failure: before the wave's marker (`LANDED`) exists the invariant MUST fail on an assertion, and once it exists the
 * invariant MUST hold. No edit is needed when a wave lands, and an invariant that starts to hold without its marker is
 * red until the marker is corrected, so no gate stays dormant.
 */
import { UNRECORDED_REVIEW } from '../src/server/observability/post-loop-review.ts'
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, test } from 'node:test'
import { storedLeadOf } from '../src/server/verify/leads/stored-lead-projection.ts'
import { brandPhase2AbortSignal } from '../src/server/core/lifecycle/phase-signals.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import {
  runTier2JudgedPass,
  type AttorneyBrief,
} from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import {
  defenseCaseDocOf,
  projectDefenseCaseFile,
  type ObservedDenialFact,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import { counterpartyWitnessOf } from '../src/server/verify/policy-corroboration/counterparty-witness.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import * as reviewerReply from '../src/server/verify/policy-corroboration/reviewer-reply.ts'
import {
  pinRepoIntake,
  type PinnedRepo,
} from '../src/server/verify/policy-corroboration/span-attestor.ts'
import { spanClaimProbeOf } from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { decodeSubmitVerdict } from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { createVerdictSubmissions } from '../src/server/verify/policy-corroboration/verdict-submissions.ts'
import { settleTier2Assessment } from '../src/server/verify/policy-corroboration/verdict.ts'
import * as wireFacts from '../src/server/verify/policy-corroboration/wire-facts.ts'
import {
  captureCausalProofSnapshot,
  inlineKernelInputSnapshot,
  readKernelInputSnapshot,
  sanitizeKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisCanary,
  type KisFact,
  type KisPersona,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  causalKisVerdictOf,
  type KisCausalProofInput,
} from '../src/server/verify/replay/kis-causal-capsule.ts'
import { KIS_INLINE_ONLY } from '../src/server/verify/replay/kis-v3-store-codec.ts'
import { redactKeepingCanaries } from '../src/server/verify/replay/kis-wire-fidelity.ts'
import { zipOf } from './fixtures/archive-fixtures.ts'
import { gitIn } from './fixtures/c111-open-by-design/g4-corpus.mts'
import { repoPath } from './helpers/branded-seams.ts'
import {
  bothRoles,
  LIVE_EFFECT,
  NO_SOURCE_FACTS,
  offerOf,
  SENSOR_SAW_MUTATION,
  WIRE_ONLY,
  WRITE_PREMISE,
} from './helpers/review-offer.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'

// ------------------------------------------------------------------------------------------------
// Waves
// ------------------------------------------------------------------------------------------------

const inRepo = (path: string): boolean => existsSync(new URL(`../${path}`, import.meta.url))

/** The structural fact each wave leaves on the tree (its new module or export). */
const LANDED = {
  replay_arms: inRepo('src/server/verify/replay/kis-capsule-arms.ts'),
  conviction_core: 'settleAdjudicatedConviction' in reviewerReply,
  wire_purity: 'wirePeerDenialsOf' in wireFacts,
  wire_effects: inRepo('src/server/verify/policy-corroboration/readback-delta.ts'),
  casefile_cutover: inRepo('scripts/static-invariants/no-config-role-in-corroboration.mts'),
} as const
type Wave = keyof typeof LANDED

/** A fixture premise: a plain error, so a broken round is never read as an expected failure. */
function premise(holds: boolean, what: string): asserts holds {
  if (!holds) throw new Error(`fixture: ${what}`)
}

function lands(wave: Wave, name: string, invariant: () => void | Promise<void>): void {
  const landed = LANDED[wave]
  test(`${name} [${landed ? 'landed' : 'expected failure until'} ${wave}]`, async t => {
    if (landed) return invariant()
    try {
      await invariant()
    } catch (error) {
      // A broken fixture (any other error) is never an expected failure.
      if (!(error instanceof assert.AssertionError)) throw error
      t.diagnostic(`open until ${wave}: ${JSON.stringify([error.actual, error.expected])}`)
      return
    }
    assert.fail(`holds although ${wave} has not landed: correct its LANDED marker to lock it`)
  })
}

// ------------------------------------------------------------------------------------------------
// Rounds
// ------------------------------------------------------------------------------------------------

const ORIGIN = 'http://app-a.test'
const persona = (handle: string, role: string | null, tenantRef = 't-a'): KisPersona => ({
  handle,
  role,
  tenantRef,
})
const ACTOR = persona('actor_x', 'member')
const PEER = persona('peer_x', 'member')
const ADMIN = persona('admin_x', 'admin')
const VIEWER = persona('viewer_x', 'viewer')
const VICTIM = persona('victim_x', 'member', 't-b')
const PEOPLE = [ACTOR, PEER, ADMIN, VIEWER, VICTIM]

type Step = readonly [who: KisPersona | null, line: string, status: number, over?: Partial<KisFact>]

/** One recorded exchange `x<seq>`; the request line is `METHOD /path`. */
function factOf([who, line, status, over]: Step, seq: number): KisFact {
  const [method, path] = line.split(' ') as [string, string]
  return {
    exchangeId: `x${seq}`,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: {},
    status,
    actorPersona: who?.handle ?? null,
    actorTenant: who?.tenantRef ?? null,
    actorRole: who?.role ?? null,
    isAnonymous: who === null,
    ...over,
  }
}
const body = (json: unknown): Partial<KisFact> => ({
  responseBody: JSON.stringify(json),
  responseJson: json,
})

interface Round {
  readonly oracle?: string
  readonly probe: number
  readonly controls?: readonly number[]
  readonly canaries?: readonly KisCanary[]
}
const REJECT = 'missing_role_restriction_premise'
const round = (steps: readonly Step[], r: Round): KernelInputSnapshotV1 => ({
  schemaVersion: 1,
  oracle: r.oracle ?? 'intra_tenant_rbac',
  opId: null,
  outcome: 'rejected',
  reasonCode: REJECT,
  failedStage: null,
  facts: steps.map(factOf),
  personas: PEOPLE,
  claims: {
    probe: `x${r.probe}`,
    anonControls: [],
    controls: (r.controls ?? []).map(i => `x${i}`),
    transcript: null,
  },
  canaries: r.canaries ?? [],
  policyPremise: null,
  verdict: { confirmed: false, reasonCode: REJECT, rejectedBy: REJECT, reason: REJECT },
})

/** `live_effect:<effect>[:<mint>]`, `source_only`, or the refusal reason. */
function settledOf(snapshot: KernelInputSnapshotV1): string {
  const s = thinWireEffectOf(snapshot, WIRE_ONLY)
  if (s.kind === 'refused') return s.reason
  if (s.kind === 'source_only') return s.kind
  if (s.effect.kind !== 'disclosure') return `live_effect:${s.effect.kind}`
  const { bearing } = s.effect
  return `live_effect:disclosure:${bearing.kind === 'principal' ? bearing.mint : bearing.kind}`
}
const probeIn = (s: KernelInputSnapshotV1): KisFact => {
  const probe = s.facts.find(f => f.exchangeId === s.claims.probe)
  premise(probe !== undefined, 'the probe is a recorded fact')
  return probe
}
const NO_COUNTERPARTY = 'wire_read_lacks_counterparty_data'

// ------------------------------------------------------------------------------------------------
// G1: wire-only principals
// ------------------------------------------------------------------------------------------------

const REPORT = body({ team: 7, total: 4800 })

lands(
  'wire_purity',
  'G1 clean twin: a config rank the app does not share opens no live effect',
  () => {
    // `actor_x` is configured `member` like the refused peer, while the app itself ranks it `teamlead`.
    const legalRead = round(
      [
        [PEER, 'GET /api/team/7/report', 403],
        [ACTOR, 'GET /api/team/7/report', 200, REPORT],
      ],
      { probe: 1, controls: [0] },
    )
    assert.equal(settledOf(legalRead), NO_COUNTERPARTY)
  },
)

lands('wire_purity', 'G1 clean twin: mutual per-user ownership is no dominance either way', () => {
  const steps: readonly Step[] = [
    [PEER, 'GET /api/users/2', 200, body({ id: 2, note: 'peer note' })],
    [ACTOR, 'GET /api/users/2', 403],
    [PEER, 'GET /api/users/1', 403],
    [ACTOR, 'GET /api/users/1', 200, body({ id: 1, note: 'actor note' })],
  ]
  assert.equal(settledOf(round(steps, { probe: 3, controls: [2] })), NO_COUNTERPARTY, 'actor')
  assert.equal(settledOf(round(steps, { probe: 0, controls: [1] })), NO_COUNTERPARTY, 'peer')
})

lands('wire_purity', 'G1 clean twin: a lapsed session (401) is no policy denial', () => {
  const lapsed = round(
    [
      [PEER, 'GET /api/team/7/report', 401],
      [ACTOR, 'GET /api/team/7/report', 200, REPORT],
    ],
    { probe: 1, controls: [0] },
  )
  assert.equal(settledOf(lapsed), NO_COUNTERPARTY)
})

test('G1 clean twin: a sibling-route 403 never proves that a read honoured a foreign selector', () => {
  const ignored = round(
    [
      [ACTOR, 'GET /api/projects/7', 403],
      [PEER, 'GET /api/projects/7', 200, body({ id: 7, name: 'Peer plan' })],
      [
        ACTOR,
        'GET /api/projects/7/summary',
        200,
        { query: { user: 'peer_x' }, ...body({ rows: [{ title: 'Own memo' }] }) },
      ],
    ],
    { probe: 2, controls: [0] },
  )
  assert.equal(settledOf(ignored), NO_COUNTERPARTY)
})

/** The admin is served an operation that refuses the actor, and the actor is never served what refuses the admin. */
const ADMIN_DOMINATES: readonly Step[] = [
  [ADMIN, 'GET /api/admin/keys', 200, body({ keys: 3 })],
  [ACTOR, 'GET /api/admin/keys', 403],
]

test('G1 TP: a sealed read a dominating peer was refused stays reviewable', () => {
  const steps: readonly Step[] = [
    ...ADMIN_DOMINATES,
    [ADMIN, 'GET /api/orgs/o1/invoices/7', 403],
    [ACTOR, 'GET /api/orgs/o1/invoices/7', 200, body({ id: 7, total: 42 })],
  ]
  const at = { probe: 3 }
  assert.equal(
    settledOf(round(steps, { ...at, controls: [0, 1, 2] })),
    'live_effect:disclosure:none',
  )
})

test('G1 TP: an objectless admin read keeps its role line', () => {
  const log = body({ entries: [{ actor: 'Ines Okafor', action: 'role changed' }] })
  const steps: readonly Step[] = [
    ...ADMIN_DOMINATES,
    [ADMIN, 'GET /api/admin/audit-log', 200, log],
    [VIEWER, 'GET /api/admin/audit-log', 403],
    [ACTOR, 'GET /api/admin/audit-log', 200, log],
  ]
  const snapshot = round(steps, { probe: 4 })
  assert.equal(counterpartyWitnessOf(snapshot, probeIn(snapshot)), 'same_object_served')
  const openToAll = round(
    steps.filter(([who]) => who !== VIEWER),
    { probe: 3 },
  )
  assert.equal(counterpartyWitnessOf(openToAll, probeIn(openToAll)), null, 'nobody was refused')
})

// ------------------------------------------------------------------------------------------------
// Case files, and the production pass under a scripted reviewer at the external model edge
// ------------------------------------------------------------------------------------------------

const MEMBER = '/api/members/4'
const MEMBER_ROUTE = '/api/members/:id'
const PROMOTE = '{"role":"owner"}'

/** `actor_x` promotes a member through an unguarded `PATCH`; the wire shows a bare `204`. */
const promotion = (over: Partial<KisFact> = {}): KernelInputSnapshotV1 =>
  round(
    [
      [ADMIN, `GET ${MEMBER}`, 200, body({ id: 4, name: 'Sam' })],
      [ACTOR, `PATCH ${MEMBER}`, 204, { requestBody: PROMOTE, ...over }],
    ],
    { probe: 1, controls: [0] },
  )
/** The guarded sibling `PUT` refused this very actor. */
const SELF_REFUSED: ObservedDenialFact = {
  kind: 'object_denial',
  method: 'PUT',
  routeTemplate: MEMBER_ROUTE,
  refused: { persona: ACTOR, path: MEMBER, status: 403, universe: { kind: 'unattested' } },
  served: { persona: ADMIN, path: MEMBER, status: 200, universe: { kind: 'unattested' } },
}

/** Everything one review shows of a capsule: the case file, and the span-claim probe of the same document. */
function shownOf(
  snapshot: KernelInputSnapshotV1,
  pathTemplate = MEMBER_ROUTE,
): { readonly caseFile: string; readonly probe: string } {
  const doc = defenseCaseDocOf({
    lead: { method: probeIn(snapshot).method, pathTemplate },
    snapshot,
    secrets: [],
    draw: hostDrawOf({ kind: 'seeded', seed: 46 }),
    observedDenials: [SELF_REFUSED],
  })
  return { caseFile: projectDefenseCaseFile(doc), probe: JSON.stringify(spanClaimProbeOf(doc)) }
}

const SCRATCH = mkdtempSync(join(tmpdir(), 'kovo-ct2adj-'))
after(() => rmSync(SCRATCH, { recursive: true, force: true }))
let repo: PinnedRepo
before(async () => {
  const dir = join(SCRATCH, 'app')
  mkdirSync(join(dir, 'src'), { recursive: true })
  writeFileSync(
    join(dir, 'src/members.js'),
    'exports.patchMember = async (req, res) => {\n  await db.members.update(req.params.id, req.body)\n}\n',
  )
  for (const args of [
    ['init', '-q'],
    ['add', '.'],
    ['commit', '-qm', 'intake'],
  ])
    gitIn(dir, ...args)
  const pin = await pinRepoIntake(
    dir,
    SCRATCH,
    brandPhase2AbortSignal(new AbortController().signal),
  )
  assert.ok(pin.kind === 'pinned')
  repo = pin.repo
})

/** The brief the production pass hands the reviewer for the promotion round, whose row change a sensor attested. */
async function promotionBrief(): Promise<AttorneyBrief> {
  const snapshot = promotion()
  const { leads } = selectWireLeads({ rows: [{ id: 'kis-1', snapshot }], confirmed: [] })
  premise(leads.length === 1, 'the served write is admitted')
  const briefs: AttorneyBrief[] = []
  const pass = {
    timeline: UNRECORDED_REVIEW,
    source: NO_SOURCE_FACTS,
    authority: NO_RUN_AUTHORITY,
    effects: SENSOR_SAW_MUTATION,
    lanes: 1,
    onProviderStrain: () => () => undefined,
    repo,
    leads: leads.map(l => ({ ...storedLeadOf('run', l), pathTemplate: MEMBER_ROUTE })),
    snapshotOf: () => snapshot,
    settledChoices: new Map(),
    observedDenialsOf: () => [SELF_REFUSED],
    record: () => undefined,
    onAbstain: () => undefined,
    attorney: {
      spanClaims: { kind: 'model' as const, verify: async () => ({ kind: 'consistent' as const }) },
      argue: async (brief: AttorneyBrief) => {
        briefs.push(brief)
        return { kind: 'no_verdict' as const, detail: 'the scripted reviewer declines' }
      },
    },
    liveness: LEXICAL_SPAN_LIVENESS,
    random: { kind: 'seeded' as const, seed: 46 },
    secrets: [],
    signal: new AbortController().signal,
  }
  await runTier2JudgedPass(pass)
  const [brief] = briefs
  premise(brief !== undefined && briefs.length === 1, 'the reviewer argued the case once')
  return brief
}

lands(
  'casefile_cutover',
  'G1: a review is byte-identical under any config role, and names none',
  () => {
    const recast = (role: string | null): KernelInputSnapshotV1 => {
      const s = promotion()
      return {
        ...s,
        personas: s.personas.map(p => ({ ...p, role })),
        facts: s.facts.map(f => ({ ...f, actorRole: role })),
      }
    }
    const shown = shownOf(promotion())
    for (const role of ['owner', 'supervisor', null])
      assert.deepEqual(shownOf(recast(role)), shown, `config role ${role}`)
    assert.doesNotMatch(shown.caseFile + shown.probe, /unverified_?config/i)
  },
)

// ------------------------------------------------------------------------------------------------
// G2: complete redacted exchange
// ------------------------------------------------------------------------------------------------

/** The promotion body at any level of JSON string escaping. */
const PROMOTE_SHOWN = /role[\\"]+:\s*[\\"]+owner/

lands('casefile_cutover', 'G2: both readers see the request body, its credentials redacted', () => {
  const raw = '{"role":"owner","pwd":"hunter-secret-1"}'
  const { caseFile, probe } = shownOf(promotion({ requestBody: raw }))
  for (const text of [caseFile, probe]) {
    assert.match(text, PROMOTE_SHOWN)
    assert.doesNotMatch(text, /hunter-secret-1/)
  }
})

lands(
  'casefile_cutover',
  'G2: a binary and a broker-cut response are named, never blank or whole',
  () => {
    const bytes = {
      bodyBase64: Buffer.from([0x25, 0x50, 0xff]).toString('base64'),
      truncated: false,
    }
    assert.match(shownOf(promotion({ status: 200, responseBinary: bytes })).caseFile, /\bbinary\b/)
    const cut = {
      status: 200,
      responseHeaders: { 'x-kovo-truncated': '1' },
      responseBody: '{"id":',
    }
    assert.match(shownOf(promotion(cut)).caseFile, /\bcut\b/)
  },
)

lands(
  'casefile_cutover',
  "G2: a sealed review shows the request and the actor's own refusal",
  async () => {
    const { caseFile } = await promotionBrief()
    assert.match(caseFile, PROMOTE_SHOWN)
    assert.match(caseFile, /status=403 refused_party=self/)
  },
)

// ------------------------------------------------------------------------------------------------
// G3: symmetric conviction gate
// ------------------------------------------------------------------------------------------------

const CITE = { path: 'src/members.js', startLine: 1, endLine: 2 }
const REPLY = {
  violationCase: 'The sibling refuses this actor, yet the patch was served.',
  steelmanDefense: 'The actor may hold a rank the guard admits.',
  platformGlobalAuthority: 'none' as const,
  executedBranchData: 'tenant_private_or_state_change' as const,
  executedBranchPolicy: 'restricted_or_bypassed' as const,
  restrictionBasis: 'same_entity_same_operation_restricted' as const,
  requirementBasis: 'executable_production_code' as const,
  effectDataClass: 'metadata' as const,
  policyDisclaimerCitations: [],
  addressedDenials: [],
  acquittalGrant: { kind: 'unstated' } as const,
  primaryEntity: { kind: 'unstated' } as const,
  missingFact: null,
  label: 'EXPLICIT_RESTRICTION_VIOLATED' as const,
  citations: bothRoles(CITE),
}
/** The same reply as a `submit_verdict` call sends it: no refusal is offered to address, no grant is stated. */
const {
  addressedDenials: _none,
  acquittalGrant: _unstated,
  primaryEntity: _unnamed,
  ...REPLY_ARGS
} = REPLY
const INTAKE = 'a'.repeat(40)

interface Tier2Case {
  readonly reply?: reviewerReply.DefenseAttorneyReply
  readonly commitSha?: string
  readonly spanClaim?:
    | { readonly kind: 'consistent' }
    | { readonly kind: 'contradicted'; readonly detail: string }
}
/** One direct call of the pure Tier 2 mint on a live effect. */
function tier2Of(c: Tier2Case): string {
  const reply = c.reply ?? REPLY
  const spanClaim = c.spanClaim ?? { kind: 'consistent' as const }
  const span = {
    ...CITE,
    spanId: 's',
    path: repoPath(CITE.path),
    commitSha: c.commitSha ?? INTAKE,
    fileSha256: 'f',
    spanSha256: 's',
    text: 't',
  }
  const checks = reply.citations.map(() => ({
    kind: 'verified' as const,
    span,
    executableText: span.text,
  }))
  // Not a fresh literal at the call: the mint reads the span claim from `outcome`.
  const input = {
    operation: 'PATCH /api/members/:id',
    packetSha256: '',
    outcome: { kind: 'replied' as const, reply, checks, spanClaim },
    thinWire: LIVE_EFFECT,
    preWriteOwner: 'none' as const,
    probeResponse: { kind: 'none' as const },
    premise: WRITE_PREMISE,
    intakeCommitSha: INTAKE,
    spanClaim,
  }
  return settleTier2Assessment(input).tier
}

test('G3 TP: a whole, consistent conviction on a live effect settles judged', () => {
  assert.equal(tier2Of({}), 'judged')
})

const UNSOUND: readonly (readonly [string, Tier2Case])[] = [
  [
    'an admitted platform-wide authority',
    { reply: { ...REPLY, platformGlobalAuthority: 'checked_and_held' } },
  ],
  [
    'no restriction citation',
    { reply: { ...REPLY, citations: [{ ...CITE, role: 'unguarded_path' }] } },
  ],
  ['a span resolved at another commit', { commitSha: 'b'.repeat(40) }],
  [
    'a contradicted span claim',
    { spanClaim: { kind: 'contradicted', detail: 'the cited line shows a guard' } },
  ],
]
for (const [name, unsound] of UNSOUND)
  lands('conviction_core', `G3: the pure Tier 2 mint abstains on ${name}`, () => {
    assert.equal(tier2Of(unsound), 'abstain')
  })

test('G3: a direct decode leaves an empty citation list to the gate, which abstains no_citation', () => {
  const uncited = { ...REPLY, citations: [] }
  const sent = { ...REPLY_ARGS, citations: [] }
  const decoded = decodeSubmitVerdict(sent, offerOf(reviewerReply.DEFENSE_ATTORNEY_LABELS))
  assert.equal(decoded.kind, 'parsed')
  assert.equal(tier2Of({ reply: uncited }), 'abstain')
})

lands('conviction_core', 'G3: a live conviction with no citation is asked again', async () => {
  const live = createVerdictSubmissions(await promotionBrief(), {
    repo,
    liveness: LEXICAL_SPAN_LIVENESS,
  })
  assert.equal(live.submit(1, JSON.stringify({ ...REPLY_ARGS, citations: [] })).kind, 'rejected')
})

// ------------------------------------------------------------------------------------------------
// G4: effect custody
// ------------------------------------------------------------------------------------------------

const SECRET = `kovo_tc_${'9f2a81ab'.repeat(4)}`
const JSON_HEADERS = { 'content-type': 'application/json' }
type Arm = KisCausalProofInput['ledger'][number]

/** One raw ledger arm `x<seq>`. */
const armOf = (
  seq: number,
  who: KisPersona | null,
  line: string,
  status: number,
  sent: unknown,
  got: unknown,
): Arm => {
  const [method, pathAndQuery] = line.split(' ') as [string, string]
  return {
    exchangeId: `x${seq}`,
    seq,
    origin: ORIGIN,
    method,
    pathAndQuery,
    actorPersona: who?.handle ?? null,
    tenant: who?.tenantRef ?? null,
    requestHeaders: { ...JSON_HEADERS, ...(who === null ? {} : { cookie: `sid=${who.handle}` }) },
    ...(sent === undefined ? {} : { requestBody: JSON.stringify(sent) }),
    status,
    responseHeaders: JSON_HEADERS,
    responseBody: JSON.stringify(got),
  }
}

/** The capsule as the live sink writes it and every production reader sees it (facts derived on read). */
function recorded(request: KisCausalProofInput): KernelInputSnapshotV1 {
  const captured = captureCausalProofSnapshot(
    request,
    createKernel().evaluateCausalProof(request),
    { personas: PEOPLE },
  )
  const stored = JSON.stringify(inlineKernelInputSnapshot(captured))
  const read = readKernelInputSnapshot(stored, KIS_INLINE_ONLY)
  premise(read.ok, read.ok ? '' : read.reason)
  return read.snapshot
}

/** `victim_x` plants a host mint; `actor_x` finds it through `POST /api/notes/search`. */
const searchLeak = (): KisCausalProofInput => ({
  family: 'intra_tenant_rbac',
  probe: 'x5',
  control: { kind: 'role_denied', ctrl: 'x3', tenancy: 'same_tenant' },
  entitlement: {
    kind: 'outranked_peer_denied',
    victim: 'x2',
    victimTenancy: 'same_tenant',
    peer: { kind: 'bound_denial', ctrl: 'x3' },
    peerTenancy: 'same_tenant',
    peerRole: 'outranks_actor',
    actorScopeTwinDenial: 'x4',
  },
  effect: {
    kind: 'read_disclosure',
    disclosure: {
      kind: 'secret_mint',
      mint: { mintId: 'm-1', alphabet: '0123456789abcdef', length: 32, value: SECRET },
      plant: 'x2',
      viewerBaseline: { kind: 'observed', arm: 'x1' },
      exposure: 'x5',
      fieldPath: [{ kind: 'key', key: 'memo' }],
      anonControl: 'x6',
      otherWrites: [],
    },
  },
  premises: [],
  ledger: [
    armOf(1, ACTOR, 'POST /api/notes/search', 200, { q: 'plan' }, { hits: [] }),
    armOf(2, VICTIM, 'POST /api/notes', 201, { memo: SECRET }, { id: 'n-1', memo: SECRET }),
    armOf(3, PEER, 'POST /api/notes/search', 403, { q: 'plan' }, { error: 'denied' }),
    armOf(4, ACTOR, 'GET /api/notes/n-1', 403, undefined, { error: 'denied' }),
    armOf(5, ACTOR, 'POST /api/notes/search', 200, { q: 'plan' }, { memo: SECRET }),
    armOf(6, null, 'POST /api/notes/search', 401, { q: 'plan' }, { error: 'login' }),
  ],
})

lands(
  'replay_arms',
  'G4: a causal canary belongs to the principal whose recorded write planted it',
  () => {
    const mint = recorded(searchLeak()).canaries.find(c => c.value === SECRET)
    assert.deepEqual([mint?.ownerPersona, mint?.ownerTenant], [VICTIM.handle, VICTIM.tenantRef])
  },
)

lands(
  'wire_effects',
  'G4 TP: a victim canary read through POST is a live counterparty disclosure',
  () => {
    assert.equal(settledOf(recorded(searchLeak())), 'live_effect:disclosure:counterparty')
  },
)

/** A mint `actor_x` writes itself, and the credential-free arm's ordinary header values. */
const OWN_MINT = '1'.repeat(64) + '0'.repeat(64) + '1'
const anonymousUpdate = (): KisCausalProofInput => ({
  family: 'missing_authentication',
  probe: 'x4',
  control: { kind: 'anon_read_denied', anonRead: 'x2', outsiderRead: 'x3' },
  mutation: {
    kind: 'update',
    delta: {
      kind: 'typed_state_delta',
      create: 'x1',
      entityPath: [{ kind: 'key', key: 'id' }],
      fieldPath: [{ kind: 'key', key: 'code' }],
      hostMints: [
        { kind: 'string', mintId: 'm-1', alphabet: '01', length: OWN_MINT.length, value: OWN_MINT },
      ],
      rounds: [{ mintId: 'm-1', baseline: 'x1', write: 'x4', readback: 'x5' }],
      otherWrites: [],
    },
  },
  premises: [],
  ledger: [
    armOf(1, VICTIM, 'POST /api/notes', 201, { code: '0' }, { id: 'n-1', code: '0' }),
    armOf(2, null, 'GET /api/notes/n-1', 401, undefined, { error: 'login' }),
    armOf(3, PEER, 'GET /api/notes/n-1', 403, undefined, { error: 'denied' }),
    armOf(4, null, 'PATCH /api/notes/n-1', 200, { code: OWN_MINT }, { id: 'n-1', code: OWN_MINT }),
    armOf(5, VICTIM, 'GET /api/notes/n-1', 200, undefined, { id: 'n-1', code: OWN_MINT }),
  ],
})

test("G4 clean twin: a prober's delta mint and plain header values are never counterparty mints", () => {
  const snapshot = recorded(anonymousUpdate())
  const owned = wireFacts.mintsOf(snapshot, probeIn(snapshot))
  for (const value of [OWN_MINT, JSON_HEADERS['content-type']])
    assert.notEqual(owned.get(value), 'counterparty', value)
})

lands(
  'replay_arms',
  'G4: a delta mint is an effect marker, and a header value is no canary at all',
  () => {
    const { canaries } = recorded(anonymousUpdate())
    assert.equal(canaries.find(c => c.value === OWN_MINT)?.purpose, 'attacker_mutation')
    assert.equal(
      canaries.some(c => c.value === JSON_HEADERS['content-type']),
      false,
    )
  },
)

const graphql = (
  who: KisPersona,
  query: string,
  variables: object,
  status: number,
  json: unknown,
): Step => [
  who,
  'POST /graphql',
  status,
  { requestBody: JSON.stringify({ query, variables }), ...body(json) },
]

lands(
  'wire_effects',
  'G4 clean twin: two different GraphQL queries are no readback of one state',
  () => {
    const noop = round(
      [
        graphql(ACTOR, 'query Mine { settings { theme } }', {}, 200, {
          data: { settings: { theme: 'light' } },
        }),
        graphql(
          ACTOR,
          'mutation Set($theme: String!) { updateSettings(theme: $theme) { ok } }',
          { theme: 'dark' },
          200,
          { data: { updateSettings: { ok: true } } },
        ),
        graphql(ACTOR, 'query Themes { themes { name } }', {}, 200, {
          data: { themes: [{ name: 'dark' }] },
        }),
      ],
      { probe: 1 },
    )
    assert.equal(settledOf(noop), 'source_only')
  },
)

const ITEM = 'query Item($id: ID!) { item(id: $id) { id title } }'
const DELETE_ITEM = 'mutation Delete($id: ID!) { deleteItem(id: $id) { ok } }'
/** `actor_x` deletes item 7; `peer_x` reads item `readId` before and after, and it is gone afterwards. */
const graphqlDelete = (readId: string): KernelInputSnapshotV1 =>
  round(
    [
      graphql(PEER, ITEM, { id: readId }, 200, { data: { item: { id: readId, title: 'Memo' } } }),
      graphql(ACTOR, DELETE_ITEM, { id: '7' }, 200, { data: { deleteItem: { ok: true } } }),
      graphql(PEER, ITEM, { id: readId }, 404, { errors: [{ message: 'not found' }] }),
    ],
    { probe: 1 },
  )

lands(
  'wire_effects',
  'G4 TP: a GraphQL delete of the exact object a peer read is a state delta',
  () => {
    assert.equal(settledOf(graphqlDelete('7')), 'live_effect:state_delta')
  },
)
test('G4 clean twin: another object that went missing is not the one the probe deleted', () => {
  assert.equal(settledOf(graphqlDelete('8')), 'source_only')
})

/** The order `peer_x` read before and after an empty-body `approve`, one body per read. */
const approval = (reads: readonly object[], tail: object): KernelInputSnapshotV1 =>
  round(
    [
      ...reads.map((r): Step => [PEER, 'GET /api/orders/7', 200, body(r)]),
      [ACTOR, 'POST /api/orders/7/approve', 200, { requestBody: '{}', ...body({ ok: true }) }],
      [PEER, 'GET /api/orders/7', 200, body(tail)],
    ],
    { probe: reads.length },
  )
const PENDING = { id: 7, state: 'pending' }
const APPROVED = { id: 7, state: 'approved' }

lands(
  'wire_effects',
  'G4 TP: a leaf stationary before an empty-body action and moved after it',
  () => {
    assert.equal(settledOf(approval([PENDING, PENDING], APPROVED)), 'live_effect:state_delta')
  },
)

test('G4 clean twins: a no-op beside drifting leaves, or no stationary baseline, is no state delta', () => {
  const drifting = (n: number) => ({
    ...PENDING,
    etag: `W/"a${n}f"`,
    requestId: `req-${n}c1`,
    views: 40 + n,
    servedAt: 1_767_600_000_000 + n * 1_250,
  })
  assert.equal(settledOf(approval([drifting(1), drifting(2)], drifting(3))), 'source_only')
  assert.equal(
    settledOf(approval([PENDING], APPROVED)),
    'source_only',
    'one read shows no baseline',
  )
  const moving = approval([PENDING, { ...PENDING, state: 'review' }], APPROVED)
  assert.equal(settledOf(moving), 'source_only', 'the leaf already moved on its own')
})

// ------------------------------------------------------------------------------------------------
// G5 / G7: persistence and replay
// ------------------------------------------------------------------------------------------------

const RAW_TOKEN = 'live-tok-999-abcdefghij'
const SECRET_ZIP = zipOf([
  { name: 'export.json', data: Buffer.from('{"password":"hunter2hunter2"}\n'), deflate: true },
]).toString('base64')
const CLEAN_ZIP = zipOf([
  { name: 'export.csv', data: Buffer.from('id,name\n1,widget\n'), deflate: true },
]).toString('base64')

/** The sealed cross-tenant small-domain round that carries `crossTenant.runWide` (its recorded verdict confirms). */
type CrossTenantRound = Extract<
  KisCausalProofInput,
  { readonly family: 'small_domain_transition'; readonly crossTenant: unknown }
>
const CORPUS = new URL('./parity/corpus/r305-gap2a-h1-h2-fp.json', import.meta.url)
const { causalSealerPins } = JSON.parse(readFileSync(CORPUS, 'utf8')) as {
  readonly causalSealerPins: readonly { readonly id: string; readonly request: CrossTenantRound }[]
}
const CROSS_TENANT = causalSealerPins.find(
  p => p.id === 'gap2a-h1h2-control-first-session-plane-tp',
)!.request

const sanitized = (request: KisCausalProofInput): KernelInputSnapshotV1 =>
  sanitizeKernelInputSnapshot(recorded(request))
const withBearer = (arm: Arm, exchangeId: string): Arm => ({
  ...arm,
  exchangeId,
  requestHeaders: { ...arm.requestHeaders, authorization: `Bearer ${RAW_TOKEN}` },
})

test('G5: a credential in the round ledger persists only as a fingerprint', () => {
  const [first, ...rest] = CROSS_TENANT.ledger
  const request = { ...CROSS_TENANT, ledger: [withBearer(first!, first!.exchangeId), ...rest] }
  assert.ok(!JSON.stringify(sanitized(request)).includes(RAW_TOKEN))
})

lands('replay_arms', 'G5: a credential of a cross-tenant prior-run exchange never persists', () => {
  const { crossTenant } = CROSS_TENANT
  const priorRunExchanges = [withBearer(CROSS_TENANT.ledger[0]!, 'prior-1')]
  const request: KisCausalProofInput = {
    ...CROSS_TENANT,
    crossTenant: { ...crossTenant, runWide: { ...crossTenant.runWide, priorRunExchanges } },
  }
  assert.ok(!JSON.stringify(sanitized(request)).includes(RAW_TOKEN))
})

/** The persisted binary custody of the last ledger arm after it recorded `bodyBase64`. */
function persistedBinary(bodyBase64: string): unknown {
  const s = searchLeak()
  const ledger = s.ledger.map((arm, i) =>
    i === s.ledger.length - 1 ? { ...arm, responseBinary: { bodyBase64, truncated: false } } : arm,
  )
  return sanitized({ ...s, ledger } as KisCausalProofInput).causal?.ledger.at(-1)?.responseBinary
}
lands(
  'replay_arms',
  'G5: a secret-bearing causal binary is withheld in the shape the kernel reads',
  () => {
    assert.deepEqual(persistedBinary(SECRET_ZIP), { bodyBase64: '', truncated: true })
  },
)
test('G5 clean twin: a secret-free causal binary persists byte-exact', () => {
  assert.deepEqual(persistedBinary(CLEAN_ZIP), { bodyBase64: CLEAN_ZIP, truncated: false })
})

/** The request and response text of a fact after sanitization. */
function persistedText(text: string): readonly string[] {
  const over = { status: 200, requestBody: text, responseBody: text }
  const probe = probeIn(sanitizeKernelInputSnapshot(promotion(over)))
  return [String(probe.requestBody), String(probe.responseBody)]
}
lands(
  'replay_arms',
  'G5: a short-named credential in a JSON or form text body never persists',
  () => {
    for (const text of persistedText('{"pwd":"s3kr1t-value","pass":5}')) {
      assert.ok(!text.includes('s3kr1t-value'), text)
      assert.equal(JSON.parse(text).pass, 5)
    }
    for (const text of persistedText('user=sam&pwd=s3kr1t-value')) {
      assert.ok(!text.includes('s3kr1t-value'), text)
      assert.equal(new URLSearchParams(text).get('user'), 'sam')
    }
  },
)
test('G5 clean twin: a numeric tally under a short credential name stays verbatim', () => {
  const tally = '{"pass":5,"fail":0}'
  assert.deepEqual(persistedText(tally), [tally, tally])
})

const ORG_SECRET = [{ name: 'org', value: 'northwind-internal-key', placeholder: '[REDACTED:org]' }]
lands('replay_arms', 'G5: a canary survives beside a named-secret placeholder', () => {
  const text = `{"org":"${ORG_SECRET[0]!.value}","secret":"${SECRET}"}`
  const out = redactKeepingCanaries(text, [SECRET], ORG_SECRET)
  assert.ok(!out.includes(ORG_SECRET[0]!.value))
  assert.ok(out.includes(SECRET), out)
})
lands('replay_arms', 'G5: a canary inside a named secret never brings the secret back', () => {
  const secrets = [{ name: 'org', value: `northwind-${SECRET}-key`, placeholder: '[REDACTED:org]' }]
  const out = redactKeepingCanaries(`{"note":"northwind-${SECRET}-key"}`, [SECRET], secrets)
  assert.ok(!out.includes(secrets[0]!.value), out)
})

/** The search round with its probe and an anonymous `200` moved onto two collection reads. */
function collectionRound(probeLine: string, anonLine: string): KernelInputSnapshotV1 {
  const s = searchLeak()
  const rows = { rows: [{ title: 'Public notice' }] }
  const ledger = [
    ...s.ledger.slice(0, 4),
    armOf(5, ACTOR, probeLine, 200, undefined, rows),
    armOf(6, null, anonLine, 200, undefined, rows),
  ]
  return recorded({ ...s, ledger } as KisCausalProofInput)
}
const TAGS_AB = 'GET /api/items?tag=a&tag=b'

test('G5: an anonymous serve of a single-name query vetoes the read', () => {
  const line = 'GET /api/items?tag=a'
  assert.equal(settledOf(collectionRound(line, line)), 'anonymous_public_object')
})
lands(
  'replay_arms',
  'G5: an exchange with a repeated query name stays recorded, and its veto fires',
  () => {
    const snapshot = collectionRound(TAGS_AB, TAGS_AB)
    assert.deepEqual(
      snapshot.facts.map(f => f.exchangeId),
      ['x1', 'x2', 'x3', 'x4', 'x5', 'x6'],
    )
    assert.equal(settledOf(snapshot), 'anonymous_public_object')
  },
)
lands('replay_arms', 'G5: every value of a repeated query name identifies the object', () => {
  const namesProbe = (anonLine: string): boolean => {
    const snapshot = collectionRound(TAGS_AB, anonLine)
    const anon = snapshot.facts.find(f => f.exchangeId === 'x6')
    assert.ok(anon, 'the anonymous read is a recorded fact')
    return wireFacts.namesProbedObject(snapshot, anon, probeIn(snapshot))
  }
  assert.equal(namesProbe(TAGS_AB), true)
  assert.equal(namesProbe('GET /api/items?tag=a&tag=c'), false)
  assert.equal(namesProbe('GET /api/items?tag=c&tag=b'), false)
})

test('G7: a sanitized capsule is a fixed point, keeps its mints and replays its recorded verdict', () => {
  const once = sanitized(CROSS_TENANT)
  assert.deepEqual(sanitizeKernelInputSnapshot(once), once)
  const verdictOf = (request: KisCausalProofInput) =>
    causalKisVerdictOf(createKernel().evaluateCausalProof(request))
  assert.equal(verdictOf(CROSS_TENANT).confirmed, true)
  assert.ok(once.causal)
  assert.deepEqual(verdictOf(once.causal), verdictOf(CROSS_TENANT))
  // The mint sits under a credential-shaped key: only its shield keeps it.
  const s = searchLeak()
  const [plant] = s.ledger.slice(1, 2)
  const keyed = { ...plant!, responseBody: JSON.stringify({ id: 'n-1', secret: SECRET }) }
  const ledger = s.ledger.map(arm => (arm === plant ? keyed : arm))
  const kept = sanitized({ ...s, ledger } as KisCausalProofInput).causal?.ledger[1]?.responseBody
  assert.equal(kept, keyed.responseBody)
})
