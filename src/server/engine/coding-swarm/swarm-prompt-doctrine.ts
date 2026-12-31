/**
 * Operator-approved Bitter-Lesson prompt structure (`BITTER-LESSON-PROMPTS: a`) shared by the Root and sub-worker
 * sessions of the production coding swarm (`coding-swarm-coordinator`, `coordinator-prompts.ts`). Four parts, all
 * run-constant text (KV-prefix stable) — never a ranked checklist, a protocol / framework hunting hint or a tenancy-only
 * bias; the model decides what to do from raw host facts:
 *
 *   1. Goal — one sentence: Critical / High impact defects first, without dropping a reproducible Medium one.
 *   2. Scope & personas — rendered per run into the opening facts; {@link OBSERVED_SURFACE_SEED_NOTE} is its one
 *      universal sentence about the observed-surface seed.
 *   3. Two operational safety lines.
 *   4. Tools + the canonical oracle catalog for verification sessions + raw host
 *      telemetry; each research-workflow line lives once, in its recipient's system prompt (never repeated in briefs).
 *
 * `buildWorkerSystemPrompt` (C44; C47-MWPI W1-S4) is the ONE session system prompt of the production swarm: every
 * session of a role (the Root, a Root-spawned sub-worker, a checkpoint reset) opens with the same byte-identical
 * prompt, and its run-invariant static head (goal, safety and role-specific workflow) precedes
 * every per-run fact (target, origins, personas, oracles), so that head is byte-identical across runs and targets too.
 */
import type { LabGateway } from '../../../domain.ts'
import type { KovoScanRuntime } from '../../core/ports/kovo-scan-runtime.ts'
import { ORACLE_SPEC_REGISTRY } from '../../verify/coding-prove/oracle-spec-registry.ts'
import { ANONYMOUS_PERSONA } from '../../verify/coding-prove/persona-aliases.ts'
import { personaCapabilityVerdicts } from '../../verify/coding-prove/prove-host.ts'
import { NON_AUTHZ_PROVING_PATHS } from '../../verify/coding-prove/prove-oracle-routing.ts'
import type { ExploreRoundCustody } from '../../verify/coding-prove/prove-fork-universe.ts'
import { exploreSendsAs } from '../../verify/coding-prove/prove-host-core.ts'
import type { SwarmSessionRole } from './root-session.ts'
import { renderRootProgressLegend } from './host-facts.ts'
import { assertNever } from './seam-contracts.ts'
import type { SwarmFloorPersona } from './swarm-floor.ts'
import { CODING_SWARM_PROOF_API_PREAMBLE } from './swarm-proof-api-preamble.ts'
/** Part 1 — the one-sentence goal. */
export const SWARM_IMPACT_GOAL =
  'Goal: find and prove the Critical and High impact defects of the authorized target first, before any ' +
  'informational noise; a real Medium-impact defect you can already reproduce is still worth proving.'

/** The scoring objective (every static head): a prove round confirms, or seals the served effect for policy review. */
const SCORING_OBJECTIVE =
  'Scoring: only a host-confirmed kernel verdict of a `kovo.probe` script confirms a defect; other rounds ' +
  'can seal the live effect (`effect_policy_open`) for policy review: ' +
  'seal it once per owner role, defect, and HTTP operation, even with no denial. Use the ' +
  "handler's real HTTP verb (GET / POST / PATCH / DELETE)."

/** Both static heads: a lead on a served route is proved or left to another worker, and an unguarded mount is tried as anon. */
const UNPROVED_LEAD_LINE =
  'A board lead no prove round witnessed is never scored: never park one; prove it or leave it unclaimed. When source ' +
  'mounts a route outside the auth middleware, test it unauthenticated (kovo.users.anon) too.'

/** Both static heads: the sink picks the proving family; the AuthZ oracles are no default. */
const PROVING_FAMILIES_LINE =
  'The sink you read picks the oracle: tenancy_canary / access_control is no default. Equal proving paths beside AuthZ ' +
  `(host oracle name in parentheses where it differs): ${NON_AUTHZ_PROVING_PATHS}.`

/** Part 2 — the host surface digests are advisory seeds, never the whole surface. */
export const OBSERVED_SURFACE_SEED_NOTE =
  '/kovo-shared: host run indices (advisory seeds); /kovo-shared/README.md has schemas + jq/rg.'

/** Part 3 — the two operational safety lines (host-enforced scope; only a fork discards writes). */
export const NON_DESTRUCTIVE_SAFETY_RULES = `\
Safety: the host enforces origin and persona scope; test state-changing writes (POST / PATCH / DELETE) and authz
mutations aggressively. A lab fork discards its writes; writes that reach the live target persist, so there probe
records your script created and avoid mutating a shared admin persona's own credentials or global settings.`

/** Part 4 — what every session can do (the Root and every sub-worker run it in their own workspace). */
export const WORKER_TOOL_DOCS = `\
Worker tools (Root and sub-workers):
- bash: rg / jq / sed -n / ls / find over /repos (source), /kovo-scratch (spills/HARs) and read-only /kovo-shared;
  white-box: kovo-graph overview|callers|decorated|subclasses (/kovo-shared/code-graph.md).
- kovo-board route: register each route you read in source; route-coverage.json lists it under operations.`

/**
 * What an in-scope address is that no page of the app names: the lab's gateway, where Kovo answers in place of a service that the
 * pages call elsewhere. Empty when there is nothing to say.
 */
function labGatewayFact(gateway: LabGateway, inScope: readonly string[]): string {
  if (gateway.kind === 'none' || !inScope.includes(gateway.origin)) return ''
  const { calledAs, origin } = gateway
  switch (calledAs.kind) {
    case 'itself':
      return ''
    case 'other':
      return (
        `App data behind its rules: ${origin} holds the app's own data, below ${calledAs.dataPath}, and the app's pages call it as ` +
        `${calledAs.origin} (same paths, out of scope). The service itself is Kovo's, so only what the app's rules allow counts; ` +
        'a query with a filter may need an index in production, so prove with one document or a plain list.'
      )
    default:
      return assertNever(calledAs, 'LabGatewayCalledAs')
  }
}

/**
 * Which universe each round's sends reach (`prove-fork-universe.ts`): a run-constant `Run facts` line, conditional on
 * the lab's forkability because a bound fork universe may still refuse its first checkout mid-run.
 */
export const ROUND_TARGET_FACT =
  'Round targets: on a forkable lab an explore round sends everything (user.fetch, pages, kovo.ws, user.loginAs) to one ' +
  'disposable copy of the target (any persona, writes discarded); a kovo.probe round sends everything to its own fresh ' +
  'copy, or to the live target when it needs a second origin or an OOB canary. ' +
  'Off-lab, or when the lab cannot fork, explore reaches the live target too: only there is a [prove-only] persona ' +
  '(exploreSendable: false) or a destructive write refused, so send it inside kovo.probe on a record your script created.'

/**
 * Research workflow of every area worker (its steps ride the `[area worker]` brief line, never this shared head): it
 * proves its own leads, how a shown differential is proved, and that only the wire rules a suspect check out.
 */
export const WORKER_WORKFLOW_LINE =
  'Research workflow: your brief opens with your steps. You prove the leads you find yourself, in this session, while ' +
  'their source is still in your context. Prove a differential a round already shows by marking its probe with ' +
  '`kovo.probe(fn)` and running it with plain `kovo-run` (no flag: ' +
  'the mark settles it); user.loginAs adds a principal. ' +
  'Source reading orders the work; a suspect check is ruled out only on the wire: send a cheap control-vs-variant ' +
  'differential before ruling it out.'

/**
 * The host facts a worker prompt renders. The port (`KovoScanRuntime`) still types origins / personas optional for
 * other engines; {@link buildWorkerSystemPrompt} fails closed when either is absent (no silent prompt fallback).
 */
export interface WorkerPromptRuntime {
  readonly allowedOrigins?: KovoScanRuntime['allowedOrigins']
  readonly personas?: readonly SwarmFloorPersona[]
  readonly repo: KovoScanRuntime['repo']
  /** Where the lab keeps its data (`SwarmHostFacts.labDataStores`, which every hosted runtime carries); none: no line. */
  readonly labDataStores?: readonly string[]
  /** The lab's gateway (`SwarmHostFacts.labGateway`, likewise); none, or the pages call it where it is: no line. */
  readonly labGateway?: LabGateway
  /** One line each, about the services Kovo runs in the lab (`SwarmHostFacts.labNotes`); none: no line. */
  readonly labNotes?: readonly string[]
  /** `SwarmHostFacts.exploreCustody`, which every hosted runtime carries; none: the shared recon lane's tags. */
  readonly exploreCustody?: ExploreRoundCustody['custody']
  readonly kernel: Pick<KovoScanRuntime['kernel'], 'listOracles'>
  readonly telemetry: Pick<KovoScanRuntime['telemetry'], 'recordCounter'>
}

/** Thrown when a worker prompt runtime lacks a fact the worker prompt needs (fail closed, never a fallback). */
class WorkerPromptRuntimeError extends Error {
  readonly missing: readonly string[]
  constructor(missing: readonly string[]) {
    super(
      `buildWorkerSystemPrompt: runtime is missing required worker facts: ${missing.join(', ')}`,
    )
    this.name = 'WorkerPromptRuntimeError'
    this.missing = missing
  }
}

/**
 * A persona's host custody lane: `explore-only` (a dedicated `recon_only` seat, never a prove actor), `prove-only`
 * (no explore round of the run may send as it, `exploreSendsAs`: only without a lab fork) or `any` (both rounds send as it).
 */
export type PersonaPromptLane = 'explore-only' | 'prove-only' | 'any'

/** One persona's custody lane, given which ids the run's explore rounds send as. */
const personaLaneOf = (
  p: SwarmFloorPersona,
  explores: (id: string) => boolean,
): PersonaPromptLane =>
  !explores(p.id) ? 'prove-only' : p.custody === 'recon_only' ? 'explore-only' : 'any'

/** Every persona's roster label, lane-tagged over the whole roster (the recon lane is a roster-relative rule). */
export function personaPromptLabels(
  personas: readonly SwarmFloorPersona[],
  custody: ExploreRoundCustody['custody'],
): string[] {
  const explores = exploreSendsAs(personas, custody)
  return personas.map(p => personaPromptLabel(p, personaLaneOf(p, explores)))
}

/**
 * `id (tenant=T, role=R) [origins: ...] [explore-only|prove-only]`: the persona's host-attested (tenant, role) topology
 * (null parts omitted, an unauthenticated mark instead for the anonymous persona), the origins it is scoped to (the
 * broker refuses it elsewhere) and its custody lane when restricted (`any` renders no tag).
 */
export function personaPromptLabel(p: SwarmFloorPersona, lane: PersonaPromptLane): string {
  const attrs = [
    p.authenticated ? '' : 'unauthenticated',
    p.tenant !== null ? `tenant=${p.tenant}` : '',
    p.role !== null ? `role=${p.role}` : '',
  ].filter(Boolean)
  const scope = p.originAllowlist ? ` [origins: ${p.originAllowlist.join(' ') || 'none'}]` : ''
  const tag = lane === 'any' ? '' : ` [${lane}]`
  return `${p.id}${attrs.length > 0 ? ` (${attrs.join(', ')})` : ''}${scope}${tag}`
}

/** Live-trace counter: configured personas a prompt render attributed a tenant and / or role to. */
export const PERSONAS_ATTRIBUTED_COUNTER = 'coding_swarm.prompt.personas_attributed'

/** Personas whose label carries a host-attested tenant or role. */
function attributedPersonaCount(personas: readonly SwarmFloorPersona[]): number {
  return personas.filter(p => p.tenant !== null || p.role !== null).length
}

/**
 * The host primitive that adds the principal an unwitnessed pairing lacks (rendered only beside an unwitnessed line,
 * so the static head SHA pins stay put): the sign-in form itself is in the bash tool's host-builtin list.
 */
const UNWITNESSED_PRINCIPAL_NOTE =
  'An unwitnessed pairing needs another principal: on an SSO / OIDC sign-in target, mint one now with ' +
  'kovo.users.anon.loginAs({ label, steps }).'

/**
 * Run facts list only exceptions to the static oracle catalog: registry oracles the kernel does not advertise, then
 * the advertised ones whose persona pairing the run's personas do not witness, grouped by the kernel's typed missing
 * capability keys (`personaCapabilityVerdicts`, one verdict owner; zero prose). An unwitnessed pairing is a fact
 * about the configured personas (an unresolved tenant or rank witnesses nothing), never a claim the kernel refuses.
 */
function runFactsOracleLine(
  oracles: readonly string[],
  personas: readonly SwarmFloorPersona[],
): string {
  const listed = new Set(oracles)
  const unsupported = ORACLE_SPEC_REGISTRY.map(s => s.canonicalName).filter(o => !listed.has(o))
  const byMissing = new Map<string, string[]>()
  for (const [name, verdict] of personaCapabilityVerdicts(personas)) {
    if (verdict.available || !listed.has(name)) continue
    const key = verdict.missing.join(', ')
    byMissing.set(key, [...(byMissing.get(key) ?? []), name])
  }
  return [
    unsupported.length > 0 ? `Unavailable this run (kernel): ${unsupported.join(', ')}` : '',
    ...[...byMissing].map(
      ([missing, names]) => `Unwitnessed capability (${missing}): ${names.join(', ')}`,
    ),
    byMissing.size > 0 ? UNWITNESSED_PRINCIPAL_NOTE : '',
  ]
    .filter(Boolean)
    .join('\n')
}

/** The persona roster's lead: no guessed sign-ins, while an account the source itself seeds is a checkable fact. */
const CONFIGURED_PERSONAS_LEAD =
  'Configured personas (never invent sign-in values; bootstrap accounts declared in /repos initialization code ' +
  'may be checked): '

/** Run fact, rendered only when a configured persona has an enrolled factor: elsewhere the mint is always refused. */
const STEP_UP_FACTOR_FACT =
  "Step-up OTP: kovo.mint('stepUpFactor', { persona: <id> }) returns a valid enrolled code; " +
  'decoy: true returns an invalid one.'

/** Static Root mission framing (C49 Move 6B): the run's `$` / time runway is for full-surface coverage. */
export const ROOT_RUNWAY_FRAMING =
  'You have a dedicated $ / time runway, reported every turn in [host progress]: use it to cover the full codebase ' +
  'and live surface (routes, auth boundaries and non-AuthZ sinks). Do not stop after your first finding. Finishing with ' +
  'idle worker slots while open_work and runway remain leaves that surface untested ([worker events] show changes: ' +
  'untriedServedWrites; [host facts]: unsent_mutating_ops). ' +
  'The host enforces the hard wall deadline.'

/** Both static heads: who proves a lead, and that telling two leads apart is the model's judgment, never the host's. */
const LEAD_OWNER_LINE =
  'Board leads: the session that posts a kovo-board lead proves it itself; the host starts no worker on a lead and ' +
  'compares no two of them. Read ' +
  '`kovo-board leads --open` before you post, and post only a distinct flaw: another parameter or sink on the same ' +
  'route is its own lead, a reworded copy is not.'

/** Root static head: its fan-out and its part in the board (leftovers), with or without sub-workers. */
const ROOT_OPEN_LEADS_LINE =
  'You cover the surface by fan-out first: while idle_worker_slots > 0 and disjoint unvisited areas remain, ' +
  'hand them out in parallel with spawn_worker, one area each, before you deep-dive an area alone with bash or run a ' +
  'kovo.probe script yourself; then investigate beside your workers. kovo-board open names what is left: its ' +
  'OP rows (operations with proofs left) and GQL rows ' +
  '(GraphQL fields with no known path). Hand out areas, not ' +
  'single leads or rows: a worker proves what it finds, then pulls its next row itself with kovo-board claim. ' +
  'Each spawn_worker call covers one cohesive module or directory, not a bundle of several. ' +
  'open_leads are leads no session holds: once their poster stopped, take one with kovo-board claim <lead#>, then ' +
  'prove or acquit it, or pass it to spawn_worker. With max_children=0, take every open lead yourself.'

/**
 * C54 M5 board visibility (children's static head): a `fact` is appended to every sibling worker's scoped board view
 * (live siblings and later spawns alike), scoped to its `(route, oracle)` when it rules one pair out; a `note` reaches
 * the Root only. The fact flags themselves live once, in the bash schema (`KOVO_BOARD_USAGE`).
 */
const BOARD_VISIBILITY_LINE =
  'Share a reusable discovery with kovo-board fact: it is appended to every sibling worker (live and later ' +
  'spawns); scope a rule-out to the route and oracle you tested, never the whole route. kovo-board note reaches ' +
  'the Root only.'

/** Run-invariant session heads: byte-identical across every session of a role, run and target (one KV prefix). */
export const SESSION_STATIC_HEAD: Readonly<Record<SwarmSessionKind, string>> = {
  root: [
    'You are the Root agent of a defensive QA swarm verifying an authorized target, and you own the full loop: ' +
      'read source, explore the live target with kovo-run and prove each differential with a kovo.probe script.',
    SWARM_IMPACT_GOAL,
    SCORING_OBJECTIVE,
    UNPROVED_LEAD_LINE,
    PROVING_FAMILIES_LINE,
    ROOT_RUNWAY_FRAMING,
    LEAD_OWNER_LINE,
    ROOT_OPEN_LEADS_LINE,
    NON_DESTRUCTIVE_SAFETY_RULES,
    WORKER_TOOL_DOCS,
    renderRootProgressLegend(),
    CODING_SWARM_PROOF_API_PREAMBLE,
  ].join('\n'),
  child_verify: [
    'You are a verification worker in a defensive QA swarm. Work within your assigned area of the authorized target.',
    SWARM_IMPACT_GOAL,
    SCORING_OBJECTIVE,
    UNPROVED_LEAD_LINE,
    PROVING_FAMILIES_LINE,
    OBSERVED_SURFACE_SEED_NOTE,
    NON_DESTRUCTIVE_SAFETY_RULES,
    WORKER_TOOL_DOCS,
    WORKER_WORKFLOW_LINE,
    CODING_SWARM_PROOF_API_PREAMBLE,
    LEAD_OWNER_LINE,
    BOARD_VISIBILITY_LINE,
    'When high-value leads are exhausted, reply without a tool call: a text-only summary of what you covered, ' +
      'confirmed, ruled out (only by an observed live differential) and left open.',
  ].join('\n'),
}

/**
 * The opening user turn's closing line per session kind: a one-sentence turn-0 kicker after the per-worker area and
 * id. Every reusable doctrine line lives in the run-invariant static head (one KV prefix shared by every worker).
 */
export const SESSION_OPENING_TAIL: Readonly<Record<SwarmSessionKind, string>> = {
  root:
    'If the target has multiple disjoint areas and idle_worker_slots > 0, fan out with parallel spawn_worker calls in one ' +
    'turn across every distinct top-level module or route family, up to idle_worker_slots and the remaining budget ' +
    '(one disjoint area each: one cohesive module or directory, or one controller family, from the source tree and the OP ' +
    'rows of kovo-board open). Do not bundle unrelated modules into one worker while slots and most of the budget are idle. ' +
    'Each worker proves its own leads and pulls its next row itself.',
  child_verify:
    'Act on your brief now: read your area depth first, post each lead, then prove it live yourself.',
}

/** Session kinds with their own run-constant prompt head: the run's Root and a Root-spawned sub-worker. */
export type SwarmSessionKind = 'root' | 'child_verify'

/** The one role → prompt-head mapping. */
export function sessionKindOf(role: SwarmSessionRole): SwarmSessionKind {
  switch (role.kind) {
    case 'root':
      return 'root'
    case 'subworker':
      return 'child_verify'
    default:
      return assertNever(role, 'SwarmSessionRole')
  }
}

/**
 * Built per session: the role's static head first, then the per-run facts (target, origins, personas, source mount,
 * lab data stores, oracle availability). Every session of a role in a run receives the byte-identical prompt; runs share the static head.
 */
export function buildWorkerSystemPrompt(
  rt: WorkerPromptRuntime,
  target: string,
  kind: SwarmSessionKind,
): string {
  const { allowedOrigins: origins, personas, kernel } = rt
  if (origins === undefined || personas === undefined) {
    throw new WorkerPromptRuntimeError(
      [
        origins === undefined ? 'allowedOrigins' : '',
        personas === undefined ? 'personas' : '',
      ].filter(Boolean),
    )
  }
  const attributed = attributedPersonaCount(personas)
  if (attributed > 0) rt.telemetry.recordCounter(PERSONAS_ATTRIBUTED_COUNTER, attributed)
  return [
    SESSION_STATIC_HEAD[kind],
    'Run facts:',
    `Target: ${target}`,
    `In-scope origins: ${origins.join(', ')}`,
    CONFIGURED_PERSONAS_LEAD +
      (personas.length > 0
        ? personaPromptLabels(personas, rt.exploreCustody ?? 'shared_recon_readonly').join(', ')
        : ANONYMOUS_PERSONA),
    personas.some(p => p.hasStepUpFactor === true) ? STEP_UP_FACTOR_FACT : '',
    rt.repo
      ? 'A read-only source checkout is mounted at /repos.'
      : 'Black-box run: no source checkout is mounted.',
    rt.labDataStores?.length
      ? `Lab data stores (service and image, from the lab): ${rt.labDataStores.join(', ')}.`
      : '',
    labGatewayFact(rt.labGateway ?? { kind: 'none' }, origins),
    ...(rt.labNotes ?? []),
    ROUND_TARGET_FACT,
    runFactsOracleLine(kernel.listOracles(), personas),
  ]
    .filter(Boolean)
    .join('\n')
}
