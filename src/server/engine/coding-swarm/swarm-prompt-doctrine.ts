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
import { FORK_REUSE_LINE } from './coordinator-tool-surface.ts'
import { renderRootProgressLegend } from './host-facts.ts'
import { assertNever } from './seam-contracts.ts'
import type { SwarmFloorPersona } from './swarm-floor.ts'
import type { SubWorkerDuty } from './worker-mode.ts'
import { CODING_SWARM_PROOF_API_PREAMBLE } from './swarm-proof-api-preamble.ts'
/** Part 1 — the one-sentence goal. */
export const SWARM_IMPACT_GOAL =
  'Goal: find and prove the Critical and High impact defects of the authorized target first, before any ' +
  'informational noise; a real Medium-impact defect you can already reproduce is still worth proving.'

/**
 * The scoring objective (Root and prover heads): a prove round confirms, or seals the served effect for policy review, and
 * one seal of an operation speaks for its persona and for everybody ranked above it.
 */
const SCORING_OBJECTIVE =
  'Scoring: only a host-confirmed kernel verdict of a `kovo.probe` script confirms a defect; others can seal ' +
  'an effect (`effect_policy_open`) for policy review: once sealed, never re-prove the same, higher or owner ' +
  'role; try untested non-AuthZ sinks, lower roles, anon. Use the ' +
  "handler's real HTTP verb (GET / POST / PATCH / DELETE)."

/** Root and prover heads: a lead on a served route is proved or left to another worker, and an unguarded mount is tried as anon. */
const UNPROVED_LEAD_LINE =
  'A board lead no prove round witnessed is never scored: never park one; prove it or leave it unclaimed. When source ' +
  'mounts a route outside the auth middleware, test it unauthenticated (kovo.users.anon) too.'

/** Every head: the sink picks the proving family; the AuthZ oracles are no default. */
const PROVING_FAMILIES_LINE =
  'The sink you read picks the oracle: tenancy_canary / intra_tenant_rbac is no default. Equal proving paths beside AuthZ ' +
  `(host oracle names): ${NON_AUTHZ_PROVING_PATHS}.`

/** Which open lead goes first: a flaw one request can confirm is no lesser one than a cross-tenant read. */
const LEAD_PRIORITY_LINE =
  "Judge what goes first from each lead's root cause and route, never by lead number: code or template evaluation, file " +
  'boundary, stored browser execution, unauthenticated privileged actions and cross-tenant authorization are equally ' +
  'high; medium issues come after them.'

/** Part 2 — the host surface digests are advisory seeds, never the whole surface. */
export const OBSERVED_SURFACE_SEED_NOTE =
  '/kovo-shared: host run indices (advisory seeds); /kovo-shared/README.md has schemas + jq/rg.'

/** Part 3 — the two operational safety lines (host-enforced scope; only a fork discards writes). */
export const NON_DESTRUCTIVE_SAFETY_RULES = `\
Safety: the host enforces origin and persona scope; test state-changing writes (POST / PATCH / DELETE)
aggressively. A lab fork discards its writes; writes that reach the live target persist, so there probe
records your script created and avoid mutating a shared admin persona's own credentials or global settings.`

/** Part 4 — what every session can do (the Root and every sub-worker run it in their own workspace). */
export const WORKER_TOOL_DOCS = `\
Worker tools (Root and sub-workers):
- bash: rg / jq / sed -n / ls / find over /repos (source), /kovo-scratch (spills/HARs) and read-only /kovo-shared;
  kovo-graph overview|callers|decorated|subclasses (/kovo-shared/code-graph.md).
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
 * Research workflow of a prover (its steps ride its brief's duty line, `worker-mode.ts`, never this shared head): how a
 * shown differential is proved, that only the wire rules a suspect check out, and what it does once a lead is settled.
 */
export const WORKER_WORKFLOW_LINE =
  'Research workflow: your brief opens with your steps. Prove a differential a round already shows by marking its probe with ' +
  '`kovo.probe(fn)` and running it with plain `kovo-run` (no flag: ' +
  'the mark settles it); user.loginAs adds a principal. Test a minted token outside its stated scope too. ' +
  'Source reading orders the work; a suspect check is ruled out only on the wire: send a cheap control-vs-variant ' +
  'differential before ruling it out. ' +
  'After a lead is confirmed, sealed or acquitted (blocked: `kovo-board release <lead#>`), the newest unfinished note ' +
  'from the Root (coordinator) comes first. Then run `kovo-board leads --open`: ' +
  'if other open leads share this area, the auditor that posted yours, its auth setup or code path, claim one ' +
  '(`kovo-board claim <lead#>`) and prove it in this warm session. If none looks related or the queue is empty, claim a row of ' +
  "`kovo-board open` (`kovo-board claim 'METHOD /path'`) and prove that operation the same way; a new claim " +
  'gives the last row back, and a row another session holds is never waited for. ' +
  'When no row is left that you can work on, call end_task({ summary }).'

/**
 * Research workflow of a Source Auditor: what it hands over and how it ends. It is told nothing of proving; the host
 * serves it no `kovo-run`.
 */
const AUDITOR_WORKFLOW_LINE =
  'You read source and hand over leads; provers with live access settle them. Read deeply with bash (rg, sed -n, ' +
  'kovo-graph) and judge what the code really does with untrusted input, identity, ownership and secrets, not what its ' +
  'names promise. Run `kovo-board leads` before you post and post only a distinct flaw: another parameter or sink on the ' +
  'same route is its own lead, a reworded copy is not. A lead names the exact line and request, and says who can do what ' +
  'they should not. ' +
  'We are hunting serious, unintended security defects — not intentional role features. Before posting an ' +
  "access-control lead, check `/kovo-shared/personas.json` and the app's own role and permission model in source: skip " +
  'actions clearly intended for that role, and focus on real boundary crossings (crossing tenant, team, or owner ' +
  'isolation, bypassing a permission check, or escalating privilege). ' +
  'When your area is read, call end_task({ summary }): what you read, the leads you posted and what is ' +
  'still unread. Only end_task ends your session.'

/** What a prover's `end_task` report says. */
const PROVER_END_LINE =
  'Only end_task ends your session. Its summary says what you covered and each lead: confirmed, ruled out (only by an ' +
  'observed live differential) or open and what blocked it (with the guard file:line you read).'

/**
 * The host facts a worker prompt renders. The port (`KovoScanRuntime`) still types origins / personas optional for
 * other engines; {@link buildWorkerSystemPrompt} fails closed when either is absent (no silent prompt fallback).
 */
export interface WorkerPromptRuntime {
  readonly allowedOrigins?: KovoScanRuntime['allowedOrigins']
  readonly personas?: readonly SwarmFloorPersona[]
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
 * so the committed static heads stay put): the sign-in form itself is in the bash tool's host-builtin list.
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

/** The persona roster's lead: no guessed sign-ins, while an account or token the source itself ships is a checkable fact. */
const CONFIGURED_PERSONAS_LEAD =
  'Configured personas (never invent sign-in values; bootstrap accounts and default tokens declared in /repos ' +
  'initialization code or config may be checked): '

/** Run fact, rendered only when a configured persona has an enrolled factor: elsewhere the mint is always refused. */
const STEP_UP_FACTOR_FACT =
  "Step-up OTP: kovo.mint('stepUpFactor', { persona: <id> }) returns a valid enrolled code; " +
  'decoy: true returns an invalid one.'

const stepUpFactorLine = (personas: readonly SwarmFloorPersona[]): string =>
  personas.some(p => p.hasStepUpFactor === true) ? STEP_UP_FACTOR_FACT : ''

/** Static Root mission framing (C49 Move 6B): the run's `$` / time runway is for full-surface coverage. */
export const ROOT_RUNWAY_FRAMING =
  'You have a dedicated $ / time runway, reported every turn in [host progress]: use it to cover the full codebase ' +
  'and live surface (routes, auth boundaries and non-AuthZ sinks). Do not stop after your first finding. Finishing with ' +
  'idle worker slots while open_work and runway remain leaves that surface untested ([worker events] show changes: ' +
  'untriedServedWrites; [host facts]: unsent_mutating_ops). ' +
  'The host enforces the hard wall deadline.'

/** Root and prover heads: who settles a lead, and that telling two apart is the model's judgment, never the host's. */
const LEAD_OWNER_LINE =
  'Board leads: whoever claims a lead settles it; the host starts no worker on a lead and compares no two of them. Read ' +
  '`kovo-board leads --open` before you post, and post only a distinct flaw: another parameter or sink on the same ' +
  'route is its own lead, a reworded copy is not.'

/** Both Root heads: its fan-out by duty, and which leads are open. */
const ROOT_OPEN_LEADS_LINE =
  'You cover the surface by fan-out first: spawn deep auditors across every disjoint unvisited area ' +
  'in parallel with spawn_worker, one cohesive module or directory each. ' +
  'Auditors post leads as they read, and you are woken on each new one. ' +
  'Whenever open_leads > 0 and idle_worker_slots > 0, start warm provers in parallel, one per unrelated cluster of leads ' +
  '(another auditor, area, auth setup or code path), never one per lead. Pass each the gravest lead of its cluster: it ' +
  'drains the related ones itself, on a copy of the context of the auditor that posted that lead. ' +
  `${LEAD_PRIORITY_LINE} ` +
  'Whenever an auditor has already read the target area, prefer a prover forked from it over a fresh one: pass a lead it ' +
  'posted as lead, or name it in fork_from. ' +
  `${FORK_REUSE_LINE} ` +
  'When ' +
  'provers exit while open_leads > 0 and runway remains, start new ones the same way. With every slot taken, send a graver lead to ' +
  'the warm worker closest to it with message_worker, or preempt a less useful one with stop_worker. ' +
  'open_leads are leads no session holds'

/** Who the Root is, whatever the run's sub-worker ceiling. */
const ROOT_IDENTITY_LINE =
  'You are the Root Triage Coordinator of a defensive QA swarm verifying an authorized target. While ' +
  'max_children > 0, your workers read source and probe; you decide who works on what, and read only what that ' +
  'decision needs.'

/** What both Root heads say between the identity and the open leads. */
const ROOT_GOAL_LINES = [
  SWARM_IMPACT_GOAL,
  SCORING_OBJECTIVE,
  UNPROVED_LEAD_LINE,
  PROVING_FAMILIES_LINE,
  ROOT_RUNWAY_FRAMING,
  LEAD_OWNER_LINE,
]

/** What both Root heads say after the open leads. */
const ROOT_TOOL_LINES = [NON_DESTRUCTIVE_SAFETY_RULES, WORKER_TOOL_DOCS, renderRootProgressLegend()]

/**
 * C54 M5 board visibility (both sub-worker heads): a `fact` is appended to every sibling worker's scoped board view
 * (live siblings and later spawns alike), scoped to its `(route, oracle)` when it rules one pair out,
 * and labelled by its basis. The fact flags themselves live once, in the bash schema (`KOVO_BOARD_USAGE`).
 */
const BOARD_VISIBILITY_LINE =
  'Share discoveries with kovo-board fact: every sibling sees it; scope a rule-out to the route and oracle ' +
  'you tested, never the whole route. --basis wire cites exchanges; source_only is an untested hypothesis ' +
  'that closes no work.'

/** Run-invariant session heads: byte-identical across every session of a role, run and target (one KV prefix). */
export const SESSION_STATIC_HEAD: Readonly<Record<SwarmSessionKind, string>> = {
  // Its workers prove, so it carries no script API: its brief points at /kovo-sdk for a run whose slots fall to 0.
  root: [
    ROOT_IDENTITY_LINE,
    ...ROOT_GOAL_LINES,
    `${ROOT_OPEN_LEADS_LINE}.`,
    ...ROOT_TOOL_LINES,
  ].join('\n'),
  root_solo: [
    `${ROOT_IDENTITY_LINE} With max_children=0 you own the full loop: ` +
      'read source, explore the live target with kovo-run and prove each differential with a kovo.probe script.',
    ...ROOT_GOAL_LINES,
    `${ROOT_OPEN_LEADS_LINE}; with max_children=0, take each yourself: kovo-board claim <lead#>, then prove or acquit it.`,
    ...ROOT_TOOL_LINES,
    CODING_SWARM_PROOF_API_PREAMBLE,
  ].join('\n'),
  child_auditor: [
    'You are a Source Auditor in a defensive QA swarm. Read your assigned area of the authorized target.',
    'Goal: find the Critical and High impact defects first; a real Medium-impact one is still worth a lead.',
    PROVING_FAMILIES_LINE,
    AUDITOR_WORKFLOW_LINE,
    OBSERVED_SURFACE_SEED_NOTE,
    BOARD_VISIBILITY_LINE,
  ].join('\n'),
  child_prover: [
    'You are a prover in a defensive QA swarm. Settle leads on the authorized target live.',
    SWARM_IMPACT_GOAL,
    SCORING_OBJECTIVE,
    UNPROVED_LEAD_LINE,
    PROVING_FAMILIES_LINE,
    OBSERVED_SURFACE_SEED_NOTE,
    NON_DESTRUCTIVE_SAFETY_RULES,
    WORKER_TOOL_DOCS,
    WORKER_WORKFLOW_LINE,
    LEAD_PRIORITY_LINE,
    CODING_SWARM_PROOF_API_PREAMBLE,
    LEAD_OWNER_LINE,
    BOARD_VISIBILITY_LINE,
    PROVER_END_LINE,
  ].join('\n'),
}

const ROOT_OPENING_TAIL =
  'If the target has multiple disjoint areas, fan out with parallel spawn_worker calls in one turn across every distinct ' +
  'top-level module or route family, within the remaining budget (one disjoint area each: one cohesive module or ' +
  'directory, or one controller family). Do not bundle unrelated modules into one worker while slots and most of the ' +
  'budget are idle. Then start provers on the leads as they arrive.'

/**
 * The opening user turn's closing line per session kind: a one-sentence turn-0 kicker after the per-worker area and
 * id. Every reusable doctrine line lives in the run-invariant static head (one KV prefix shared by every worker).
 */
export const SESSION_OPENING_TAIL: Readonly<Record<SwarmSessionKind, string>> = {
  root: ROOT_OPENING_TAIL,
  root_solo: ROOT_OPENING_TAIL,
  child_auditor:
    'Act on your brief now: read your area depth first and post each lead as you find it.',
  child_prover: 'Act on your brief now: settle its lead live.',
}

/**
 * Session kinds with their own run-constant prompt head: the Root that coordinates sub-workers, the Root of a run that
 * booted with none (`max_children === 0`) and does all the work itself, and a sub-worker of either duty.
 */
export type SwarmSessionKind = 'root' | 'root_solo' | `child_${SubWorkerDuty}`

/**
 * The one role → prompt-head mapping. The Root's kind follows the topology frozen at boot, never the live
 * `max_children`: a checkpoint reset late in the run opens on the same bytes.
 */
export function sessionKindOf(role: SwarmSessionRole): SwarmSessionKind {
  switch (role.kind) {
    case 'root':
      return role.orchestrator.topology.maxChildren === 0 ? 'root_solo' : 'root'
    case 'subworker':
      return `child_${role.duty}`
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
  // Only a session that proves is told what a round reaches and mints; the coordinating Root also needs to know which
  // oracles and principals the run has, to choose what its provers take. An auditor runs no script.
  const provesLive = kind === 'child_prover' || kind === 'root_solo'
  const readsOracles = provesLive || kind === 'root'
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
    provesLive ? stepUpFactorLine(personas) : '',
    'A read-only source checkout is mounted at /repos.',
    rt.labDataStores?.length
      ? `Lab data stores (service and image, from the lab): ${rt.labDataStores.join(', ')}.`
      : '',
    labGatewayFact(rt.labGateway ?? { kind: 'none' }, origins),
    ...(rt.labNotes ?? []),
    provesLive ? ROUND_TARGET_FACT : '',
    readsOracles ? runFactsOracleLine(kernel.listOracles(), personas) : '',
  ]
    .filter(Boolean)
    .join('\n')
}

/**
 * What a prover forked from an auditor's conversation is told of proving: the rules and run facts of the prover's own
 * system prompt that the auditor's prompt, which it inherits, does not hold, with the proving families named again.
 */
export function forkedProverRules({
  personas,
  kernel,
}: Pick<WorkerPromptRuntime, 'personas' | 'kernel'>): string {
  if (personas === undefined) throw new WorkerPromptRuntimeError(['personas'])
  return [
    SWARM_IMPACT_GOAL,
    SCORING_OBJECTIVE,
    UNPROVED_LEAD_LINE,
    PROVING_FAMILIES_LINE,
    NON_DESTRUCTIVE_SAFETY_RULES,
    WORKER_TOOL_DOCS,
    WORKER_WORKFLOW_LINE,
    LEAD_PRIORITY_LINE,
    CODING_SWARM_PROOF_API_PREAMBLE,
    LEAD_OWNER_LINE,
    PROVER_END_LINE,
    'Run facts:',
    ROUND_TARGET_FACT,
    runFactsOracleLine(kernel.listOracles(), personas),
    stepUpFactorLine(personas),
  ]
    .filter(Boolean)
    .join('\n')
}
