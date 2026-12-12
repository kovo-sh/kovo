/**
 * Operator-approved Bitter-Lesson prompt structure (`BITTER-LESSON-PROMPTS: a`) shared by the Root and sub-worker
 * sessions of the production coding swarm (`coding-swarm-coordinator`, `coordinator-prompts.ts`). Four parts, all
 * run-constant text (KV-prefix stable) — never a ranked checklist, a protocol / framework hunting hint or a tenancy-only
 * bias; the model decides what to do from raw host facts:
 *
 *   1. Goal — one sentence: Critical / High impact defects first, without dropping a reproducible Medium one.
 *   2. Scope & personas — rendered per run into the opening facts; {@link OBSERVED_SURFACE_SEED_NOTE} is its one
 *      universal sentence about the observed-surface seed.
 *   3. Non-destructive safety rules.
 *   4. Tools + the canonical oracle catalog for verification sessions + raw host
 *      telemetry; each research-workflow line lives once, in its recipient's system prompt (never repeated in briefs).
 *
 * `buildWorkerSystemPrompt` (C44; C47-MWPI W1-S4) is the ONE session system prompt of the production swarm: every
 * session of a role (the Root, a Root-spawned sub-worker, a checkpoint reset) opens with the same byte-identical
 * prompt, and its run-invariant static head (goal, safety and role-specific workflow) precedes
 * every per-run fact (target, origins, personas, oracles), so that head is byte-identical across runs and targets too.
 */
import type { KovoScanRuntime } from '../../core/ports/kovo-scan-runtime.ts'
import { ORACLE_SPEC_REGISTRY } from '../../verify/coding-prove/oracle-spec-registry.ts'
import { ANONYMOUS_PERSONA } from '../../verify/coding-prove/persona-aliases.ts'
import {
  resolveOracleRoute,
  tenancyRouteForMethod,
} from '../../verify/coding-prove/prove-oracle-routing.ts'
import type { SwarmSessionRole } from './root-session.ts'
import { assertNever } from './seam-contracts.ts'
import { codingSwarmProofApiPreamble, type SwarmFloorPersona } from './swarm-floor.ts'
/** Part 1 — the one-sentence goal. */
export const SWARM_IMPACT_GOAL =
  'Goal: find and prove the Critical and High impact defects of the authorized target first, settled by the ' +
  'confirmation-kernel oracles listed below, before any informational noise; a real Medium-impact defect you ' +
  'can already reproduce is still worth proving, never dropped for its severity alone.'

/** Part 2 — the host surface digests are advisory seeds, never the whole surface. */
export const OBSERVED_SURFACE_SEED_NOTE =
  'The shared plane provides advisory seeds. Consult /kovo-shared/README.md and /kovo-shared/surface/ when present, ' +
  'alongside observed-surface.jsonl and the wire index.'

/** Part 3 — non-destructive safety rules. */
export const NON_DESTRUCTIVE_SAFETY_RULES = `\
Safety (non-destructive, authorized scope only):
- act only inside the authorized scope: the in-scope origins and configured personas of your run facts;
- never delete, overwrite or corrupt pre-existing records you did not mint / create yourself;
- for destructive, re-permissioning or credential-reset checks, mint your own disposable fixture (a record, account
  or role you create) or use a configured persona whose id marks it disposable (a valid target for those checks);
  never mutate a shared primary admin persona;
- no flooding, load or denial-of-service traffic: every live request is a benign control-vs-variant differential;
- only the host confirmation-kernel verdict counts as a finding (never self-assert one).`

/** Part 4 — what every session can do (the Root and every sub-worker run it in their own workspace). */
export const WORKER_TOOL_DOCS = `\
Worker tools (the Root and every sub-worker have them in their own workspace):
- bash: rg / jq / sed -n / ls / find over /repos (white-box source mount), /kovo-scratch (your spilled outputs and
  browser HAR captures) and the run-shared read-only plane /kovo-shared (wire-index.jsonl browser frames, bundles/
  page bundles, observed-surface.jsonl, and on white-box runs repo-tree.md + repo-files.txt) every worker shares.`

/**
 * Premise-gap doctrine (static head of every live-proving session): one veto is a fact about one probe, never a
 * structural verdict, so the model works the remaining premise paths instead of broadcasting or repeating it.
 */
export const PREMISE_GAP_PIVOT_LINE =
  'One premise veto is not a verdict: a single typedDenial=false or missing-premise rejection never makes an ' +
  'authorization check structurally unsatisfiable, so never report or broadcast it as such. Before pivoting or ' +
  'resubmitting the same lead, try the remaining resolvable premise paths (other routes the persona is denied, ' +
  'declared role tiers, state-changing write-action handlers), and test write-action handlers rather than ' +
  'repeating one unchanged lead.'

/**
 * Peer-tier pivot (static head of every live-proving session, beside the premise-gap line): equal declared ranks never
 * order an RBAC pair, so an `owner_does_not_outrank_probe` miss between equal-rank peers is re-proved on the tenancy
 * write route (named from the routing table, never a literal), whose peer-isolation controls reject shared objects.
 */
export const PEER_TIER_PIVOT_LINE =
  'An owner_does_not_outrank_probe miss between equal-rank same-tenant peers (peer_pivot= in the hint) is not an ' +
  `RBAC dead end: prove the peer's write / delete on the other peer's own object with ` +
  `${tenancyRouteForMethod('POST').canonical} (mode write or delete) peer isolation.`

/** Research workflow for sessions with live verification tools. */
export const WORKER_WORKFLOW_LINE =
  'Research workflow: probe live with kovo-run at the first concrete boundary before reading transitive helpers; ' +
  'submit a promising differential through the verdict channel. ' +
  'A suspect authorization or ownership check is a hypothesis to falsify on the wire, never to dismiss from ' +
  "reading code alone: send a cheap control-vs-variant differential (same request, another persona's object " +
  'identifier) before ruling it out. Test object boundaries between personas inside the same tenant, not only ' +
  'across tenants.'

/**
 * The host facts a worker prompt renders. The port (`KovoScanRuntime`) still types origins / personas optional for
 * other engines; {@link buildWorkerSystemPrompt} fails closed when either is absent (no silent prompt fallback).
 */
export interface WorkerPromptRuntime {
  readonly allowedOrigins?: KovoScanRuntime['allowedOrigins']
  readonly personas?: readonly SwarmFloorPersona[]
  readonly repo: KovoScanRuntime['repo']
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
 * `id (tenant=T, role=R) [origins: ...]`: the persona's host-attested (tenant, role) topology (null parts omitted, an
 * unauthenticated mark instead for the anonymous persona) and the origins it is scoped to (the broker refuses it
 * elsewhere).
 */
export function personaPromptLabel(p: SwarmFloorPersona): string {
  const attrs = [
    p.authenticated ? '' : 'unauthenticated',
    p.tenant !== null ? `tenant=${p.tenant}` : '',
    p.role !== null ? `role=${p.role}` : '',
  ].filter(Boolean)
  const scope = p.originAllowlist ? ` [origins: ${p.originAllowlist.join(' ') || 'none'}]` : ''
  return `${p.id}${attrs.length > 0 ? ` (${attrs.join(', ')})` : ''}${scope}`
}

/**
 * Universal anchor doctrine (run facts, rendered only beside registered markers: the static head SHA pins stay put).
 */
export const PERSONA_CANARY_ANCHOR_NOTE =
  'When a persona cannot create an object itself (records only another role provisions), anchor its side of a ' +
  'differential on the pre-seeded records its registered canary markers identify: locate them on the wire or in ' +
  'source and use their identifiers.'

/** Live-trace counter: registered persona canary markers a prompt render surfaced in its run facts. */
export const PERSONA_CANARY_MARKERS_COUNTER = 'coding_swarm.prompt.persona_canary_markers'

/**
 * `Registered persona canary markers (non-secret, operator-seeded): id ["m1","m2"]; ...` plus the anchor doctrine, or
 * `''` when no persona registered one (no clutter). Markers render JSON-quoted so one never breaks the facts block.
 */
function personaCanaryMarkersFacts(personas: readonly SwarmFloorPersona[]): string {
  const marked = personas.filter(p => (p.canaryMarkers?.length ?? 0) > 0)
  if (marked.length === 0) return ''
  const list = marked.map(p => `${p.id} ${JSON.stringify(p.canaryMarkers)}`).join('; ')
  return `Registered persona canary markers (non-secret, operator-seeded): ${list}\n${PERSONA_CANARY_ANCHOR_NOTE}`
}

/** Live-trace counter: configured personas a prompt render attributed a tenant and / or role to. */
export const PERSONAS_ATTRIBUTED_COUNTER = 'coding_swarm.prompt.personas_attributed'

/** Personas whose label carries a host-attested tenant or role. */
function attributedPersonaCount(personas: readonly SwarmFloorPersona[]): number {
  return personas.filter(p => p.tenant !== null || p.role !== null).length
}

/**
 * Distinct host-attested tenants across the authenticated personas, or `null` when any authenticated persona's
 * tenant is unresolved (topology unknown: nothing is filtered on a guess).
 */
function attestedTenantCount(personas: readonly SwarmFloorPersona[]): number | null {
  const authed = personas.filter(p => p.authenticated)
  if (authed.some(p => p.tenant === null)) return null
  return new Set(authed.map(p => p.tenant)).size
}

const CROSS_TENANT_READ_ROUTE = tenancyRouteForMethod('GET')
/**
 * A tenancy-settled route other than the read route a non-state-changing method exercises (the write / delete /
 * secondary-FK settlements): its victim must live in a tenant distinct from the attacker's, which an attested
 * single-tenant topology cannot supply. Derived from the routing table, never a name list.
 */
function isCrossTenantMutationOracle(name: string): boolean {
  const route = resolveOracleRoute(name)
  return (
    route !== null &&
    route.settlement === CROSS_TENANT_READ_ROUTE.settlement &&
    route.canonical !== CROSS_TENANT_READ_ROUTE.canonical
  )
}

/**
 * Run facts list only exceptions to the static oracle catalog. Cross-tenant mutation routes need two attested
 * tenants when the topology is known. Unknown topology leaves the kernel's advertised routes available.
 */
function runFactsOracleLine(
  oracles: readonly string[],
  personas: readonly SwarmFloorPersona[],
): string {
  const available = new Set(oracles)
  const unsupported = ORACLE_SPEC_REGISTRY.map(s => s.canonicalName).filter(o => !available.has(o))
  const tenants = attestedTenantCount(personas)
  const omitted = tenants !== null && tenants < 2 ? oracles.filter(isCrossTenantMutationOracle) : []
  return [
    unsupported.length > 0 ? `Unavailable this run (kernel): ${unsupported.join(', ')}` : '',
    omitted.length > 0
      ? `Unavailable this run (personas attest ${tenants} ${tenants === 1 ? 'tenant' : 'tenants'}): ${omitted.join(', ')}`
      : '',
  ]
    .filter(Boolean)
    .join('\n')
}

/** Raw progress fields the Root reads on each turn. */
const ROOT_PROGRESS_DOCS = `Every [host progress] line reports left=$<usd> (<pct>%) / <sec>s (remaining budget and seconds to the deadline),
active_children, max_children (idle worker slots = max_children - active_children), proves_run (kernel prove calls so far), confirmed (kernel confirmations),
tier0_open (tier-0 coverage obligations still owed an attempt) and source_modules=<inspected>/<total> (white-box
source modules read so far).`

/** Static Root mission framing (C49 Move 6B): the run's `$` / time runway is for full-surface coverage. */
export const ROOT_RUNWAY_FRAMING =
  'You have a dedicated $ / time runway, reported every turn in [host progress]: use it to cover the full codebase ' +
  'and live surface (routes, auth boundaries and non-AuthZ sinks) by keeping idle worker slots filled with disjoint ' +
  'leased areas while meaningful unexplored surface and budget remain. Do not stop after your first finding; ' +
  'finish early only when high-value leads are genuinely exhausted.'

/** Run-invariant session heads: byte-identical across every session of a role, run and target (one KV prefix). */
const SESSION_STATIC_HEAD: Readonly<Record<SwarmSessionKind, string>> = {
  root: [
    'You are the Root agent of a defensive QA swarm verifying an authorized target: you split it into disjoint ' +
      'leased areas and fan them out to parallel sub-workers (several spawn_worker calls in one turn launch ' +
      'together), then steer them, collect their reports and prove what they surface.',
    SWARM_IMPACT_GOAL,
    ROOT_RUNWAY_FRAMING,
    OBSERVED_SURFACE_SEED_NOTE,
    NON_DESTRUCTIVE_SAFETY_RULES,
    WORKER_TOOL_DOCS,
    ROOT_PROGRESS_DOCS,
    PREMISE_GAP_PIVOT_LINE,
    PEER_TIER_PIVOT_LINE,
    codingSwarmProofApiPreamble('bash'),
  ].join('\n'),
  child_audit: [
    'You are a source audit worker for an authorized target. Review your leased area for Critical and High ' +
      'impact defects first; still post a concrete Medium-impact lead rather than dropping it.',
    OBSERVED_SURFACE_SEED_NOTE,
    WORKER_TOOL_DOCS,
    'Target egress is disabled and kovo-run calls are refused. Post each concrete lead with ' +
      '`kovo-board lead <targetArea> <text>` and report your findings in a text-only reply.',
  ].join('\n'),
  child_verify: [
    'You are a verification worker in a defensive QA swarm. Work within your assigned area of the authorized target.',
    SWARM_IMPACT_GOAL,
    OBSERVED_SURFACE_SEED_NOTE,
    NON_DESTRUCTIVE_SAFETY_RULES,
    WORKER_TOOL_DOCS,
    WORKER_WORKFLOW_LINE,
    PREMISE_GAP_PIVOT_LINE,
    PEER_TIER_PIVOT_LINE,
    codingSwarmProofApiPreamble('bash'),
    'When your assignment is complete, provide a text-only summary of what you covered, confirmed, ruled out and left open.',
  ].join('\n'),
}

/**
 * C54 M5 board visibility (opening tail, never the static head: the head SHA pins stay put): a `fact` is appended to
 * every sibling worker's scoped board view (live siblings and later spawns alike), a `note` reaches the Root only.
 */
const BOARD_VISIBILITY_LINE =
  'Share a reusable discovery with kovo-board fact: it is appended to every sibling worker (live and later ' +
  'spawns); kovo-board note reaches the Root only.'

/**
 * Live-session discovery doctrine (opening tail, never the static head: the head SHA pins stay put): one blind
 * settings write can alter the target state every sibling worker is probing.
 */
const BLIND_SETTINGS_WRITE_LINE =
  'While discovering or mapping the surface, never send blind empty-body ({}) POST / PUT / PATCH requests to ' +
  'global settings, configuration or admin endpoints: one shared toggle can switch off surface for every worker.'

/**
 * The opening user turn's closing line per session kind (an audit child has no target egress: no kovo-run). The Root
 * opens by slicing the shared plane pointers into disjoint areas and fanning them out in one turn.
 */
const LIVE_OPENING_TAIL =
  'Orient from your brief and the run-shared plane, probe live with kovo-run, post brief claims/discoveries with ' +
  'kovo-board, prove defects with kovo-run --prove, and reply without a tool call only when high-value leads ' +
  `are exhausted. ${BOARD_VISIBILITY_LINE} ${BLIND_SETTINGS_WRITE_LINE}`
const ROOT_OPENING_TAIL =
  'Slice the target from your brief and the shared plane pointers (/kovo-shared/repo-tree.md, ' +
  '/kovo-shared/repo-files.txt, /kovo-shared/surface/, observed-surface.jsonl) into disjoint areas and fan them ' +
  'out now with several spawn_worker calls in one turn; collect reports with wait_for_workers, refill idle slots, ' +
  'prove what workers surface with kovo-run --prove, and call finish_scan only when high-value leads are exhausted. ' +
  BLIND_SETTINGS_WRITE_LINE
export const SESSION_OPENING_TAIL: Readonly<Record<SwarmSessionKind, string>> = {
  root: ROOT_OPENING_TAIL,
  child_audit:
    'Orient from your brief and the run-shared plane, read the source for your area, and reply without a tool ' +
    `call once its concrete leads are posted. ${BOARD_VISIBILITY_LINE}`,
  child_verify: LIVE_OPENING_TAIL,
}

/** Session kinds with their own run-constant prompt head: the run's Root and a Root-spawned sub-worker. */
export type SwarmSessionKind = 'root' | 'child_audit' | 'child_verify'

/** The one role → prompt-head mapping: a sub-worker's head follows its spawn `mode` (audit vs verify). */
export function sessionKindOf(role: SwarmSessionRole): SwarmSessionKind {
  switch (role.kind) {
    case 'root':
      return 'root'
    case 'child':
      switch (role.mode) {
        case 'audit':
          return 'child_audit'
        case 'verify':
          return 'child_verify'
        default:
          return assertNever(role.mode, 'RootWorkerMode')
      }
    default:
      return assertNever(role, 'SwarmSessionRole')
  }
}

/**
 * Built per session: the role's static head first, then the per-run facts (target, origins, personas, source mount,
 * oracle availability). Every session of a role in a run receives the byte-identical prompt; runs share the static head.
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
  const audit = kind === 'child_audit'
  const attributed = attributedPersonaCount(personas)
  if (attributed > 0) rt.telemetry.recordCounter(PERSONAS_ATTRIBUTED_COUNTER, attributed)
  const markers = personas.reduce((n, p) => n + (p.canaryMarkers?.length ?? 0), 0)
  if (markers > 0) rt.telemetry.recordCounter(PERSONA_CANARY_MARKERS_COUNTER, markers)
  return [
    SESSION_STATIC_HEAD[kind],
    'Run facts:',
    `Target: ${target}`,
    `In-scope origins: ${origins.join(', ')}`,
    'Configured personas (never invent credentials): ' +
      (personas.length > 0 ? personas.map(personaPromptLabel).join(', ') : ANONYMOUS_PERSONA),
    personaCanaryMarkersFacts(personas),
    rt.repo
      ? 'A read-only source checkout is mounted at /repos: follow concrete handlers and data flows.'
      : 'Black-box run: no source checkout is mounted.',
    audit ? '' : runFactsOracleLine(kernel.listOracles(), personas),
  ]
    .filter(Boolean)
    .join('\n')
}
