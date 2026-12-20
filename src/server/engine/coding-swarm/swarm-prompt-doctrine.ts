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
import { personaCapabilityVerdicts } from '../../verify/coding-prove/prove-host.ts'
import type { SwarmSessionRole } from './root-session.ts'
import { renderWorkerProgressLegend } from './host-facts.ts'
import { assertNever } from './seam-contracts.ts'
import { codingSwarmProofApiPreamble, type SwarmFloorPersona } from './swarm-floor.ts'
import type { SwarmModelRole } from './swarm-llm-types.ts'
/** Part 1 — the one-sentence goal. */
export const SWARM_IMPACT_GOAL =
  'Goal: find and prove the Critical and High impact defects of the authorized target first, settled by the ' +
  'confirmation-kernel oracles listed below, before any informational noise; a real Medium-impact defect you ' +
  'can already reproduce is still worth proving, never dropped for its severity alone.'

/** Part 2 — the host surface digests are advisory seeds, never the whole surface. */
export const OBSERVED_SURFACE_SEED_NOTE =
  '/kovo-shared: host run indices (advisory seeds); /kovo-shared/README.md has schemas + jq/rg.'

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
- bash: rg / jq / sed -n / ls / find over /repos (white-box source), /kovo-scratch (your spills, browser HARs) and
  the read-only run-shared plane /kovo-shared.`

/**
 * Post-confirm escalation (C82 W2-P; static head of the live-proving `root` / `child_verify` sessions only, never
 * `child_audit`): names only shipped host surfaces and stays run-invariant (Harness Law 1: no target/run data).
 */
export const POST_CONFIRM_ESCALATION_LINE =
  'A confirmed proof is a foothold, not an endpoint: read its escalation facts, the run-shared ' +
  '/kovo-shared/confirmed-findings.jsonl index and /kovo-shared/receipts/ capsules, then chain the next hop with ' +
  'kovo.chain to show the higher impact it unlocks, and re-prove that hop with ' +
  '`kovo-run --prove <oracle> --parent-receipt <id>`.'

/** Research workflow for sessions with live verification tools. */
export const WORKER_WORKFLOW_LINE =
  'Research workflow: probe live with kovo-run at the first concrete boundary before reading transitive helpers; ' +
  'submit a promising differential through the verdict channel. ' +
  'A suspect check is a hypothesis to falsify on the wire, never to dismiss from reading code alone: send a ' +
  'cheap control-vs-variant differential before ruling it out.'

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

/** Raw progress fields the Root reads on each turn. */
const ROOT_PROGRESS_DOCS = `Every [host progress] line reports left=$<usd> (<pct>%) / <sec>s (remaining budget and seconds to the deadline),
active_children, max_children, proves_run (kernel prove calls so far), confirmed (kernel confirmations),
tier0_open (tier-0 coverage obligations still owed an attempt), source_modules=<inspected>/<total> (white-box
source modules read so far), dirs_touched=<touched>/<total> (source directories with a module read),
unprobed_route_families (wire-observed route prefixes no prove has named yet), unproved_2xx_ops (operations an
anonymous persona or two or more distinct (tenant, role) strata got a 2xx on that no prove settled),
untested_strata_ops (operations missing a configured (tenant, role) stratum, or GET collections with no write
sibling sent), unprobed_routes (wire-discovered METHOD /template no explore round sent and no prove named),
notfound_only_routes (explored routes every sighting of which answered 404), prove_thrash_max=<n>(<op>) (the
operation with the most non-confirmed proves, never confirmed) and route_coverage=/kovo-shared/route-coverage.json
(the full unprovedLive2xxOps, routeStrataGaps, untouchedDirs, unprobedRoutes, notFoundOnlyRoutes and thrashRoutes
lists; jq it).`

/** Static Root mission framing (C49 Move 6B): the run's `$` / time runway is for full-surface coverage. */
export const ROOT_RUNWAY_FRAMING =
  'You have a dedicated $ / time runway, reported every turn in [host progress]: use it to cover the full codebase ' +
  'and live surface (routes, auth boundaries and non-AuthZ sinks) by keeping idle worker slots filled with disjoint ' +
  'leased areas while meaningful unexplored surface and budget remain. Do not stop after your first finding; ' +
  'before finishing as verified while runway remains, check the untouched dirs_touched, tier0_open and ' +
  'unprobed_route_families.'

/** Run-invariant session heads: byte-identical across every session of a role, run and target (one KV prefix). */
const SESSION_STATIC_HEAD: Readonly<Record<SwarmSessionKind, string>> = {
  root: [
    'You are the Root agent of a defensive QA swarm verifying an authorized target: you split it into disjoint ' +
      'leased areas and fan them out to parallel sub-workers (several spawn_worker calls in one turn launch ' +
      'together), then steer them, collect their reports and prove what they surface.',
    SWARM_IMPACT_GOAL,
    ROOT_RUNWAY_FRAMING,
    NON_DESTRUCTIVE_SAFETY_RULES,
    WORKER_TOOL_DOCS,
    ROOT_PROGRESS_DOCS,
    POST_CONFIRM_ESCALATION_LINE,
    codingSwarmProofApiPreamble('bash'),
  ].join('\n'),
  child_audit: [
    'You are a source audit worker for an authorized target. Review your leased area for Critical and High ' +
      'impact defects first; still post a concrete Medium-impact lead rather than dropping it.',
    OBSERVED_SURFACE_SEED_NOTE,
    NON_DESTRUCTIVE_SAFETY_RULES,
    WORKER_TOOL_DOCS,
    codingSwarmProofApiPreamble('bash'),
    'Work source-first: post each concrete lead with `kovo-board lead <targetArea> <text>`, check or prove it with ' +
      'kovo-run when a cheap differential settles it, and report your findings in a text-only reply.',
  ].join('\n'),
  child_verify: [
    'You are a verification worker in a defensive QA swarm. Work within your assigned area of the authorized target.',
    SWARM_IMPACT_GOAL,
    OBSERVED_SURFACE_SEED_NOTE,
    NON_DESTRUCTIVE_SAFETY_RULES,
    WORKER_TOOL_DOCS,
    WORKER_WORKFLOW_LINE,
    POST_CONFIRM_ESCALATION_LINE,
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

/** Boundary-strata doctrine (opening tail, never the static head): one persona's refusal settles one stratum only. */
const BOUNDARY_STRATA_LINE =
  'A 403/404 for one persona settles only its (tenant, role) stratum: test every distinct configured boundary ' +
  '(cross-tenant peer, intra-tenant lower role, intermediate cross-tenant role) and write siblings ' +
  '(POST/PUT/PATCH/DELETE) of discovered collections before ruling a surface guarded; ' +
  'read a route across every stratum in one round with ' +
  '`await Promise.all(kovo.users.all.map(u => u.fetch(url)))`.'

/** Redirect-sink doctrine (opening tail): an open redirect / returnTo sink often answers only a signed-in session. */
const SIGNED_IN_REDIRECT_LINE =
  'On redirect / returnTo / next sinks, send the minted redirect canary as each signed-in persona too, not only ' +
  'anonymous: post-login and account flows often redirect only an authenticated session.'

/** White-box twin doctrine (run facts of a source-mounted run only): one scoped call site implies unscoped twins. */
const UNSCOPED_TWIN_LINE =
  "Once you identify the app's scoping primitive (a scoped-vs-unscoped finder, a policy / voter class), rg /repos " +
  'for its unscoped twins and probe every handler calling the unscoped one.'

/** Unproved-2xx doctrine (opening tail): a live non-owner 2xx is settled by a prove, and the spill lists the rest. */
const UNPROVED_2XX_LINE =
  'Settle every non-owner or lower-privilege live 2xx via kovo-run --prove before moving on; before calling ' +
  'finish_scan with runway left, inspect /kovo-shared/route-coverage.json for unprovedLive2xxOps, ' +
  'routeStrataGaps and untouchedDirs.'

/**
 * The opening user turn's closing line per session kind (an audit child reads source first, then probes). The Root
 * opens by slicing the shared plane pointers into disjoint areas and fanning them out in one turn.
 */
const LIVE_OPENING_TAIL =
  'Act on your brief, the /kovo-shared/README.md indices and your latest [r<N>] round: prove a differential a ' +
  'round already shows (kovo-run --prove <oracle> --from r<N>), else probe live with kovo-run (kovo.diff compares ' +
  'personas; user.loginAs adds a principal); post claims/discoveries ' +
  'with kovo-board; reply without a tool call once high-value leads are exhausted. ' +
  `${BOARD_VISIBILITY_LINE} ${BLIND_SETTINGS_WRITE_LINE} ${BOUNDARY_STRATA_LINE} ${SIGNED_IN_REDIRECT_LINE} ` +
  `${UNPROVED_2XX_LINE}\n` +
  renderWorkerProgressLegend()
const ROOT_OPENING_TAIL =
  'Your orientation card already slices the target: make THIS turn several spawn_worker calls in one turn (one ' +
  'disjoint area each), with no bash read first; each brief names the plane slice its worker reads ' +
  '(/kovo-shared/repo-tree.md, /kovo-shared/repo-files.txt, observed-surface.jsonl). Then collect reports with ' +
  'wait_for_workers, refill idle slots and prove what workers surface with kovo-run --prove. ' +
  `${BLIND_SETTINGS_WRITE_LINE} ${BOUNDARY_STRATA_LINE} ${SIGNED_IN_REDIRECT_LINE} ${UNPROVED_2XX_LINE}`
export const SESSION_OPENING_TAIL: Readonly<Record<SwarmSessionKind, string>> = {
  root: ROOT_OPENING_TAIL,
  child_audit:
    'Read the source for your area now. ' +
    'Post each concrete lead the moment you find it so verifiers can pick it up while you keep reading. ' +
    `Reply without a tool call once your concrete leads are posted. ${BOARD_VISIBILITY_LINE}`,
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
 * Dual-role routing: the immutable model role of a session kind, derived once per worker from its run-constant role
 * (never per turn: one serving pool per conversation keeps the provider KV prefix invariant). A source audit session
 * (source-first: deep reasoning over source) rides the run's reasoning pool; the Root and live verification
 * sessions ride the default pool. With no distinct reasoning pool bound, both roles are served identically.
 */
export function modelRoleOf(kind: SwarmSessionKind): SwarmModelRole {
  switch (kind) {
    case 'child_audit':
      return 'reasoning'
    case 'root':
    case 'child_verify':
      return 'default'
    default:
      return assertNever(kind, 'SwarmSessionKind')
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
  const attributed = attributedPersonaCount(personas)
  if (attributed > 0) rt.telemetry.recordCounter(PERSONAS_ATTRIBUTED_COUNTER, attributed)
  return [
    SESSION_STATIC_HEAD[kind],
    'Run facts:',
    `Target: ${target}`,
    `In-scope origins: ${origins.join(', ')}`,
    'Configured personas (never invent credentials): ' +
      (personas.length > 0 ? personas.map(personaPromptLabel).join(', ') : ANONYMOUS_PERSONA),
    rt.repo
      ? `A read-only source checkout is mounted at /repos. ${UNSCOPED_TWIN_LINE}`
      : 'Black-box run: no source checkout is mounted.',
    runFactsOracleLine(kernel.listOracles(), personas),
  ]
    .filter(Boolean)
    .join('\n')
}
