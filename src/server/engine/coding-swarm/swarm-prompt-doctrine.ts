/**
 * Operator-approved Bitter-Lesson prompt structure (`BITTER-LESSON-PROMPTS: a`) shared by the Root and sub-worker
 * sessions of the production coding swarm (`coding-swarm-coordinator`, `coordinator-prompts.ts`). Four parts, all
 * run-constant text (KV-prefix stable) — never a ranked checklist, a protocol / framework hunting hint or a tenancy-only
 * bias; the model decides what to do from raw host facts:
 *
 *   1. Goal — one sentence: Critical / High impact defects over low-impact or informational noise.
 *   2. Scope & personas — rendered per run into the opening facts; {@link OBSERVED_SURFACE_SEED_NOTE} is its one
 *      universal sentence about the observed-surface seed.
 *   3. Non-destructive safety rules.
 *   4. Tools + the canonical kernel oracle catalog (rendered by each engine from `describeOracles()`) + raw host
 *      telemetry; each research-workflow line lives once, in its recipient's system prompt (never repeated in briefs).
 *
 * `buildWorkerSystemPrompt` (C44; C47-MWPI W1-S4) is the ONE session system prompt of the production swarm: every
 * session of a role (the Root, a Root-spawned sub-worker, a checkpoint reset) opens with the same byte-identical
 * prompt, and its run-invariant static head (goal, safety, tools, Script API; the Root adds its control tools) precedes
 * every per-run fact (target, origins, personas, oracles), so that head is byte-identical across runs and targets too.
 */
import type { KovoScanRuntime } from '../../core/ports/kovo-scan-runtime.ts'
import {
  resolveOracleRoute,
  tenancyRouteForMethod,
} from '../../verify/coding-prove/prove-oracle-routing.ts'
import { codingSwarmProofApiPreamble, type SwarmFloorPersona } from './swarm-floor.ts'
/** Part 1 — the one-sentence goal. */
export const SWARM_IMPACT_GOAL =
  'Goal: find and prove the Critical and High impact defects of the authorized target, settled by the ' +
  'confirmation-kernel oracles listed below, before any low-impact or informational noise.'

/** Part 2 — the host surface digests are advisory seeds, never the whole surface. */
export const OBSERVED_SURFACE_SEED_NOTE =
  'observed-surface.jsonl, /surface/ and the wire index are advisory seeds, not complete.'

/** Part 3 — non-destructive safety rules. */
export const NON_DESTRUCTIVE_SAFETY_RULES = `\
Safety (non-destructive, authorized scope only):
- act only inside the authorized scope: the in-scope origins and configured personas of your run facts;
- never delete, overwrite or corrupt pre-existing records you did not mint / create yourself;
- no flooding, load or denial-of-service traffic: every live request is a benign control-vs-variant differential;
- only the host confirmation-kernel verdict counts as a finding (never self-assert one).`

/** Part 4 — what every session can do (the Root and every sub-worker run it in their own workspace). */
export const WORKER_TOOL_DOCS = `\
Worker tools (the Root and every sub-worker have them in their own workspace):
- bash: rg / jq / sed -n / ls / find over /repos (white-box source mount), /kovo-scratch (your spilled outputs and
  browser HAR captures) and the run-shared read-only plane /kovo-shared (wire-index.jsonl browser frames, bundles/
  page bundles, observed-surface.jsonl, and on white-box runs repo-tree.md + repo-files.txt) every worker shares.
- kovo-run (one explore round of a kovo.* script: kovo.get / kovo.http / kovo.fetchPageBundles / kovo.browser /
  kovo.ws; never settles) and kovo-run --prove <oracle> --mode <mode> (kernel verdict): host builtins of bash.
- kovo-board fact <text> | kovo-board lead <area> <text>: the shared SwarmBoard (facts, leads, kernel confirmations).`

/** Research workflow: every session (the Root and its sub-workers). */
export const WORKER_WORKFLOW_LINE =
  'Research workflow: probe live with kovo-run at the first concrete boundary before reading transitive helpers; ' +
  'escalate a promising differential straight to kovo-run --prove.'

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
 * The `Run facts:` oracle line: on an attested `< 2`-tenant topology the cross-tenant mutation oracles are omitted
 * (named, so the omission is a stated fact); the cross-tenant read (incl. its unauthenticated control) stays.
 */
function runFactsOracleLine(
  oracles: readonly string[],
  personas: readonly SwarmFloorPersona[],
): string {
  const tenants = attestedTenantCount(personas)
  const omitted = tenants !== null && tenants < 2 ? oracles.filter(isCrossTenantMutationOracle) : []
  const kept = oracles.filter(o => !omitted.includes(o))
  const line = `Confirmation-kernel oracles: ${kept.length > 0 ? kept.join(', ') : 'none registered'}`
  return omitted.length > 0
    ? `${line} (omitted, personas attest ${tenants} tenant(s): ${omitted.join(', ')})`
    : line
}

/** The Root's control tools (Root sessions only; schemas: `coordinator-tool-surface.ts`). */
export const ROOT_CONTROL_TOOL_DOCS = `\
Root control tools (you also run bash, kovo-run and kovo-board yourself):
- spawn_worker({ mode, area, brief }): one sub-worker on a path-prefix area lease. mode=audit reads source only
  (kovo-run is refused: zero target egress); mode=verify probes and proves live. Refused with raw [host facts] when
  no sub-worker slot is free (max_children may be 0) or the area overlaps a held lease.
- wait_for_workers({ waitSec? }): the next worker report / board event or a host heartbeat, as raw JSON facts.
- message_worker({ workerId, message }): a targeted board note the worker reads before its next turn.
- finish_scan({ disposition, summary }): the ONLY end of the scan (verified | inconclusive | budget | deadline);
  in-flight sub-workers are awaited. A reply without a tool call never ends the scan. While budget and time remain,
  the first finish_scan answers once with raw [host facts] instead; calling finish_scan again always finishes.
Every [host progress] line also reports left=$<usd> (<pct>%) / <sec>s (remaining budget and seconds to the deadline),
active_children, max_children, proves_run (kernel prove calls so far), confirmed (kernel confirmations),
tier0_open (tier-0 coverage obligations still owed an attempt) and source_modules=<inspected>/<total> (white-box
source modules read so far).`

/** Static Root mission framing (C49 Move 6B): the run's `$` / time runway is for full-surface coverage. */
export const ROOT_RUNWAY_FRAMING =
  'You have a dedicated $ / time runway, reported every turn in [host progress]: use it to cover the full codebase ' +
  'and live surface (routes, auth boundaries and non-AuthZ sinks) while meaningful unexplored surface and budget ' +
  'remain. Do not stop after your first finding; finish early only when high-value leads are genuinely exhausted.'

/** Run-invariant session heads: byte-identical across every session of a role, run and target (one KV prefix). */
const SESSION_STATIC_HEAD: Readonly<Record<SwarmSessionKind, string>> = {
  root: [
    'You are the Root agent of a defensive QA swarm verifying an authorized target: you inspect, probe and prove ' +
      'directly, and may delegate leased areas to sub-workers.',
    SWARM_IMPACT_GOAL,
    ROOT_RUNWAY_FRAMING,
    OBSERVED_SURFACE_SEED_NOTE,
    NON_DESTRUCTIVE_SAFETY_RULES,
    WORKER_TOOL_DOCS,
    ROOT_CONTROL_TOOL_DOCS,
    WORKER_WORKFLOW_LINE,
    codingSwarmProofApiPreamble('bash'),
  ].join('\n'),
  child: [
    'You are one autonomous worker in a concurrent defensive QA swarm verifying an authorized target.',
    SWARM_IMPACT_GOAL,
    OBSERVED_SURFACE_SEED_NOTE,
    NON_DESTRUCTIVE_SAFETY_RULES,
    WORKER_TOOL_DOCS,
    WORKER_WORKFLOW_LINE,
    codingSwarmProofApiPreamble('bash'),
  ].join('\n'),
}

/** Session kinds with their own run-constant prompt head: the run's Root and a Root-spawned sub-worker. */
export type SwarmSessionKind = 'root' | 'child'

/**
 * Built per session: the role's static head first, then the per-run facts (target, origins, personas, mode,
 * oracles). Every session of a role in a run receives the byte-identical prompt; runs share the static head.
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
  const oracles = kernel.listOracles()
  const attributed = attributedPersonaCount(personas)
  if (attributed > 0) rt.telemetry.recordCounter(PERSONAS_ATTRIBUTED_COUNTER, attributed)
  return [
    SESSION_STATIC_HEAD[kind],
    'Run facts:',
    `Target: ${target}`,
    `In-scope origins: ${origins.join(', ')}`,
    'Configured personas (never invent credentials): ' +
      (personas.length > 0 ? personas.map(personaPromptLabel).join(', ') : 'anonymous'),
    rt.repo
      ? 'A read-only source checkout is mounted at /repos: follow concrete handlers and data flows.'
      : 'Black-box run (no source): resolve live routes and state flows with kovo-run.',
    runFactsOracleLine(oracles, personas),
  ].join('\n')
}
