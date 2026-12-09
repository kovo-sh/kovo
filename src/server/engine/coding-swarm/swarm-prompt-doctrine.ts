/**
 * Operator-approved Bitter-Lesson prompt structure (`BITTER-LESSON-PROMPTS: a`) shared by the Coordinator prompts and
 * worker briefs of the production coding swarm (`coding-swarm-coordinator`, `coordinator-prompts.ts`). Four parts, all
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
 * `buildWorkerSystemPrompt` (C44 cutover) is the ONE worker system prompt of the production swarm: every worker
 * session (Solo-Lead, Coordinator-spawned worker, checkpoint reset) opens with the same byte-identical prompt, and its
 * run-invariant static head (goal, safety, tools, Script API) precedes every per-run fact (target, origins, personas,
 * oracles), so that head is byte-identical across runs and targets too (cross-run KV-cache reuse).
 */
import type { KovoScanRuntime } from '../../core/ports/kovo-scan-runtime.ts'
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

/** Part 4 — what every spawned worker can do (the Coordinator plans against it; workers run it). */
export const WORKER_TOOL_DOCS = `\
Worker tools (every spawned worker has them in its own workspace):
- bash: rg / jq / sed -n / ls / find over /repos (white-box source mount), /kovo-scratch (your spilled outputs and
  browser HAR captures) and the run-shared read-only plane /kovo-shared (wire-index.jsonl browser frames, bundles/
  page bundles, observed-surface.jsonl, and on white-box runs repo-tree.md + repo-files.txt) every worker shares.
- kovo-run (one explore round of a kovo.* script: kovo.get / kovo.http / kovo.fetchPageBundles / kovo.browser /
  kovo.ws; never settles) and kovo-run --prove <oracle> --mode <mode> (kernel verdict): host builtins of bash.
- kovo-board fact <text> | kovo-board lead <area> <text>: the shared SwarmBoard (facts, leads, kernel confirmations).`

/** Research workflow (a): the Coordinator's universal lines (raw-telemetry orientation; workers probe live). */
export const COORDINATOR_WORKFLOW_LINE =
  'Research workflow: workers do all live work; idle slots are unused capacity. Monitor idle_slot_seconds and ' +
  "each worker's readsSinceLiveProbe.\n" +
  'Workers probe live via kovo-run and escalate to kovo-run --prove as soon as they spot a concrete boundary.\n' +
  "When a worker's facts show many sourceReads with liveProbes: 0, message_worker it to resolve live IDs and " +
  'probe via kovo-run now. A growing readsSinceLiveProbe after earlier probes calls for the same live check.'

/** Research workflow (b): a worker. */
export const WORKER_WORKFLOW_LINE =
  'Research workflow: probe live with kovo-run at the first concrete boundary before reading transitive helpers; ' +
  'escalate a promising differential straight to kovo-run --prove.'

/** Raw host telemetry the Coordinator reads every turn (facts only: never a quota or a phase gate). */
export const COORDINATOR_TELEMETRY_DOCS =
  'Raw host telemetry: a [host progress] line with spend / budget, elapsed / deadline, slots busy, idle_slots, ' +
  'zero_worker_elapsed (only while no worker runs) and kernel prove calls per oracle; worker facts { workerId, ' +
  'area, status, turns, sourceReads, liveProbes, proveCalls, elapsedSec, readsSinceLiveProbe, ' +
  'browserExchanges, live2xx, live3xx, live4xx (non-401), live401, live5xx, liveOther, httpExchanges (the ' +
  'status buckets sum to it), probesSinceProve, unprovedDiffs (routes with a live 2xx/5xx flip or 2xx byte delta ' +
  'and no prove attempt), lastReject { oracle, reasonCode, count } }; the footer repeats the live ones per active ' +
  'worker (worker_live_facts); wait_for_workers also wakes on a physical host heartbeat; ' +
  'a worker that exits without final text ' +
  'reports summary empty_exit (...), i.e. unfinished work. Plan against these facts yourself.'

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

/** Run-invariant worker head: byte-identical across every worker, run and target (one cross-run KV prefix). */
const WORKER_STATIC_HEAD: string = [
  'You are one autonomous worker in a concurrent defensive QA swarm verifying an authorized target.',
  SWARM_IMPACT_GOAL,
  OBSERVED_SURFACE_SEED_NOTE,
  NON_DESTRUCTIVE_SAFETY_RULES,
  WORKER_TOOL_DOCS,
  WORKER_WORKFLOW_LINE,
  codingSwarmProofApiPreamble('bash'),
].join('\n')

/**
 * Built per worker session: the static head first, then the per-run facts (target, origins, personas, mode,
 * oracles). Every worker of a run receives the byte-identical prompt; runs share the static head byte for byte.
 */
export function buildWorkerSystemPrompt(rt: WorkerPromptRuntime, target: string): string {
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
    WORKER_STATIC_HEAD,
    'Run facts:',
    `Target: ${target}`,
    `In-scope origins: ${origins.join(', ')}`,
    'Configured personas (never invent credentials): ' +
      (personas.length > 0 ? personas.map(personaPromptLabel).join(', ') : 'anonymous'),
    rt.repo
      ? 'A read-only source checkout is mounted at /repos: follow concrete handlers and data flows.'
      : 'Black-box run (no source): resolve live routes and state flows with kovo-run.',
    `Confirmation-kernel oracles: ${oracles.length > 0 ? oracles.join(', ') : 'none registered'}`,
  ].join('\n')
}
