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
 *      telemetry; the two universal research-workflow lines close the Coordinator prompt and the worker brief.
 *
 * `buildWorkerSystemPrompt` (C44 cutover) is the ONE worker system prompt of the production swarm: every worker
 * session (Solo-Lead, Coordinator-spawned worker, checkpoint reset) opens with the same byte-identical prefix.
 */
import type { KovoScanRuntime } from '../../core/ports/kovo-scan-runtime.ts'
import { codingSwarmProofApiPreamble, type SwarmFloorPersona } from './swarm-floor.ts'
/** Part 1 — the one-sentence goal. */
export const SWARM_IMPACT_GOAL =
  'Goal: find and prove, through the host confirmation kernel, the Critical and High impact defects of the ' +
  'authorized target (unauthorized cross-tenant data access or mutation, privilege escalation, authentication ' +
  'bypass, arbitrary code / template / query execution, outbound server-side fetch settled via oob_custody, arbitrary ' +
  'file read / write) before any low-impact or informational noise.'

/** Part 2 — the observed-surface digest is a seed, never the whole surface. */
export const OBSERVED_SURFACE_SEED_NOTE =
  'observed-surface.jsonl is only an initial seed: apps also expose server-rendered pages, forms, search, RPC / ' +
  'actions and websockets, discoverable with kovo.browser / kovo.get / the /repos source mount.'

/** Part 3 — non-destructive safety rules. */
export const NON_DESTRUCTIVE_SAFETY_RULES = `\
Safety (non-destructive, authorized scope only):
- act only inside the authorized scope: the in-scope origins and configured personas of the opening facts;
- never delete, overwrite or corrupt pre-existing records you did not mint / create yourself;
- no flooding, load or denial-of-service traffic: every live request is a benign control-vs-variant differential;
- only the host confirmation-kernel verdict counts as a finding (never self-assert one).`

/** `kovo.adopt` SDK rules (the exact host refusals: non-JSON responses and minted values). */
export const KOVO_ADOPT_RULE =
  "kovo.adopt(res, '/id' | '/data/0/id') takes an RFC 6901 pointer relative to the JSON response root (no '/json' " +
  'prefix) and parses JSON responses only (for an XML / text response send Accept: application/json or omit ' +
  "kovo.adopt). It binds a baseline-id read only without kovo.mint('victimCanary') (a minted seed shadows it) or " +
  'with --mode secondary_fk_write, and is omitted when a minted handle already names the object (the handle ' +
  'already carries host custody).'

/** Part 4 — what every spawned worker can do (the Coordinator plans against it; workers run it). */
export const WORKER_TOOL_DOCS = `\
Worker tools (every spawned worker has them in its own workspace):
- bash: rg / jq / sed -n / ls / find over /repos (white-box source mount), /kovo-scratch (your spilled outputs and
  browser HAR captures) and the run-shared read-only plane /kovo-shared (wire-index.jsonl browser frames, bundles/
  page bundles, observed-surface.jsonl, and on white-box runs repo-tree.md + repo-files.txt) every worker shares.
- kovo-run <<'EOF' ... EOF: one explore round of a kovo.* script (kovo.get / kovo.http / kovo.fetchPageBundles /
  kovo.browser / kovo.ws); it prints every recorded exchange and never settles anything.
- kovo-run --prove <oracle> --mode <mode> [--from r<N>]: two fresh isolated rounds settled ONLY by the kernel.
- kovo-board fact <text> | kovo-board lead <area> <text>: the shared SwarmBoard (facts, leads, kernel confirmations).
- ${KOVO_ADOPT_RULE}`

/** Research workflow (a): the Coordinator's two universal lines (orient fast + fill slots; workers probe live). */
export const COORDINATOR_WORKFLOW_LINE =
  'Research workflow: orient in 2-4 quick turns, then spawn initial workers immediately to fill idle slots across ' +
  'distinct surfaces and vulnerability classes rather than running 25+ solo bash calls while slots sit idle.\n' +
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
  'browserExchanges, live2xx, live3xx, live4xx }; wait_for_workers also wakes on a physical host heartbeat; ' +
  'a worker that exits without final text ' +
  'reports summary empty_exit (...), i.e. unfinished work. Plan against these facts yourself.'

/** The host facts needed to build the run-constant worker prefix. */
export interface WorkerPromptRuntime {
  readonly allowedOrigins?: KovoScanRuntime['allowedOrigins']
  readonly personas?: readonly SwarmFloorPersona[]
  readonly repo: KovoScanRuntime['repo']
  readonly kernel: Pick<KovoScanRuntime['kernel'], 'listOracles' | 'runProofScript'>
}

/** `id`, its unauthenticated mark, and the origins it is scoped to (the broker refuses it elsewhere). */
export function personaPromptLabel(p: SwarmFloorPersona): string {
  const scope = p.originAllowlist ? ` [origins: ${p.originAllowlist.join(' ') || 'none'}]` : ''
  return `${p.id}${p.authenticated ? '' : ' (unauthenticated)'}${scope}`
}

/** Built per worker session from run-constant facts: every worker of a run receives the byte-identical prefix. */
export function buildWorkerSystemPrompt(rt: WorkerPromptRuntime, target: string): string {
  const personas = rt.personas ?? []
  const origins = rt.allowedOrigins ?? [new URL(target).origin]
  const oracles = rt.kernel.listOracles?.() ?? []
  return [
    'You are one autonomous worker in a concurrent defensive QA swarm verifying an authorized target.',
    SWARM_IMPACT_GOAL,
    `Target: ${target}`,
    `In-scope origins: ${origins.join(', ')}`,
    'Configured personas (never invent credentials): ' +
      (personas.length > 0 ? personas.map(personaPromptLabel).join(', ') : 'anonymous'),
    `Confirmation-kernel oracles: ${oracles.length > 0 ? oracles.join(', ') : 'see the script API below'}`,
    OBSERVED_SURFACE_SEED_NOTE,
    rt.repo
      ? 'A read-only source checkout is mounted at /repos: follow concrete handlers and data flows.'
      : 'Black-box run (no source): resolve live routes and state flows with kovo-run.',
    NON_DESTRUCTIVE_SAFETY_RULES,
    WORKER_TOOL_DOCS,
    WORKER_WORKFLOW_LINE,
    codingSwarmProofApiPreamble(rt.kernel.runProofScript ? 'bash' : 'brief'),
  ].join('\n')
}
