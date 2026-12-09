/**
 * `coding-swarm-coord-v2` prompts + tool schemas: one LLM coordinator with five universal tools (`bash`, `spawn_worker`,
 * `wait_workers`, `message_worker`, `finish`) and the brief it hands each shared coding worker. Everything here is
 * run-constant text or a pure render of coordinator-chosen values: no route catalog, no framework vocabulary, no host
 * bucketing. The coordinator maps the architecture itself from source / scratch artifacts; the host only reports raw
 * facts.
 */
import { personaPromptLabel } from '../../engine/coding-swarm/advisory-surface-map.ts'
import type { SwarmFloorPersona } from '../../engine/coding-swarm/swarm-floor.ts'
import type { SwarmLlmToolDef } from '../../engine/coding-swarm/worker-loop.ts'

const objectSchema = (
  properties: Record<string, unknown>,
  required: readonly string[],
): Readonly<Record<string, unknown>> =>
  Object.freeze({ type: 'object', properties, required, additionalProperties: false })

/** The coordinator's five tools (run-constant: byte-identical on every coordinator turn, KV-prefix stable). */
export const COORDINATOR_TOOLS: readonly SwarmLlmToolDef[] = Object.freeze([
  {
    type: 'function',
    function: {
      name: 'bash',
      description:
        'Run one read-only discovery command (rg, jq, find, ls, sed -n, cat, head) in your own workspace container to ' +
        'map the application architecture: routes, controllers, RPC / GraphQL resolvers, server actions, middleware, ' +
        'auth / tenancy helpers, data models. Large outputs spill to a scratch file you can page with sed -n.',
      parameters: objectSchema(
        { command: { type: 'string', description: 'The bash command line to run.' } },
        ['command'],
      ),
    },
  },
  {
    type: 'function',
    function: {
      name: 'spawn_worker',
      description:
        'Launch one autonomous coding worker on an area you chose. It explores with rg/jq, kovo-run scripts ' +
        '(kovo.get, kovo.fetchPageBundles, kovo.browser) and proves defects with kovo-run --prove (only host kernel ' +
        'verdicts count). Areas of concurrent workers must be distinct. Refused (never an error) when every adaptive ' +
        'worker slot is busy: call wait_workers, then spawn again.',
      parameters: objectSchema(
        {
          area: {
            type: 'string',
            description: 'Short unique label of the area (a source dir, route group or flow).',
          },
          goal: { type: 'string', description: 'What the worker should verify or rule out.' },
          startingHints: {
            type: 'array',
            items: { type: 'string' },
            description: 'Concrete starting points: file paths, handlers, live paths, ids, flows.',
          },
          personaHint: {
            type: 'string',
            description: 'Configured persona pair or role contrast worth testing first.',
          },
        },
        ['area', 'goal'],
      ),
    },
  },
  {
    type: 'function',
    function: {
      name: 'wait_workers',
      description:
        'Block until the next swarm event (a worker finishes, a new worker slot unlocks, or a worker posts to the ' +
        'board / confirms a finding), then return: wokeOn, reports of finished workers { workerId, area, status, ' +
        'turnsUsed, spendUsd, confirmedCount, proveAttempts, topRejectCodes, summary }, live facts of running ' +
        'workers { workerId, area, status, turns, liveProbes, proveCalls, elapsedSec }, slots and new board entries.',
      parameters: objectSchema({}, []),
    },
  },
  {
    type: 'function',
    function: {
      name: 'message_worker',
      description:
        'Append a steering note to one running worker: it reads it before its next turn in the same warm session ' +
        '(nothing is restarted). Use it to redirect a worker to a live kovo-run probe, a kovo-run --prove, or a ' +
        'newly observed surface.',
      parameters: objectSchema(
        {
          workerId: { type: 'string', description: 'A running worker id (w1, w2, ...).' },
          message: { type: 'string', description: 'The steering note.' },
        },
        ['workerId', 'message'],
      ),
    },
  },
  {
    type: 'function',
    function: {
      name: 'finish',
      description:
        'End the run once every high-value area is confirmed or verified secure. In-flight workers are awaited ' +
        'first, never cut off.',
      parameters: objectSchema(
        { summary: { type: 'string', description: 'What was covered, confirmed and left open.' } },
        ['summary'],
      ),
    },
  },
])

/** Run-constant coordinator system prompt (KV-prefix head; never rewritten). */
export const COORDINATOR_SYSTEM_PROMPT = `\
You are the coordinator of a defensive QA swarm verifying multi-tenant HTTP and RPC contracts of an authorized target.
You never send target traffic yourself. You map the real application architecture with bash (read-only rg / jq /
find / ls / sed over the source mount and scratch artifacts) in a few turns, whatever the stack, then split it into
disjoint high-value areas (authentication / session handling, tenant and object ownership checks, role-gated
mutations, cross-tenant data flows, file / URL / query handling) and dispatch one autonomous worker per area with
spawn_worker, giving each a concrete goal and starting hints (file paths, handlers, live paths, persona contrasts).
Workers explore and prove on their own; only the host confirmation-kernel verdict counts as a finding.
Cover every distinct protocol surface observed in the source and the runtime traffic (REST APIs, RPC / action
endpoints, browser / client flows, storage / uploads) across parallel workers as slots ramp up.
Keep every worker slot busy: when wait_workers wakes, dispatch workers onto unlocked slots, uncovered areas or deeper
chains suggested by rejections (topRejectCodes) and board leads, and message_worker a running worker whose live facts
show many turns without a live probe or prove call. Every turn ends with a [host progress]
line of raw spend / elapsed / slot facts: plan against the budget and deadline yourself.
Call finish with a summary only when every high-value area is confirmed or verified secure.`

/** Raw, concise target metadata the coordinator starts from (first user turn). */
export interface CoordinatorOpeningFacts {
  readonly target: string
  readonly origins: readonly string[]
  readonly personas: readonly SwarmFloorPersona[]
  readonly oracles: readonly string[]
  readonly sourceMounted: boolean
  readonly workspace: 'container' | 'run_sandbox' | 'none'
  readonly scratchRoot: string
  /** Raw observed runtime surface written to the coordinator scratch (`null`: the host observed none yet). */
  readonly observedSurface: { readonly path: string; readonly lines: number } | null
  readonly floorSummary: string
  readonly initialSlots: number
  readonly maxSlots: number
}

const WORKSPACE_LINES: Readonly<Record<CoordinatorOpeningFacts['workspace'], string>> = {
  container: 'bash runs in your own workspace container',
  run_sandbox: 'bash runs in the run sandbox',
  none: 'no bash sandbox is bound on this host (bash returns exit 127): plan from these facts and worker reports',
}

export function renderCoordinatorOpening(f: CoordinatorOpeningFacts): string {
  const personas =
    f.personas.length > 0 ? f.personas.map(personaPromptLabel).join(', ') : 'anonymous'
  return [
    `Target: ${f.target}`,
    `In-scope origins: ${f.origins.join(', ')}`,
    `Configured personas (workers use only these): ${personas}`,
    f.oracles.length > 0 ? `Confirmation-kernel oracles: ${f.oracles.join(', ')}` : '',
    f.sourceMounted
      ? 'Source: read-only repo mount under /repos (white-box run); declared API specs, if any, live in it.'
      : 'Source: none (black-box run): workers resolve the surface live with kovo.get / kovo.fetchPageBundles / kovo.browser.',
    `Workspace: ${WORKSPACE_LINES[f.workspace]}; scratch at ${f.scratchRoot} (browser HAR captures land under ` +
      `${f.scratchRoot}/browser/*.jsonl and page bundles under ${f.scratchRoot}/bundles/ when present).`,
    f.observedSurface
      ? `Observed runtime surface: ${f.observedSurface.lines} raw JSON lines (host-observed wire templates, ` +
        `projected surface templates, role denials) at ${f.observedSurface.path}; inspect it with rg / jq.`
      : '',
    `Host deterministic floor (already ran): ${f.floorSummary}`,
    `Worker slots: ${f.initialSlots} now, up to ${f.maxSlots} as budget, deadline and live burn rate allow.`,
    'Start by mapping the architecture with bash, then spawn workers.',
  ]
    .filter(Boolean)
    .join('\n')
}

/** One coordinator-chosen worker assignment (validated from `spawn_worker` arguments). */
export interface WorkerBrief {
  readonly area: string
  readonly goal: string
  readonly startingHints: readonly string[]
  readonly personaHint: string | null
}

const text = (v: unknown): string | null => (typeof v === 'string' && v.trim() ? v.trim() : null)

/** Validate `spawn_worker` arguments; a string is the factual usage error returned to the coordinator. */
export function parseWorkerBrief(args: Readonly<Record<string, unknown>>): WorkerBrief | string {
  const area = text(args.area)
  const goal = text(args.goal)
  if (area === null || goal === null) return 'spawn_worker: area and goal must be non-empty strings'
  const hints = args.startingHints ?? []
  if (!Array.isArray(hints) || hints.some(h => typeof h !== 'string'))
    return 'spawn_worker: startingHints must be an array of strings'
  const personaHint = args.personaHint === undefined ? null : text(args.personaHint)
  if (args.personaHint !== undefined && personaHint === null)
    return 'spawn_worker: personaHint must be a non-empty string when given'
  const startingHints = hints.map(h => h.trim()).filter(Boolean)
  return { area, goal, startingHints, personaHint }
}

/**
 * The brief a worker receives, posted on the shared board as a lead targeted at its area (the shared worker's opening
 * turn renders board entries; siblings see the assignment too and avoid duplicating it).
 */
export function renderWorkerBrief(workerId: string, b: WorkerBrief): string {
  return [
    `Coordinator brief for ${workerId} (area ${b.area}). Goal: ${b.goal}`,
    b.startingHints.length > 0 ? `Starting hints: ${b.startingHints.join('; ')}` : '',
    b.personaHint !== null ? `Persona hint: ${b.personaHint}` : '',
    'Once you spot a concrete handler, mutation or authorization boundary in source or live traffic, send a live',
    'kovo-run probe right away and escalate straight to kovo-run --prove; do not spend 15+ turns reading source',
    'before your first live request.',
    'Explore this area from first principles, prove every real defect with kovo-run --prove, and once it is',
    'confirmed or verified secure reply without a tool call with a concise summary (covered, confirmed, ruled out,',
    'open leads) for the coordinator.',
  ]
    .filter(Boolean)
    .join(' ')
}
