/**
 * Run timeline, Turn-0: records when each atomic host step started, how it ended and what it did, and reads those
 * records back as the timeline tree.
 *
 * Records are ordinary run events (`storage.event`), so they are redacted, streamed and deleted with the run. The
 * tracer only observes: it returns the traced call's own value or promise, rethrows its error, and counts (never
 * throws) a failed trace write. The reader never infers a success or a time the host did not record.
 *
 * To add a step: add its entry to `TURN0_STEPS`, its atomic kinds to `ATOMIC_STEPS` and their members to
 * `stepDetailSchema`; the compiler rejects a kind present in only one of them.
 */
import { randomUUID } from 'node:crypto'
import { z } from 'zod'
import { liveHostRuntime, type HostRuntime } from '../core/fx/host-runtime.ts'

const STARTED_EVENT = 'timeline.step_started'
const ENDED_EVENT = 'timeline.step_ended'
export const RUN_TIMELINE_EVENT_KINDS: readonly string[] = [STARTED_EVENT, ENDED_EVENT]

/** Turn-0's steps, in the order used for steps without a recorded start time. */
const TURN0_STEPS = [
  { key: 'persona_auth', name: 'Run persona auth preflight' },
  { key: 'surface_map', name: "Map the target's surface" },
  { key: 'workspace', name: 'Provision workspaces and shared plane' },
  { key: 'code_graph', name: 'Build the tree-sitter code graph' },
  { key: 'surface', name: 'Seed routes and publish manuals' },
  { key: 'root_brief', name: "Render Root's Turn-0 brief" },
] as const
type Turn0StepKey = (typeof TURN0_STEPS)[number]['key']

const count = z.number().int().nonnegative()
const files = z.array(z.strictObject({ path: z.string(), bytes: count }))
const bare = <K extends string>(kind: K) => z.strictObject({ kind: z.literal(kind) })
const wrote = <K extends string>(kind: K) => z.strictObject({ kind: z.literal(kind), files })
const text = <K extends string>(kind: K) =>
  z.strictObject({ kind: z.literal(kind), text: z.string() })
const sentRequest = z.strictObject({
  method: z.string(),
  /** Path only, with ID and token segments folded: query values are removed before recording. */
  path: z.string(),
  /** Null when no response arrived. */
  status: z.number().int().nullable(),
  durationMs: z.number().nonnegative(),
})
/** Why a sign-in sent a request. The code that sends it says so; it is never read off the path or the status. */
const loginRequestPurpose = z.enum([
  'browser_sign_in',
  'csrf_prefetch',
  'sign_in',
  'token_refresh',
  /** A token found in the sign-in answer, and its controls: no such token, and a made-up one. */
  'token_replay',
  'token_baseline',
  'forged_token',
  /** The headers the sign-in issued: alone, beside the cookies, and once more at the end. */
  'session_replay',
  'session_with_cookies',
  'session_recheck',
  'cookies_only',
  'header_left_out',
  /** Negative controls of those headers: the app is expected to refuse each one. */
  'unauthenticated_baseline',
  'forged_credential',
  'stale_credential',
  'forged_identifier',
  'credential_missing',
])
export type LoginRequestPurpose = z.infer<typeof loginRequestPurpose>
const loginRequest = sentRequest.extend({
  /** Null only in a record written before purposes were recorded. */
  purpose: loginRequestPurpose.nullable().default(null),
})
export type LoginRequest = z.infer<typeof loginRequest>
/** Why a probe ended early; it says nothing about whether the origin is alive. */
const probeStopReason = z.enum(['aborted', 'circuit_open', 'broker_denied', 'request_ceiling'])
/** A surface-mapping step either ran, with its counts and warning text, or was skipped for a stated reason. */
const surfaceStep = <K extends string, Counts extends z.ZodRawShape>(kind: K, counts: Counts) =>
  z.strictObject({
    kind: z.literal(kind),
    result: z.discriminatedUnion('kind', [
      z.strictObject({ kind: z.literal('ran'), ...counts, warnings: z.array(z.string()) }),
      z.strictObject({
        kind: z.literal('skipped'),
        reason: z.enum([
          'already_mapped',
          'declared_surface_covers_target',
          'not_public_target',
          'no_repository',
          'live_requests_not_allowed',
        ]),
      }),
    ]),
  })

/** What one atomic step did. No member has room for a credential, a request body or a query value. */
const stepDetailSchema = z.discriminatedUnion('kind', [
  z.strictObject({
    kind: z.literal('personas_loaded'),
    personas: z.array(
      z.strictObject({ handle: z.string(), authKind: z.string(), signsIn: z.boolean() }),
    ),
  }),
  z.strictObject({
    kind: z.literal('persona_login'),
    handle: z.string(),
    adapter: z.string().nullable(),
    signInOrigin: z.string().nullable(),
    refreshIntervalSec: z.number().nullable(),
    requests: z.discriminatedUnion('kind', [
      z.strictObject({
        kind: z.literal('recorded'),
        requests: z.array(loginRequest),
      }),
      z.strictObject({ kind: z.literal('not_recorded') }),
    ]),
  }),
  surfaceStep('subdomains_found', {
    queriedDomainCount: count,
    discoveredCount: count,
    /** Discovered subdomains added to the run's scope. */
    admittedCount: count,
  }),
  surfaceStep('mounted_repos_read', { repoCount: count, fileCount: count }),
  surfaceStep('declared_surface_loaded', {
    specCount: count,
    unparsedSpecCount: count,
    endpointCount: count,
    parameterCount: count,
    graphqlRouteCount: count,
  }),
  z.strictObject({
    kind: z.literal('origin_probed'),
    origin: z.string(),
    requests: z.array(sentRequest),
    result: z.discriminatedUnion('kind', [
      /** Any HTTP answer counts, including 401, 403 and 5xx. */
      z.strictObject({ kind: z.literal('answered') }),
      z.strictObject({ kind: z.literal('unreachable'), reason: z.string() }),
      z.strictObject({ kind: z.literal('stopped'), reason: probeStopReason }),
    ]),
  }),
  surfaceStep('endpoint_map_saved', { endpointCount: count, parameterCount: count }),
  surfaceStep('served_specs_checked', {
    originCount: count,
    requestCount: count,
    transportErrorCount: count,
    specCount: count,
    endpointCount: count,
    parameterCount: count,
    stops: z.array(z.strictObject({ origin: z.string(), reason: probeStopReason })),
  }),
  bare('scratch_opened'),
  bare('root_folder_created'),
  bare('shared_folder_created'),
  wrote('sdk_docs_written'),
  wrote('persona_list_published'),
  wrote('operator_report_staged'),
  wrote('seed_manifest_published'),
  bare('root_bound_to_shared'),
  z.strictObject({ kind: z.literal('code_graph_not_run'), reason: z.enum(['no_repository']) }),
  z.strictObject({
    kind: z.literal('repo_files_read'),
    fileCount: count,
    skipped: z.array(z.strictObject({ reason: z.string(), fileCount: count })),
  }),
  z.strictObject({
    kind: z.literal('repo_files_parsed'),
    definitionCount: count,
    callCount: count,
    parseErrorFiles: z.array(z.string()),
  }),
  z.strictObject({ kind: z.literal('graph_database_written'), edgeCount: count, files }),
  bare('graph_overview_rendered'),
  wrote('graph_summary_published'),
  z.strictObject({ kind: z.literal('api_specs_scanned'), specPaths: z.array(z.string()) }),
  wrote('repo_tree_and_routes_written'),
  z.strictObject({
    kind: z.literal('spec_routes_added'),
    projectSpecRouteCount: count,
    servedSpecRouteCount: count,
  }),
  wrote('structural_index_written'),
  z.strictObject({ kind: z.literal('coverage_ledger_loaded'), routeCount: count }),
  wrote('route_coverage_written'),
  wrote('type_index_published'),
  wrote('manual_pages_published'),
  wrote('readme_published'),
  bare('surface_snapshot_read'),
  wrote('brief_repo_tree_published'),
  text('brief_rendered'),
  text('opening_message_assembled'),
])
type StepDetail = z.infer<typeof stepDetailSchema>
type AtomicKind = StepDetail['kind']
type DetailOf<K extends AtomicKind> = Extract<StepDetail, { kind: K }>

const ATOMIC_STEPS = {
  personas_loaded: { step: 'persona_auth', name: 'load configured test personas' },
  persona_login: { step: 'persona_auth', name: 'login' },
  subdomains_found: { step: 'surface_map', name: 'find subdomains' },
  mounted_repos_read: { step: 'surface_map', name: 'read the mounted repositories' },
  declared_surface_loaded: {
    step: 'surface_map',
    name: 'load declared API specs and GraphQL routes',
  },
  origin_probed: { step: 'surface_map', name: 'probe' },
  endpoint_map_saved: { step: 'surface_map', name: 'save the endpoint map' },
  served_specs_checked: { step: 'surface_map', name: 'look for API specs the target serves' },
  scratch_opened: { step: 'workspace', name: 'open the engine scratch folder' },
  root_folder_created: { step: 'workspace', name: "create the Root's private folder" },
  shared_folder_created: { step: 'workspace', name: 'create the shared folder' },
  sdk_docs_written: { step: 'workspace', name: 'write the SDK docs' },
  persona_list_published: { step: 'workspace', name: 'publish the persona list' },
  operator_report_staged: { step: 'workspace', name: 'stage the operator report' },
  seed_manifest_published: { step: 'workspace', name: 'publish the seed manifest' },
  root_bound_to_shared: { step: 'workspace', name: 'bind the Root to the shared folder' },
  code_graph_not_run: { step: 'code_graph', name: 'not run' },
  repo_files_read: { step: 'code_graph', name: 'read the repository files' },
  repo_files_parsed: { step: 'code_graph', name: 'parse the repository files' },
  graph_database_written: { step: 'code_graph', name: 'write the graph database' },
  graph_overview_rendered: { step: 'code_graph', name: 'render the overview' },
  graph_summary_published: { step: 'code_graph', name: 'publish the summary' },
  api_specs_scanned: { step: 'surface', name: 'scan the repo for declared API specs' },
  repo_tree_and_routes_written: { step: 'surface', name: 'write the repo tree and route list' },
  spec_routes_added: { step: 'surface', name: 'add project-spec and served-spec routes' },
  structural_index_written: { step: 'surface', name: 'write the structural index' },
  coverage_ledger_loaded: { step: 'surface', name: 'load routes into the coverage ledger' },
  route_coverage_written: { step: 'surface', name: 'write the route coverage file' },
  type_index_published: { step: 'surface', name: 'publish the type index' },
  manual_pages_published: { step: 'surface', name: 'publish the manual pages' },
  readme_published: { step: 'surface', name: 'publish the README' },
  surface_snapshot_read: { step: 'root_brief', name: 'read the surface snapshot' },
  brief_repo_tree_published: { step: 'root_brief', name: 'publish the repo tree' },
  brief_rendered: { step: 'root_brief', name: 'render the brief' },
  opening_message_assembled: { step: 'root_brief', name: "assemble the Root's opening message" },
} as const satisfies Record<AtomicKind, { readonly step: Turn0StepKey; readonly name: string }>

type AtomicKindOf<S extends Turn0StepKey> = {
  [K in AtomicKind]: (typeof ATOMIC_STEPS)[K]['step'] extends S ? K : never
}[AtomicKind]
/** A sign-in is named after its persona and a probe after its origin; every other atomic step has one fixed name. */
type AtomicRef<K extends AtomicKind> = K extends 'persona_login'
  ? { readonly kind: K; readonly handle: string }
  : K extends 'origin_probed'
    ? { readonly kind: K; readonly origin: string }
    : { readonly kind: K }

function rowName(atom: AtomicRef<AtomicKind>): string {
  const { name } = ATOMIC_STEPS[atom.kind]
  if ('handle' in atom) return `${atom.handle} ${name}`
  if ('origin' in atom) return `${name} ${atom.origin}`
  return name
}

const stepErrorSchema = z.strictObject({
  name: z.string(),
  code: z.string().nullable(),
  message: z.string(),
})
const stepOutcomeSchema = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('succeeded'), detail: stepDetailSchema }),
  z.strictObject({
    kind: z.literal('failed'),
    error: stepErrorSchema,
    detail: stepDetailSchema.nullable(),
  }),
])
type StepError = z.infer<typeof stepErrorSchema>
type StepOutcome = z.infer<typeof stepOutcomeSchema>

const startedSchema = z.strictObject({
  v: z.literal(1),
  stepId: z.string(),
  attemptId: z.string(),
  kind: z.enum(Object.keys(ATOMIC_STEPS) as [AtomicKind, ...AtomicKind[]]),
  name: z.string(),
  /** Epoch milliseconds. */
  startedAt: z.number(),
})
/** Repeats the start record, so a lost start write never loses the outcome. */
const endedSchema = startedSchema.extend({
  /** Monotonic, so a wall-clock jump never bends a bar. */
  durationMs: z.number().nonnegative(),
  outcome: stepOutcomeSchema,
  /** Trace writes this attempt had lost by the time of this record. */
  lostWrites: count,
})
type StartedRecord = z.infer<typeof startedSchema>
type EndedRecord = z.infer<typeof endedSchema>

interface RunTimelineSink {
  event(runId: string, kind: string, message: string, detail: Record<string, unknown>): unknown
}

interface TracedCall<T, K extends AtomicKind> {
  readonly atom: AtomicRef<K>
  readonly run: () => T
  readonly succeeded: (value: Awaited<T>) => DetailOf<K>
  /** What is known about a step that failed; null when nothing is. */
  readonly failed: () => DetailOf<K> | null
  /** Removes the caller's known secrets from error text before it reaches the event writer. */
  readonly scrub: (text: string) => string
}

/** One attempt at one step. A resumed run opens another, so its rows never overwrite these. */
export class StepAttempt<S extends Turn0StepKey> {
  private readonly attemptId = randomUUID()
  private lostWrites = 0
  private readonly sink: RunTimelineSink
  private readonly runId: string
  private readonly clock: Pick<HostRuntime, 'wallNow' | 'monotonicNow'>

  /** `_step` only fixes which atomic kinds `trace` accepts. */
  constructor(
    sink: RunTimelineSink,
    runId: string,
    _step: S,
    clock: Pick<HostRuntime, 'wallNow' | 'monotonicNow'> = liveHostRuntime,
  ) {
    this.sink = sink
    this.runId = runId
    this.clock = clock
  }

  /** Runs the call and returns exactly what it returned (the same promise, for an async call). */
  trace<T, K extends AtomicKindOf<S>>(call: TracedCall<T, K>): T {
    const started: StartedRecord = {
      v: 1,
      stepId: randomUUID(),
      attemptId: this.attemptId,
      kind: call.atom.kind,
      name: rowName(call.atom),
      startedAt: this.clock.wallNow(),
    }
    this.write(() => [STARTED_EVENT, `${started.name}: started`, started])
    const from = this.clock.monotonicNow()
    const end = (outcome: () => StepOutcome): void => {
      const durationMs = Math.max(0, this.clock.monotonicNow() - from)
      this.write(() => {
        const settled = outcome()
        const ended: EndedRecord = {
          ...started,
          durationMs,
          outcome: settled,
          lostWrites: this.lostWrites,
        }
        return [ENDED_EVENT, `${started.name}: ${settled.kind}`, ended]
      })
    }
    const succeed = (value: Awaited<T>): void =>
      end(() => ({ kind: 'succeeded', detail: call.succeeded(value) }))
    const fail = (error: unknown): void =>
      end(() => ({
        kind: 'failed',
        error: describeError(error, call.scrub),
        detail: call.failed(),
      }))

    let result: T
    try {
      result = call.run()
    } catch (error) {
      fail(error)
      throw error
    }
    // Observed on the side: the caller awaits the original promise, so its rejection stays the caller's to handle.
    if (result instanceof Promise) void result.then(succeed, fail)
    else succeed(result as Awaited<T>)
    return result
  }

  private write(record: () => [kind: string, message: string, detail: StartedRecord]): void {
    try {
      this.sink.event(this.runId, ...record())
    } catch {
      this.lostWrites += 1 // reported by the attempt's next record; a trace write never fails the run
    }
  }
}

function describeError(error: unknown, scrub: (text: string) => string): StepError {
  const code = error instanceof Error && 'code' in error ? error.code : null
  let message: string
  try {
    message = scrub(error instanceof Error ? error.message : String(error))
  } catch {
    message = '[error text withheld: it could not be redacted]'
  }
  return {
    name: error instanceof Error ? error.name : 'NonErrorThrown',
    code: typeof code === 'string' ? code : null,
    message,
  }
}

// --- Reading -----------------------------------------------------------------------------------------------------

/** One stored run event, as the store returns it. */
export interface RunTimelineEvent {
  readonly kind: string
  readonly detail: unknown
}

type AtomicState =
  | { readonly kind: 'running' }
  | { readonly kind: 'succeeded'; readonly durationMs: number }
  | { readonly kind: 'failed'; readonly durationMs: number; readonly error: StepError }
  | { readonly kind: 'did_not_finish'; readonly label: 'did not finish' }

interface AtomicRow {
  readonly stepId: string
  readonly attemptId: string
  readonly kind: AtomicKind
  readonly name: string
  readonly startedAt: number
  readonly state: AtomicState
}

type SpanOutcome = 'running' | 'succeeded' | 'failed'
type NotRecorded = { readonly kind: 'not_recorded'; readonly label: 'not recorded for this run' }
/** `endedAt` is null while a child is running or when one never finished. */
interface RecordedSpan<Outcome> {
  readonly kind: 'recorded'
  readonly outcome: Outcome
  readonly startedAt: number
  readonly endedAt: number | null
}

interface StepRow {
  readonly key: Turn0StepKey
  readonly name: string
  readonly state:
    | RecordedSpan<SpanOutcome>
    | NotRecorded
    | { readonly kind: 'not_reached'; readonly label: 'not reached: a sign-in failed' }
    | { readonly kind: 'not_run'; readonly label: 'not run: no repository' }
  readonly steps: readonly AtomicRow[]
}

type PhaseRow =
  | {
      readonly kind: 'built'
      readonly key: 'turn0'
      readonly name: 'Turn-0'
      /** `partially_recorded`: nothing recorded failed, but some step left no record, so success is not claimed. */
      readonly state: RecordedSpan<SpanOutcome | 'partially_recorded'> | NotRecorded
      readonly steps: readonly StepRow[]
    }
  | {
      readonly kind: 'not_built'
      readonly key: 'continuous_loop' | 'post_loop_review'
      readonly name: string
      readonly label: 'not built'
    }

export interface RunTimeline {
  readonly phases: readonly PhaseRow[]
  /** Trace writes the host lost, and stored records this reader could not parse: rows may be missing. */
  readonly lostWrites: number
  readonly unreadableRecords: number
}

export interface TimelineStepPage {
  readonly row: AtomicRow
  readonly parent: { readonly key: Turn0StepKey; readonly name: string }
  /** Null while the step runs, when it never finished, or when it failed with nothing more to show. */
  readonly detail: StepDetail | null
}

const NOT_RECORDED: NotRecorded = { kind: 'not_recorded', label: 'not recorded for this run' }

type StoredStep =
  | { readonly kind: 'open'; readonly record: StartedRecord }
  | { readonly kind: 'ended'; readonly record: EndedRecord }

function readRecords(events: readonly RunTimelineEvent[]) {
  const steps = new Map<string, StoredStep>()
  const lostByAttempt = new Map<string, number>()
  let unreadableRecords = 0
  for (const event of events) {
    if (event.kind === ENDED_EVENT) {
      const parsed = endedSchema.safeParse(event.detail)
      if (!parsed.success) {
        unreadableRecords += 1
        continue
      }
      const record = parsed.data
      steps.set(record.stepId, { kind: 'ended', record })
      const lost = Math.max(lostByAttempt.get(record.attemptId) ?? 0, record.lostWrites)
      lostByAttempt.set(record.attemptId, lost)
    } else if (event.kind === STARTED_EVENT) {
      const parsed = startedSchema.safeParse(event.detail)
      if (parsed.success) steps.set(parsed.data.stepId, { kind: 'open', record: parsed.data })
      else unreadableRecords += 1
    }
  }
  const lostWrites = [...lostByAttempt.values()].reduce((sum, lost) => sum + lost, 0)
  return { steps: [...steps.values()], lostWrites, unreadableRecords }
}

/** Atomic rows by start time. Only a run that is executing, in its latest attempt at a step, can have a running row. */
function atomicRows(steps: readonly StoredStep[], runIsExecuting: boolean): AtomicRow[] {
  const latestAttempt = new Map<Turn0StepKey, string>()
  for (const { record } of steps)
    latestAttempt.set(ATOMIC_STEPS[record.kind].step, record.attemptId)
  const stateOf = (step: StoredStep): AtomicState => {
    if (step.kind === 'open') {
      const { kind, attemptId } = step.record
      return runIsExecuting && latestAttempt.get(ATOMIC_STEPS[kind].step) === attemptId
        ? { kind: 'running' }
        : { kind: 'did_not_finish', label: 'did not finish' }
    }
    const { durationMs, outcome } = step.record
    return outcome.kind === 'succeeded'
      ? { kind: 'succeeded', durationMs }
      : { kind: 'failed', durationMs, error: outcome.error }
  }
  return steps
    .map(step => {
      const { stepId, attemptId, kind, name, startedAt } = step.record
      return { stepId, attemptId, kind, name, startedAt, state: stateOf(step) }
    })
    .sort((a, b) => a.startedAt - b.startedAt)
}

const isFailure = (row: AtomicRow): boolean =>
  row.state.kind === 'failed' || row.state.kind === 'did_not_finish'

/** A parent spans its first child's start to its last child's end. */
function spanOf(rows: readonly AtomicRow[]): RecordedSpan<SpanOutcome> | NotRecorded {
  if (!rows.length) return NOT_RECORDED
  let startedAt = Infinity
  let endedAt: number | null = -Infinity
  for (const row of rows) {
    startedAt = Math.min(startedAt, row.startedAt)
    if (!('durationMs' in row.state)) endedAt = null
    else if (endedAt !== null) endedAt = Math.max(endedAt, row.startedAt + row.state.durationMs)
  }
  const running = rows.some(row => row.state.kind === 'running')
  const outcome = rows.some(isFailure) ? 'failed' : running ? 'running' : 'succeeded'
  return { kind: 'recorded', outcome, startedAt, endedAt }
}

/** True when every sign-in attempt failed: a failed sign-in pauses the run, so no later step was ever reached. */
function signInNeverPassed(authRows: readonly AtomicRow[]): boolean {
  const attempts = new Set(authRows.map(row => row.attemptId))
  const failed = new Set(authRows.filter(isFailure).map(row => row.attemptId))
  return attempts.size > 0 && failed.size === attempts.size
}

/** What a step says about itself: its span, or why it has none. */
function stepState(children: readonly AtomicRow[], blocked: boolean): StepRow['state'] {
  if (!children.length && blocked)
    return { kind: 'not_reached', label: 'not reached: a sign-in failed' }
  if (children.length > 0 && children.every(row => row.kind === 'code_graph_not_run'))
    return { kind: 'not_run', label: 'not run: no repository' }
  return spanOf(children)
}

/** The three-phase tree. `runIsExecuting` is false for a paused or finished run. */
export function buildRunTimeline(
  events: readonly RunTimelineEvent[],
  runIsExecuting: boolean,
): RunTimeline {
  const { steps: stored, lostWrites, unreadableRecords } = readRecords(events)
  const rows = atomicRows(stored, runIsExecuting)
  const rowsOf = (key: Turn0StepKey) => rows.filter(row => ATOMIC_STEPS[row.kind].step === key)
  const blocked = signInNeverPassed(rowsOf('persona_auth'))
  const steps = TURN0_STEPS.map(({ key, name }): StepRow => {
    const children = rowsOf(key)
    const state = stepState(children, blocked)
    return { key, name, state, steps: state.kind === 'recorded' ? children : [] }
  })
  const startOf = (step: StepRow) =>
    step.state.kind === 'recorded' ? step.state.startedAt : Infinity
  // Equal keys (two steps without a start time) compare as 0, not Infinity - Infinity.
  steps.sort((a, b) => (startOf(a) === startOf(b) ? 0 : startOf(a) - startOf(b)))

  const span = spanOf(rows)
  const hasGap = steps.some(step => step.state.kind === 'not_recorded')
  const state =
    span.kind === 'recorded' && span.outcome === 'succeeded' && hasGap
      ? { ...span, outcome: 'partially_recorded' as const }
      : span
  return {
    phases: [
      { kind: 'built', key: 'turn0', name: 'Turn-0', state, steps },
      { kind: 'not_built', key: 'continuous_loop', name: 'Continuous loop', label: 'not built' },
      { kind: 'not_built', key: 'post_loop_review', name: 'Post-loop review', label: 'not built' },
    ],
    lostWrites,
    unreadableRecords,
  }
}

/** One atomic step with its full detail, or null when the run recorded no such step. */
export function buildTimelineStepPage(
  events: readonly RunTimelineEvent[],
  runIsExecuting: boolean,
  stepId: string,
): TimelineStepPage | null {
  const { steps } = readRecords(events)
  const row = atomicRows(steps, runIsExecuting).find(candidate => candidate.stepId === stepId)
  const stored = steps.find(candidate => candidate.record.stepId === stepId)
  if (!row || !stored) return null
  const parent = TURN0_STEPS.find(step => step.key === ATOMIC_STEPS[row.kind].step)!
  return { row, parent, detail: stored.kind === 'ended' ? stored.record.outcome.detail : null }
}
