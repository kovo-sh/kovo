#!/usr/bin/env node
/**
 * council-to-wave-ledger — compile an approved council blueprint (or its `kovo-dispatch --dag` JSON) straight into
 * approved, auto-launchable `<state>/wave-ledger.json` waves, deterministically and with zero LLM calls
 * (Coordinator Autopilot D). The coord-backlog drainer then launches them (`launchableJobs`) without a human relay.
 *
 *   node scripts/council-to-wave-ledger.mts (--dag <dag.json> | --blueprint <blueprint.md>) --wave-id <id>
 *     --decision <approval tag> [--room recall] [--depends-on <wave,…>] [--ledger <path>] [--state-dir <dir>]
 *     [--post-land-trigger-cmd <shell command>] [--post-land-relay-room <room> --post-land-relay-message <text>]
 *     [--replace] [--dry-run] [--json]
 *
 * Input: a kovo-dispatch DAG (`[job…]` or `{title?, jobs:[job…]}`; brief paths relative to the file), or the single
 * fenced ```json block of a blueprint whose object carries `jobs` (same shape) or `waves` (`[{jobs:[job…]}…]`,
 * explicit sequential waves). A job is `{stream, brief|promptFile, lease[], model?, allowKernel?, dependsOn?}`
 * (+ descriptive `title`/`why`/`priority`/`kernelReview`/`allowRawSecurityTerms`); any other key fails closed because
 * the wave ledger cannot carry it.
 *
 * Waves: with `jobs`, each stream sits in the wave of its `dependsOn` depth; with `waves`, in its listed wave (a
 * `dependsOn` upstream must sit in an earlier one). One wave keeps `--wave-id`; several become `<id>-w1`, `<id>-w2`, …,
 * each depending on the previous one (plus `--depends-on`). `--decision` becomes every plan's `approvedBy`.
 *
 * Fail closed (every finding collected, nothing written, exit 1): a missing stream, unreadable or empty brief, empty
 * lease, unknown model (default `opus`), duplicate stream, unknown / cyclic `dependsOn`, overlapping leases within
 * one wave, a lease touching the dispatcher's kernel fence (`KERNEL_FENCE_GLOBS`) without `allowKernel: true`, and any
 * brief failing the dispatcher's own `lintDispatchJobs` (strict: `allowRawSecurityTerms` is not honored because the
 * drainer re-lints ledger briefs strictly). An existing wave id with a different plan is refused unless `--replace`;
 * an identical plan is a no-op (its `approvedAt` and launches are kept). The ledger is updated atomically under its
 * lock, then `<state>/drainer-wake.stamp` is published and the drainer nudged (`signalDrainerWake`), unless --dry-run.
 *
 * Post-land barrier: any `--post-land-*` flag also registers ONE `wave_barrier` trigger `council-wave:<wave-id>` over all
 * compiled streams in `<state>/post-land-triggers.json` (scripts/post-land-orchestrator.mts: the command becomes its
 * `remoteVerifyCmd`, the room + message its `onPassRelay`; `$SHA`, `$SHORT_SHA` and `$TRIGGER_ID` in the message are
 * filled in there). Both files change together or not at all, and the barrier is written first, so the drainer never
 * sees a wave without it. Re-running is a no-op; a different barrier needs `--replace` (lib/council-wave-barrier.mts).
 * Exit: 0 ok, 1 refused, 2 usage.
 */
import { readFileSync } from 'node:fs'
import { basename, dirname, join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { parseArgs } from 'node:util'
import {
  type BarrierPlan,
  type BarrierRequest,
  planWaveBarrier,
  withTriggersFile,
} from './lib/council-wave-barrier.mts'
import { KERNEL_FENCE_GLOBS } from './lib/dispatch-lease-overrun.mts'
import { signalDrainerWake } from './lib/drainer-wake.mts'
import { readFileTextOrNull } from './lib/file-lock.mts'
import { resolveKovoStateDir } from './lib/kovo-state-dir.mts'
import { TRIGGERS_FILENAME } from './post-land-orchestrator.mts'
import {
  WAVE_JOB_MODELS,
  WAVE_LEDGER_FILE,
  WaveLedgerError,
  approveWave,
  loadLedger,
  registerWave,
  updateLedger,
  type WaveEntry,
  type WaveJobModel,
  type WaveLaunchJob,
  type WaveLedger,
} from './wave-ledger.mts'
import './lib/script-beacon.mts' // [stale-watch]

interface BriefLintRow {
  stream: string
  promptFile: string
  status: 'pass' | 'allowed' | 'fail' | 'unreadable'
}
const briefLint = (await import(new URL('./check-worker-brief.mjs', import.meta.url).href)) as {
  lintDispatchJobs: (
    jobs: { stream: string; promptFile: string }[],
    o: { isClaudeJob: () => boolean; readFile: (path: string) => string },
  ) => { ok: boolean; jobs: BriefLintRow[] }
  formatBriefLintFailure: (row: BriefLintRow, o: { prefix: string }) => string
}
const { leaseGlobsOverlap } = (await import(
  new URL('./lib/kovo-dispatch-greening.mjs', import.meta.url).href
)) as { leaseGlobsOverlap: (a: string, b: string) => boolean }

const TAG = '[council-to-wave-ledger]'
export const DEFAULT_ROOM = 'recall'
const JOB_KEYS: ReadonlySet<string> = new Set([
  'stream',
  'brief',
  'promptFile',
  'lease',
  'model',
  'allowKernel',
  'dependsOn',
  // Descriptive kovo-dispatch / blueprint-to-dag fields the ledger does not need (kernelReview must match allowKernel).
  'title',
  'why',
  'priority',
  'kernelReview',
  'allowRawSecurityTerms',
])

export class CouncilWaveError extends Error {
  readonly errors: readonly string[]
  constructor(errors: readonly string[]) {
    super(`${errors.length} council wave error(s):\n${errors.map(e => `  - ${e}`).join('\n')}`)
    this.name = 'CouncilWaveError'
    this.errors = errors
  }
}

export interface CouncilCompileInput {
  /** The DAG document: `[job…]`, `{jobs:[job…]}` or `{waves:[{jobs:[job…]}…]}`. */
  readonly doc: unknown
  /** Relative brief paths resolve against it (kovo-dispatch: relative to the manifest). */
  readonly baseDir: string
  readonly waveId: string
  readonly room: string
  /** Approval provenance (e.g. `DECISION: C93: a`): every compiled plan's `approvedBy`. */
  readonly decision: string
  /** External waves that must land before the first compiled wave launches. */
  readonly dependsOn: readonly string[]
  /** Brief reader; throws when the brief is unreadable. */
  readonly readFile: (path: string) => string
}

export interface CompiledWave {
  readonly wave: string
  readonly room: string
  readonly approvedBy: string
  readonly deps: readonly string[]
  readonly streams: readonly string[]
  readonly jobs: Readonly<Record<string, WaveLaunchJob>>
}

interface ShapedJob {
  readonly stream: string
  readonly group: number
  readonly briefPath: string
  readonly briefText: string
  readonly lease: string[]
  readonly model: WaveJobModel
  readonly allowKernel: boolean
  readonly dependsOn: string[]
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)
const isText = (v: unknown): v is string => typeof v === 'string' && v.trim() !== ''
const isTextList = (v: unknown): v is string[] =>
  Array.isArray(v) && v.length > 0 && v.every(isText)
const messageOf = (err: unknown) => (err instanceof Error ? err.message : String(err))
const isModel = (v: unknown): v is WaveJobModel => WAVE_JOB_MODELS.some(m => m === v)

/** The single fenced ```json block whose object carries `jobs` or `waves` (fail closed on none / several). */
export function extractBlueprintDag(markdown: string): unknown {
  const found: unknown[] = []
  const unparsed: number[] = []
  let body: string[] | null = null
  let openedAt = 0
  for (const [i, line] of markdown.split(/\r?\n/).entries()) {
    const fence = line.trim()
    if (body === null) {
      if (fence.startsWith('```json')) [body, openedAt] = [[], i + 1]
      continue
    }
    if (fence !== '```') {
      body.push(line)
      continue
    }
    try {
      const doc: unknown = JSON.parse(body.join('\n'))
      if (isRecord(doc) && ('jobs' in doc || 'waves' in doc)) found.push(doc)
    } catch {
      unparsed.push(openedAt)
    }
    body = null
  }
  if (found.length === 1) return found[0]
  const note = unparsed.length
    ? ` (invalid JSON in the json block(s) at line ${unparsed.join(', ')})`
    : ''
  throw new CouncilWaveError([
    found.length
      ? `expected exactly one fenced json DAG block with "jobs" or "waves", found ${found.length}`
      : `no fenced json DAG block with "jobs" or "waves" found${note}`,
  ])
}

/** Raw job groups: one implicit group for `[job…]` / `{jobs}`, one explicit group per `{waves}` entry. */
function jobGroups(doc: unknown, errors: string[]): { explicit: boolean; groups: unknown[][] } {
  if (Array.isArray(doc)) return { explicit: false, groups: [doc] }
  if (isRecord(doc) && Array.isArray(doc.jobs) && doc.waves === undefined)
    return { explicit: false, groups: [doc.jobs] }
  if (isRecord(doc) && Array.isArray(doc.waves) && doc.jobs === undefined) {
    const groups = doc.waves.map((w, i) => {
      if (isRecord(w) && Array.isArray(w.jobs) && w.jobs.length > 0) return w.jobs
      errors.push(`waves[${i}] must be an object with a non-empty jobs array`)
      return []
    })
    return { explicit: true, groups }
  }
  errors.push('the DAG must be a job array, {jobs:[…]} or {waves:[{jobs:[…]}…]}')
  return { explicit: false, groups: [] }
}

/** The dispatcher's hard kernel / parity fence: a job leasing into it needs an explicit `allowKernel: true` (R3-05). */
const kernelLeases = (lease: readonly string[]) =>
  lease.filter(g => KERNEL_FENCE_GLOBS.some(k => leaseGlobsOverlap(g, k)))

function shapeJob(
  raw: unknown,
  at: string,
  group: number,
  input: CouncilCompileInput,
  errors: string[],
) {
  if (!isRecord(raw)) {
    errors.push(`${at} must be an object`)
    return null
  }
  const where = isText(raw.stream) ? `${at} (${raw.stream})` : at
  const before = errors.length
  const unknown = Object.keys(raw).filter(k => !JOB_KEYS.has(k))
  if (unknown.length)
    errors.push(`${where}: the wave ledger cannot carry key(s) ${unknown.join(', ')}`)
  if (!isText(raw.stream)) errors.push(`${where}: stream must be a non-empty string`)
  if (raw.brief !== undefined && raw.promptFile !== undefined && raw.brief !== raw.promptFile)
    errors.push(`${where}: brief and promptFile disagree`)
  const brief = raw.brief ?? raw.promptFile
  let briefPath = ''
  let briefText = ''
  if (!isText(brief)) errors.push(`${where}: brief (or promptFile) must be a non-empty path`)
  else {
    briefPath = resolve(input.baseDir, brief)
    try {
      briefText = input.readFile(briefPath)
      if (!briefText.trim()) errors.push(`${where}: brief ${briefPath} is empty`)
    } catch (err) {
      errors.push(`${where}: brief ${briefPath} is unreadable: ${messageOf(err)}`)
    }
  }
  if (!isTextList(raw.lease)) errors.push(`${where}: lease must be a non-empty array of path globs`)
  const model = raw.model ?? 'opus'
  if (!isModel(model)) errors.push(`${where}: model must be one of ${WAVE_JOB_MODELS.join(', ')}`)
  const allowKernel = raw.allowKernel ?? false
  if (typeof allowKernel !== 'boolean') errors.push(`${where}: allowKernel must be a boolean`)
  if (raw.kernelReview !== undefined && raw.kernelReview !== allowKernel)
    errors.push(`${where}: kernelReview must equal allowKernel`)
  if (model === 'sol-fast' && allowKernel === true)
    errors.push(`${where}: a sol-fast job may never allow kernel files`)
  const dependsOn = raw.dependsOn ?? []
  if (!Array.isArray(dependsOn) || !dependsOn.every(isText))
    errors.push(`${where}: dependsOn must be an array of stream names`)
  if (isTextList(raw.lease) && allowKernel !== true) {
    const hits = kernelLeases(raw.lease)
    if (hits.length)
      errors.push(
        `${where}: lease ${hits.join(', ')} touches confirmation-kernel files; set "allowKernel": true`,
      )
  }
  if (errors.length !== before) return null
  return {
    stream: String(raw.stream),
    group,
    briefPath,
    briefText,
    lease: raw.lease as string[],
    model: model as WaveJobModel,
    allowKernel: allowKernel as boolean,
    dependsOn: dependsOn as string[],
  } satisfies ShapedJob
}

/** Wave index per stream: `dependsOn` depth (implicit) or the listed wave (explicit); null on a cycle. */
function layerJobs(
  jobs: readonly ShapedJob[],
  explicit: boolean,
  errors: string[],
): Map<string, number> {
  const byStream = new Map(jobs.map(j => [j.stream, j]))
  const layer = new Map<string, number>()
  if (explicit) {
    for (const j of jobs) {
      layer.set(j.stream, j.group)
      for (const d of j.dependsOn) {
        const up = byStream.get(d)
        if (up && up.group >= j.group)
          errors.push(
            `${j.stream}: dependsOn ${d} must sit in an earlier wave (waves[${up.group}] >= waves[${j.group}])`,
          )
      }
    }
    return layer
  }
  const visiting = new Set<string>()
  const depth = (s: string): number => {
    const known = layer.get(s)
    if (known !== undefined) return known
    if (visiting.has(s)) throw new CouncilWaveError([`dependsOn cycle through ${s}`])
    visiting.add(s)
    const job = byStream.get(s)
    const ups = (job?.dependsOn ?? []).filter(d => byStream.has(d))
    const d = ups.length ? 1 + Math.max(...ups.map(depth)) : 0
    visiting.delete(s)
    layer.set(s, d)
    return d
  }
  try {
    for (const j of jobs) depth(j.stream)
  } catch (err) {
    if (!(err instanceof CouncilWaveError)) throw err
    errors.push(...err.errors)
  }
  return layer
}

function checkWaveLeases(wave: string, jobs: readonly ShapedJob[], errors: string[]): void {
  for (const [i, a] of jobs.entries())
    for (const b of jobs.slice(i + 1)) {
      const pair = a.lease.flatMap(x =>
        b.lease.filter(y => leaseGlobsOverlap(x, y)).map(y => [x, y]),
      )[0]
      if (pair)
        errors.push(
          `wave ${wave}: ${a.stream} lease ${pair[0]} overlaps ${b.stream} lease ${pair[1]}; ` +
            'order them with dependsOn or narrow a lease',
        )
    }
}

function lintBriefs(jobs: readonly ShapedJob[], errors: string[]): void {
  const text = new Map(jobs.map(j => [j.briefPath, j.briefText]))
  const lint = briefLint.lintDispatchJobs(
    jobs.map(j => ({ stream: j.stream, promptFile: j.briefPath })),
    {
      isClaudeJob: () => true,
      readFile: p => {
        const t = text.get(p)
        if (t === undefined) throw new Error(`brief ${p} was not read`)
        return t
      },
    },
  )
  for (const row of lint.jobs)
    if (row.status !== 'pass')
      errors.push(briefLint.formatBriefLintFailure(row, { prefix: TAG }).trimEnd())
}

/**
 * Compile a council DAG into ledger waves (pure apart from the injected brief reader). Throws `CouncilWaveError`
 * carrying every finding; returns waves in launch order.
 */
export function compileCouncilWaves(input: CouncilCompileInput): CompiledWave[] {
  const errors: string[] = []
  if (!isText(input.waveId)) errors.push('--wave-id must be non-empty')
  if (!isText(input.room)) errors.push('--room must be non-empty')
  if (!isText(input.decision)) errors.push('--decision (approval provenance) must be non-empty')
  const { explicit, groups } = jobGroups(input.doc, errors)
  if (!groups.some(g => g.length > 0)) errors.push('the DAG names no job')
  const shaped = groups.flatMap((g, gi) =>
    g.map((raw, i) =>
      shapeJob(raw, explicit ? `waves[${gi}].jobs[${i}]` : `jobs[${i}]`, gi, input, errors),
    ),
  )
  if (errors.length) throw new CouncilWaveError(errors)
  const jobs = shaped.filter((j): j is ShapedJob => j !== null)
  const streams = new Set<string>()
  for (const j of jobs) {
    if (streams.has(j.stream)) errors.push(`stream ${j.stream} appears more than once`)
    streams.add(j.stream)
  }
  for (const j of jobs)
    for (const d of j.dependsOn)
      if (d === j.stream) errors.push(`${j.stream}: dependsOn itself`)
      else if (!streams.has(d))
        errors.push(`${j.stream}: dependsOn ${d}, which is not a stream of this DAG`)
  if (errors.length) throw new CouncilWaveError(errors)
  const layer = layerJobs(jobs, explicit, errors)
  if (errors.length) throw new CouncilWaveError(errors)
  const used = [...new Set(layer.values())].sort((a, b) => a - b)
  const ids = used.map((_, k) => (used.length === 1 ? input.waveId : `${input.waveId}-w${k + 1}`))
  for (const id of ids)
    if (input.dependsOn.includes(id)) errors.push(`--depends-on names compiled wave ${id} itself`)
  const waves = used.map((l, k): CompiledWave => {
    const members = jobs.filter(j => layer.get(j.stream) === l)
    checkWaveLeases(ids[k], members, errors)
    const plan = (j: ShapedJob): WaveLaunchJob =>
      j.model === 'opus'
        ? { brief: j.briefPath, lease: [...j.lease], model: 'opus', allowKernel: j.allowKernel }
        : { brief: j.briefPath, lease: [...j.lease], model: 'sol-fast', allowKernel: false }
    return {
      wave: ids[k],
      room: input.room,
      approvedBy: input.decision,
      deps: k === 0 ? [...input.dependsOn] : [...input.dependsOn, ids[k - 1]],
      streams: members.map(j => j.stream),
      jobs: Object.fromEntries(members.map(j => [j.stream, plan(j)])),
    }
  })
  lintBriefs(jobs, errors)
  if (errors.length) throw new CouncilWaveError(errors)
  return waves
}

export type MergeAction = 'created' | 'unchanged' | 'replaced'

const jobKey = (j: WaveLaunchJob) => JSON.stringify([j.brief, j.lease, j.model, j.allowKernel])
const sameList = (a: readonly string[], b: readonly string[]) =>
  a.length === b.length && a.every((s, i) => s === b[i])

/** The registered wave already carries exactly this approved plan. */
function samePlan(prev: WaveEntry, wave: CompiledWave): boolean {
  const { launch } = prev
  return (
    launch !== null &&
    prev.room === wave.room &&
    sameList(prev.streams, wave.streams) &&
    launch.approvedBy === wave.approvedBy &&
    sameList(launch.deps, wave.deps) &&
    wave.streams.every(
      s => launch.jobs[s] !== undefined && jobKey(launch.jobs[s]) === jobKey(wave.jobs[s]),
    )
  )
}

/**
 * Merge compiled waves into a ledger: an identical existing plan is untouched; a different one is refused (every
 * conflict listed, nothing merged) unless `replace`. Other waves are preserved verbatim.
 */
export function mergeCompiledWaves(
  ledger: WaveLedger,
  waves: readonly CompiledWave[],
  opts: { replace: boolean; at: string; note: string },
): { ledger: WaveLedger; actions: Record<string, MergeAction> } {
  const actions: Record<string, MergeAction> = {}
  const conflicts: string[] = []
  for (const w of waves) {
    const prev = ledger.waves[w.wave]
    if (prev === undefined) actions[w.wave] = 'created'
    else if (samePlan(prev, w)) actions[w.wave] = 'unchanged'
    else if (opts.replace) actions[w.wave] = 'replaced'
    else
      conflicts.push(
        `wave ${w.wave} is already registered with a different plan; pass --replace to overwrite it`,
      )
  }
  if (conflicts.length) throw new CouncilWaveError(conflicts)
  let next = ledger
  for (const w of waves) {
    if (actions[w.wave] === 'unchanged') continue
    next = registerWave(
      next,
      { wave: w.wave, room: w.room, streams: w.streams, note: opts.note },
      opts.at,
    )
    next = approveWave(next, w.wave, { deps: w.deps, jobs: { ...w.jobs } }, w.approvedBy, opts.at)
  }
  return { ledger: next, actions }
}

// --- CLI ---------------------------------------------------------------------------------------------

const USAGE =
  'usage: node scripts/council-to-wave-ledger.mts (--dag <dag.json> | --blueprint <blueprint.md>) --wave-id <id>\n' +
  '         --decision <approval tag> [--room recall] [--depends-on <wave,…>] [--ledger <path>] [--state-dir <dir>]\n' +
  '         [--post-land-trigger-cmd <cmd>] [--post-land-relay-room <room> --post-land-relay-message <text>]\n' +
  '         [--replace] [--dry-run] [--json]\n'

class UsageError extends Error {}

const csv = (v: string | undefined) =>
  (v ?? '')
    .split(',')
    .map(s => s.trim())
    .filter(Boolean)

/** The `--post-land-*` flags: none, or a barrier with a verify command and / or a complete relay. */
function barrierRequest(flags: {
  'post-land-trigger-cmd'?: string
  'post-land-relay-room'?: string
  'post-land-relay-message'?: string
}): BarrierRequest {
  for (const [name, value] of Object.entries(flags))
    if (value !== undefined && !value.trim()) throw new UsageError(`--${name} must be non-empty`)
  const cmd = flags['post-land-trigger-cmd']
  const room = flags['post-land-relay-room']
  const message = flags['post-land-relay-message']
  if ((room === undefined) !== (message === undefined))
    throw new UsageError('--post-land-relay-room and --post-land-relay-message go together')
  const relay =
    room === undefined || message === undefined ? null : { room: room.trim(), message }
  if (cmd === undefined && relay === null) return { kind: 'none' }
  return { kind: 'register', remoteVerifyCmd: cmd?.trim() ?? null, onPassRelay: relay }
}

function parseDagJson(text: string, source: string): unknown {
  try {
    return JSON.parse(text)
  } catch (err) {
    throw new CouncilWaveError([`${source} is not valid JSON: ${messageOf(err)}`])
  }
}

/** The registered barrier as reported to the operator (a function, so the closure-assigned plan keeps its type). */
const barrierReport = (plan: BarrierPlan, file: string) =>
  plan.kind === 'planned' ? { id: plan.id, action: plan.action, file } : null

export function main(argv: readonly string[], env: NodeJS.ProcessEnv = process.env): number {
  const out = (s: string) => process.stdout.write(`${s}\n`)
  let json = false
  try {
    const { values } = parseArgs({
      args: [...argv],
      strict: true,
      options: {
        dag: { type: 'string' },
        blueprint: { type: 'string' },
        'wave-id': { type: 'string' },
        room: { type: 'string' },
        decision: { type: 'string' },
        'depends-on': { type: 'string' },
        'post-land-trigger-cmd': { type: 'string' },
        'post-land-relay-room': { type: 'string' },
        'post-land-relay-message': { type: 'string' },
        ledger: { type: 'string' },
        'state-dir': { type: 'string' },
        replace: { type: 'boolean', default: false },
        'dry-run': { type: 'boolean', default: false },
        json: { type: 'boolean', default: false },
        help: { type: 'boolean', default: false },
      },
    })
    json = values.json
    if (values.help) {
      out(USAGE.trimEnd())
      return 0
    }
    if ((values.dag === undefined) === (values.blueprint === undefined))
      throw new UsageError('pass exactly one of --dag <dag.json> or --blueprint <blueprint.md>')
    for (const name of ['wave-id', 'decision'] as const)
      if (!values[name]?.trim()) throw new UsageError(`--${name} is required`)
    const request = barrierRequest({
      'post-land-trigger-cmd': values['post-land-trigger-cmd'],
      'post-land-relay-room': values['post-land-relay-room'],
      'post-land-relay-message': values['post-land-relay-message'],
    })
    const source = resolve(values.dag ?? values.blueprint ?? '')
    const text = readFileSync(source, 'utf8')
    const doc = values.dag !== undefined ? parseDagJson(text, source) : extractBlueprintDag(text)
    const waves = compileCouncilWaves({
      doc,
      baseDir: dirname(source),
      waveId: values['wave-id']?.trim() ?? '',
      room: values.room?.trim() || DEFAULT_ROOM,
      decision: values.decision?.trim() ?? '',
      dependsOn: csv(values['depends-on']),
      readFile: p => readFileSync(p, 'utf8'),
    })
    const stateDir = resolve(values['state-dir']?.trim() || resolveKovoStateDir(env))
    const ledgerPath = resolve(values.ledger?.trim() || join(stateDir, WAVE_LEDGER_FILE))
    const opts = {
      replace: values.replace,
      at: new Date().toISOString(),
      note: `council-to-wave-ledger ${values.dag !== undefined ? 'dag' : 'blueprint'} ${basename(source)}`,
    }
    const triggersPath = join(stateDir, TRIGGERS_FILENAME)
    const merge = (fresh: WaveLedger, triggersText: string | null) => {
      const merged = mergeCompiledWaves(fresh, waves, opts)
      const plan = planWaveBarrier(triggersText, {
        request,
        waveId: values['wave-id']?.trim() ?? '',
        streams: waves.flatMap(w => w.streams),
        anchors: waves.map(w => merged.ledger.waves[w.wave].registeredAt),
        replace: values.replace,
      })
      if (plan.kind === 'refused') throw new CouncilWaveError([plan.detail])
      return { ...merged, plan }
    }
    let actions: Record<string, MergeAction> = {}
    let barrier: BarrierPlan = { kind: 'none' }
    if (values['dry-run']) {
      const merged = merge(loadLedger(ledgerPath), readFileTextOrNull(triggersPath))
      actions = merged.actions
      barrier = merged.plan
    } else
      withTriggersFile(triggersPath, (triggersText, publish) => {
        updateLedger(ledgerPath, fresh => {
          const merged = merge(fresh, triggersText)
          actions = merged.actions
          barrier = merged.plan
          publish(merged.plan)
          return merged.ledger
        })
      })
    const trigger = barrierReport(barrier, triggersPath)
    const wakeStamp = values['dry-run'] ? null : join(stateDir, 'drainer-wake.stamp')
    if (wakeStamp !== null)
      signalDrainerWake({
        stateDir,
        reason: `council-to-wave-ledger ${values['wave-id']?.trim()}`,
        env,
      })
    if (json) {
      const rows = waves.map(w => ({ ...w, action: actions[w.wave] }))
      out(
        JSON.stringify(
          {
            ok: true,
            dryRun: values['dry-run'],
            ledger: ledgerPath,
            wakeStamp,
            waves: rows,
            postLandTrigger: trigger,
          },
          null,
          2,
        ),
      )
    } else {
      for (const w of waves)
        out(
          `WAVE_COMPILED ${w.wave} action=${actions[w.wave]} room=${w.room} deps=${w.deps.join(',') || '-'} ` +
            `streams=${w.streams.join(',')}`,
        )
      if (trigger) out(`WAVE_BARRIER ${trigger.id} action=${trigger.action} file=${trigger.file}`)
      out(wakeStamp ? `DRAINER_WAKE ${wakeStamp}` : `DRY_RUN ${ledgerPath} not written`)
    }
    return 0
  } catch (err) {
    if (err instanceof CouncilWaveError || err instanceof WaveLedgerError) {
      const errors = err instanceof CouncilWaveError ? err.errors : [err.message]
      for (const e of errors) process.stderr.write(`${TAG} ERROR ${e}\n`)
      if (json) out(JSON.stringify({ ok: false, errors }))
      return 1
    }
    const enoent =
      err instanceof Error && 'code' in err && (err.code === 'ENOENT' || err.code === 'EISDIR')
    if (err instanceof UsageError || enoent || (err instanceof TypeError && 'code' in err)) {
      process.stderr.write(`${TAG} ${messageOf(err)}\n${USAGE}`)
      return 2
    }
    throw err
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href)
  process.exitCode = main(process.argv.slice(2))
