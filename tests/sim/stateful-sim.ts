/**
 * Kovo-native stateful property simulation runner (zero external deps, `node --experimental-strip-types` clean).
 *
 * Design inspired by anomalyco/tear (MIT License, Copyright (c) 2026 Anomaly) — clean-room Kovo TypeScript
 * implementation with per-step isolated choice recording, failure-identity-preserving shortlex shrinking,
 * confirmation replay, and CRC-32C replay tokens.
 *
 *   - Every step records `{ actionId, choices, schedulePicks }` on its own tape, generated from its own PRNG stream
 *     (`splitmix64(seed, stepIndex)` -> Mulberry32), so deleting or shrinking step `i` never shifts step `i + 1`.
 *     A replayed tape that runs dry yields `0` (the shrink target), and every value is clamped to its draw bound.
 *   - Concurrent batches run under a {@link DeterministicScheduler}: exactly one task runs between yield points, the
 *     next one is chosen by a recorded schedule pick (never wall-clock luck), and tasks blocked on a real promise are
 *     woken by the microtask queue alone. Virtual timers fire from the same picks once no task can run.
 *   - A failure carries an explicit {@link FailureOrigin} id. The first failing trace is re-run once on a fresh world
 *     (confirmation replay; a pass or an identity flip is a {@link FlakyFailure}), then shrunk shortlex-canonically
 *     while preserving that id; distinct secondary ids met while shrinking are harvested (max 4).
 *   - The shrunk trace prints as a portable `ksim1_<base64url(body || crc32c)>` token; `KOVO_SIM_REPLAY` replays it.
 */

// ---- failure identity -------------------------------------------------------------------------------------------

export interface FailureOrigin {
  /** Stable identity (`inv:<name>`, `sim:<name>` or `exception:<ErrorName>`); shrinking preserves exactly this. */
  readonly id: string
  readonly detail: string
}

export class InvariantFailure extends Error {
  readonly origin: FailureOrigin
  constructor(id: string, detail: string) {
    super(`${id}: ${detail}`)
    this.name = 'InvariantFailure'
    this.origin = { id, detail }
  }
}

/** The confirmation replay of a failing trace passed, or failed with a different identity. */
export class FlakyFailure extends Error {
  readonly first: FailureOrigin
  readonly replayed: FailureOrigin | null
  readonly token: string
  constructor(first: FailureOrigin, replayed: FailureOrigin | null, token: string) {
    const again = replayed === null ? 'passed' : `failed as ${replayed.id}`
    super(
      `flaky failure: ${first.id} did not reproduce on a fresh world (replay ${again}); trace ${token}`,
    )
    this.name = 'FlakyFailure'
    this.first = first
    this.replayed = replayed
    this.token = token
  }
}

export function check(cond: boolean, id: string, detail: () => string): asserts cond {
  if (!cond) throw new InvariantFailure(id, detail())
}

const originOf = (err: unknown): FailureOrigin => {
  if (err instanceof InvariantFailure) return err.origin
  const name = err instanceof Error ? err.name : typeof err
  const detail = err instanceof Error ? err.message : String(err)
  return { id: `exception:${name}`, detail }
}

// ---- traces -----------------------------------------------------------------------------------------------------

export interface StepRecord {
  readonly actionId: number
  readonly choices: readonly number[]
  readonly schedulePicks: readonly number[]
}

export interface SimTrace {
  readonly seed: bigint
  readonly steps: readonly StepRecord[]
}

const UINT32_MAX = 0xffff_ffff
const MASK64 = (1n << 64n) - 1n

/** splitmix64 finalizer: one 64-bit output per 64-bit input. */
export function splitmix64(x: bigint): bigint {
  let z = (x + 0x9e37_79b9_7f4a_7c15n) & MASK64
  z = ((z ^ (z >> 30n)) * 0xbf58_476d_1ce4_e5b9n) & MASK64
  z = ((z ^ (z >> 27n)) * 0x94d0_49bb_1331_11ebn) & MASK64
  return z ^ (z >> 31n)
}

/** Mulberry32 over one 32-bit state: the per-step stream. */
export function mulberry32(seed: number): () => number {
  let a = seed >>> 0
  return () => {
    a = (a + 0x6d2b_79f5) >>> 0
    let t = a
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 4_294_967_296
  }
}

const stepStream = (seed: bigint, index: number): (() => number) =>
  mulberry32(Number(splitmix64(seed ^ splitmix64(BigInt(index))) & 0xffff_ffffn))

/** One step's tape: replays `source` (clamped, `0` once dry) or draws from `rng`; records what was consumed. */
class Tape {
  readonly recorded: number[] = []
  readonly #source: readonly number[]
  readonly #rng: (() => number) | null
  constructor(source: readonly number[], rng: (() => number) | null) {
    this.#source = source
    this.#rng = rng
  }

  draw(bound: number): number {
    if (!Number.isSafeInteger(bound) || bound < 1 || bound > UINT32_MAX + 1)
      throw new RangeError(`stateful-sim: draw bound ${bound} outside [1, 2^32]`)
    if (bound === 1) return 0
    const at = this.recorded.length
    const raw =
      at < this.#source.length
        ? this.#source[at]!
        : this.#rng === null
          ? 0
          : Math.floor(this.#rng() * bound)
    const value = Math.min(raw, bound - 1)
    this.recorded.push(value)
    return value
  }
}

// ---- deterministic scheduler ------------------------------------------------------------------------------------

/** Await to hand control back to the scheduler (one yield point). */
export type YieldPoint = () => Promise<void>
export type SimTask = (yieldPoint: YieldPoint, clock: VirtualClock) => Promise<void>

/** Virtual time: starts at 0 and moves only when every task is blocked on it (never the wall clock). */
export interface VirtualClock {
  nowMs(): number
  /** Run `fn` once `ms` virtual milliseconds from now; returns the id {@link VirtualClock.cancel} takes. */
  scheduleAfter(ms: number, fn: () => void): number
  /** `false` when the timer already fired, was cancelled or never existed. */
  cancel(id: number): boolean
  pendingTimerCount(): number
}

interface VirtualTimer {
  readonly id: number
  readonly deadlineMs: number
  readonly fn: () => void
}

const firesBefore = (a: VirtualTimer, b: VirtualTimer): boolean =>
  a.deadlineMs !== b.deadlineMs ? a.deadlineMs < b.deadlineMs : a.id < b.id

/** Binary min-heap by `(deadlineMs, id)`: equal deadlines keep scheduling order. */
class TimerHeap {
  readonly #heap: VirtualTimer[] = []

  get size(): number {
    return this.#heap.length
  }

  peek(): VirtualTimer | undefined {
    return this.#heap[0]
  }

  push(timer: VirtualTimer): void {
    this.#heap.push(timer)
    this.#siftUp(this.#heap.length - 1)
  }

  /** Every timer due at `nowMs`, in scheduling order. */
  due(nowMs: number): VirtualTimer[] {
    return this.#heap.filter(t => t.deadlineMs <= nowMs).sort((a, b) => a.id - b.id)
  }

  remove(id: number): boolean {
    const at = this.#heap.findIndex(t => t.id === id)
    if (at < 0) return false
    const last = this.#heap.pop()!
    if (at === this.#heap.length) return true
    this.#heap[at] = last
    this.#siftDown(at)
    this.#siftUp(at)
    return true
  }

  #siftUp(from: number): void {
    for (let at = from; at > 0;) {
      const parent = (at - 1) >> 1
      if (!firesBefore(this.#heap[at]!, this.#heap[parent]!)) return
      this.#swap(at, parent)
      at = parent
    }
  }

  #siftDown(from: number): void {
    for (let at = from; ;) {
      let least = at
      for (const child of [2 * at + 1, 2 * at + 2])
        if (child < this.#heap.length && firesBefore(this.#heap[child]!, this.#heap[least]!))
          least = child
      if (least === at) return
      this.#swap(at, least)
      at = least
    }
  }

  #swap(a: number, b: number): void {
    ;[this.#heap[a], this.#heap[b]] = [this.#heap[b]!, this.#heap[a]!]
  }
}

const flushMicrotasks = (): Promise<void> => new Promise(resolve => setImmediate(resolve))

/**
 * Interleaves 2..n async tasks: between two flushes exactly one runnable resumes, picked by `pick(runnables)`. The
 * runnables are the parked tasks (by index) followed by the due virtual timers (by scheduling order), so the firing
 * order of same-deadline timers is a recorded pick like any other. With no runnable left, virtual time jumps to the
 * earliest deadline. A task awaiting something other than its yield point (a lock another task holds, a virtual
 * timer) is neither parked nor done; when nothing is runnable, no timer is pending and some tasks are not done, the
 * batch is deadlocked (`sim:deadlock`). Only microtask-settled awaits and virtual timers are supported: a real-timer
 * await reads as a deadlock (fail closed, never wall-clock luck).
 *
 * `run` returns once every task is done; timers still pending then never fire (`pendingTimerCount` exposes them).
 */
export class DeterministicScheduler implements VirtualClock {
  readonly #pick: (n: number) => number
  readonly #settle: () => Promise<void>
  readonly #timers = new TimerHeap()
  #nowMs = 0
  #nextTimerId = 0
  /** `settle` resolves once nothing outside this scheduler can still wake a task (default: one event-loop turn). */
  constructor(pick: (n: number) => number, settle: () => Promise<void> = flushMicrotasks) {
    this.#pick = pick
    this.#settle = settle
  }

  nowMs(): number {
    return this.#nowMs
  }

  scheduleAfter(ms: number, fn: () => void): number {
    if (!Number.isFinite(ms) || ms < 0)
      throw new RangeError(`stateful-sim: timer delay ${ms} is not a finite non-negative number`)
    const id = this.#nextTimerId++
    this.#timers.push({ id, deadlineMs: this.#nowMs + ms, fn })
    return id
  }

  cancel(id: number): boolean {
    return this.#timers.remove(id)
  }

  pendingTimerCount(): number {
    return this.#timers.size
  }

  async run(tasks: readonly SimTask[]): Promise<void> {
    const parked = new Map<number, () => void>()
    const done = new Set<number>()
    let failure: { readonly err: unknown } | null = null
    tasks.forEach((task, index) => {
      const started = new Promise<void>(resolve => parked.set(index, resolve))
      const yieldPoint: YieldPoint = () => new Promise<void>(resolve => parked.set(index, resolve))
      void started
        .then(() => task(yieldPoint, this))
        .catch((err: unknown) => void (failure ??= { err }))
        .finally(() => done.add(index))
    })
    for (;;) {
      await this.#settle()
      if (failure !== null) throw (failure as { readonly err: unknown }).err
      if (done.size === tasks.length) return
      const runnable = this.#runnables(parked)
      if (runnable.length === 0) {
        const next = this.#timers.peek()
        if (next === undefined)
          throw new InvariantFailure(
            'sim:deadlock',
            `${tasks.length - done.size} task(s) blocked, none parked`,
          )
        this.#nowMs = next.deadlineMs
        runnable.push(...this.#runnables(parked))
      }
      runnable[runnable.length === 1 ? 0 : this.#pick(runnable.length)]!()
    }
  }

  #runnables(parked: Map<number, () => void>): (() => void)[] {
    const tasks = [...parked].sort(([a], [b]) => a - b)
    return [
      ...tasks.map(([index, resume]) => () => {
        parked.delete(index)
        resume()
      }),
      ...this.#timers.due(this.#nowMs).map(timer => () => {
        this.#timers.remove(timer.id)
        timer.fn()
      }),
    ]
  }
}

// ---- model ------------------------------------------------------------------------------------------------------

export interface StepContext {
  readonly stepIndex: number
  /** A recorded choice in `[0, bound)` (`bound === 1` records nothing). */
  draw(bound: number): number
  /** Run tasks concurrently; their interleaving is recorded on this step's schedule tape. */
  concurrently(tasks: readonly SimTask[]): Promise<void>
}

export interface SimAction<W> {
  readonly name: string
  run(world: W, ctx: StepContext): Promise<void> | void
}

export interface StatefulModel<W> {
  readonly name: string
  readonly actions: readonly SimAction<W>[]
  /** A fresh world per execution (each trial, each confirmation replay, each shrink candidate). */
  setup(): W
  /** Deterministic disposal of every per-world handle (always runs, pass or fail). */
  teardown(world: W): void | Promise<void>
  /** Hard invariants checked after every step (throw {@link InvariantFailure}). */
  invariants(world: W): void
}

type Execution =
  | { readonly kind: 'passed'; readonly trace: SimTrace }
  | { readonly kind: 'failed'; readonly trace: SimTrace; readonly origin: FailureOrigin }

/** Execute `steps` (replayed) then, while `generate > 0` steps remain, fresh steps from `seed`'s per-step streams. */
async function execute<W>(
  model: StatefulModel<W>,
  seed: bigint,
  steps: readonly StepRecord[],
  generate: number,
): Promise<Execution> {
  const world = model.setup()
  const ran: StepRecord[] = []
  try {
    for (let index = 0; index < steps.length + generate; index += 1) {
      const replay = steps[index]
      const rng = replay === undefined ? stepStream(seed, index) : null
      const actionId =
        replay === undefined
          ? Math.floor(rng!() * model.actions.length)
          : Math.min(replay.actionId, model.actions.length - 1)
      const choices = new Tape(replay?.choices ?? [], rng)
      const picks = new Tape(replay?.schedulePicks ?? [], rng)
      const record = (): StepRecord => ({
        actionId,
        choices: choices.recorded,
        schedulePicks: picks.recorded,
      })
      const ctx: StepContext = {
        stepIndex: index,
        draw: bound => choices.draw(bound),
        concurrently: tasks => new DeterministicScheduler(n => picks.draw(n)).run(tasks),
      }
      try {
        await model.actions[actionId]!.run(world, ctx)
        model.invariants(world)
      } catch (err) {
        ran.push(record())
        return { kind: 'failed', trace: { seed, steps: ran }, origin: originOf(err) }
      }
      ran.push(record())
    }
    return { kind: 'passed', trace: { seed, steps: ran } }
  } finally {
    await model.teardown(world)
  }
}

const replayTrace = <W>(model: StatefulModel<W>, trace: SimTrace) =>
  execute(model, trace.seed, trace.steps, 0)

// ---- shortlex shrinker ------------------------------------------------------------------------------------------

const flatten = (t: SimTrace): number[] =>
  t.steps.flatMap(s => [
    s.actionId,
    s.choices.length,
    ...s.choices,
    s.schedulePicks.length,
    ...s.schedulePicks,
  ])

/** Shortlex order: fewer steps, then a shorter flat tape, then lexicographically smaller values. */
export function compareTraces(a: SimTrace, b: SimTrace): number {
  if (a.steps.length !== b.steps.length) return a.steps.length - b.steps.length
  const [fa, fb] = [flatten(a), flatten(b)]
  if (fa.length !== fb.length) return fa.length - fb.length
  for (let i = 0; i < fa.length; i += 1) if (fa[i] !== fb[i]) return fa[i]! - fb[i]!
  return 0
}

export interface ShrinkBudget {
  readonly maxShrinkTrials: number
  readonly maxShrinkStalls: number
}

export const DEFAULT_SHRINK_BUDGET: ShrinkBudget = { maxShrinkTrials: 300, maxShrinkStalls: 80 }

/** Max distinct secondary failure identities kept while shrinking. */
const MAX_SECONDARY_FAILURES = 4

interface ShrinkResult {
  readonly trace: SimTrace
  /** The shrunk trace's own failure (same `id` as the target, its detail re-derived on the smaller trace). */
  readonly origin: FailureOrigin
  readonly secondaries: readonly FailureOrigin[]
  readonly trials: number
}

async function shrink<W>(
  model: StatefulModel<W>,
  start: SimTrace,
  target: FailureOrigin,
  budget: ShrinkBudget,
): Promise<ShrinkResult> {
  let best = start
  let bestOrigin = target
  let trials = 0
  let stalls = 0
  const seen = new Set<string>([encodeReplayToken(start)])
  const secondaries = new Map<string, FailureOrigin>()
  const exhausted = () => trials >= budget.maxShrinkTrials || stalls >= budget.maxShrinkStalls
  /** Try one candidate; adopt its (normalized) failing trace when it keeps `target.id` and is shortlex-smaller. */
  const attempt = async (steps: readonly StepRecord[]): Promise<boolean> => {
    const candidate: SimTrace = { seed: best.seed, steps }
    const key = encodeReplayToken(candidate)
    if (exhausted() || seen.has(key) || compareTraces(candidate, best) >= 0) return false
    seen.add(key)
    trials += 1
    const result = await replayTrace(model, candidate)
    if (result.kind === 'failed' && result.origin.id === target.id) {
      if (compareTraces(result.trace, best) < 0) {
        best = result.trace
        bestOrigin = result.origin
        stalls = 0
        return true
      }
    } else if (
      result.kind === 'failed' &&
      !secondaries.has(result.origin.id) &&
      secondaries.size < MAX_SECONDARY_FAILURES
    ) {
      secondaries.set(result.origin.id, result.origin)
    }
    stalls += 1
    return false
  }
  const withStep = (i: number, step: StepRecord) => best.steps.map((s, j) => (j === i ? step : s))
  /** Binary-search one tape slot toward 0 (`get`/`set` address the slot on the current best). */
  const minimizeSlot = async (
    get: (t: SimTrace) => number | undefined,
    set: (t: SimTrace, v: number) => readonly StepRecord[],
  ): Promise<boolean> => {
    const value = get(best)
    if (value === undefined || value === 0) return false
    if (await attempt(set(best, 0))) return true
    let [lo, hi, improved] = [0, value, false]
    while (hi - lo > 1 && !exhausted()) {
      const mid = lo + Math.floor((hi - lo) / 2)
      if (get(best) !== hi) break
      if (await attempt(set(best, mid))) [hi, improved] = [mid, true]
      else lo = mid
    }
    return improved
  }

  for (let changed = true; changed && !exhausted();) {
    changed = false
    // Pass 1 — DeleteStepChunks: halving chunk sizes, back to front.
    for (
      let size = Math.max(1, Math.floor(best.steps.length / 2));
      size >= 1;
      size = Math.floor(size / 2)
    ) {
      for (let from = best.steps.length - size; from >= 0; from -= 1)
        if (await attempt([...best.steps.slice(0, from), ...best.steps.slice(from + size)]))
          changed = true
      if (size === 1) break
    }
    // Pass 2 — MinimizeStepChoices: truncate each tape (a dry tape replays 0, so later slots zero together and
    // a re-interpreted suffix cannot trap the search), then binary-search the action id, every choice and every
    // schedule pick toward 0.
    for (let i = 0; i < best.steps.length; i += 1) {
      const step = (t: SimTrace) => t.steps[i]
      for (const tape of ['choices', 'schedulePicks'] as const)
        for (let k = 0; k < (step(best)?.[tape].length ?? 0); k += 1)
          if (await attempt(withStep(i, { ...step(best)!, [tape]: step(best)![tape].slice(0, k) })))
            changed = true
      if (
        await minimizeSlot(
          t => step(t)?.actionId,
          (t, v) => withStep(i, { ...step(t)!, actionId: v }),
        )
      )
        changed = true
      for (const tape of ['choices', 'schedulePicks'] as const)
        for (let k = 0; k < (step(best)?.[tape].length ?? 0); k += 1) {
          const get = (t: SimTrace) => step(t)?.[tape][k]
          const set = (t: SimTrace, v: number) =>
            withStep(i, { ...step(t)!, [tape]: step(t)![tape].map((x, j) => (j === k ? v : x)) })
          if (await minimizeSlot(get, set)) changed = true
        }
    }
    // Pass 3 — SwapAdjacentSteps: canonical order of independent steps.
    for (let i = 0; i + 1 < best.steps.length; i += 1) {
      const swapped = [...best.steps]
      ;[swapped[i], swapped[i + 1]] = [swapped[i + 1]!, swapped[i]!]
      if (await attempt(swapped)) changed = true
    }
  }
  return { trace: best, origin: bestOrigin, secondaries: [...secondaries.values()], trials }
}

// ---- CRC-32C replay token ---------------------------------------------------------------------------------------

const CRC32C_TABLE = (() => {
  const table = new Uint32Array(256)
  for (let n = 0; n < 256; n += 1) {
    let c = n
    for (let k = 0; k < 8; k += 1) c = c & 1 ? 0x82f6_3b78 ^ (c >>> 1) : c >>> 1
    table[n] = c >>> 0
  }
  return table
})()

/** Castagnoli CRC-32C (reflected polynomial `0x82F63B78`). */
export function crc32c(bytes: Uint8Array): number {
  let crc = 0xffff_ffff
  for (const byte of bytes) crc = CRC32C_TABLE[(crc ^ byte) & 0xff]! ^ (crc >>> 8)
  return (crc ^ 0xffff_ffff) >>> 0
}

const TOKEN_PREFIX = 'ksim1_'
const MAGIC = [0x4b, 0x53, 0x49, 0x4d] // "KSIM"
const TOKEN_VERSION = 1
const HEADER_BYTES = MAGIC.length + 1 + 8
const CRC_BYTES = 4
const BASE64URL_RE = /^[A-Za-z0-9_-]*$/

function pushVarint(out: number[], value: number): void {
  if (!Number.isSafeInteger(value) || value < 0 || value > UINT32_MAX)
    throw new RangeError(`stateful-sim token: value ${value} is not a uint32`)
  let v = value
  while (v >= 0x80) {
    out.push((v % 0x80) | 0x80)
    v = Math.floor(v / 0x80)
  }
  out.push(v)
}

/** `ksim1_<base64url("KSIM" | v1 | seed u64be | steps... | crc32c u32be)>`, unpadded. */
export function encodeReplayToken(trace: SimTrace): string {
  if (trace.seed < 0n || trace.seed > MASK64)
    throw new RangeError('stateful-sim token: seed is not a uint64')
  const body: number[] = [...MAGIC, TOKEN_VERSION]
  for (let shift = 56n; shift >= 0n; shift -= 8n) body.push(Number((trace.seed >> shift) & 0xffn))
  pushVarint(body, trace.steps.length)
  for (const step of trace.steps) {
    pushVarint(body, step.actionId)
    for (const tape of [step.choices, step.schedulePicks]) {
      pushVarint(body, tape.length)
      for (const v of tape) pushVarint(body, v)
    }
  }
  const crc = crc32c(Uint8Array.from(body))
  body.push(crc >>> 24, (crc >>> 16) & 0xff, (crc >>> 8) & 0xff, crc & 0xff)
  return TOKEN_PREFIX + Buffer.from(body).toString('base64url')
}

export class ReplayTokenError extends Error {
  constructor(detail: string) {
    super(`invalid ksim1 replay token: ${detail}`)
    this.name = 'ReplayTokenError'
  }
}

/** Fail-closed decoder: prefix, alphabet, length, CRC-32C, magic/version, varint bounds, no trailing bytes. */
export function decodeReplayToken(token: string): SimTrace {
  if (!token.startsWith(TOKEN_PREFIX))
    throw new ReplayTokenError(`missing '${TOKEN_PREFIX}' prefix`)
  const payload = token.slice(TOKEN_PREFIX.length)
  if (!BASE64URL_RE.test(payload)) throw new ReplayTokenError('payload is not unpadded base64url')
  if (payload.length % 4 === 1) throw new ReplayTokenError('payload length is not valid base64url')
  const bytes = Buffer.from(payload, 'base64url')
  if (bytes.length < HEADER_BYTES + 1 + CRC_BYTES)
    throw new ReplayTokenError(`truncated (${bytes.length} bytes)`)
  const body = bytes.subarray(0, bytes.length - CRC_BYTES)
  if (bytes.readUInt32BE(bytes.length - CRC_BYTES) !== crc32c(body))
    throw new ReplayTokenError('CRC-32C mismatch (corrupted or truncated)')
  if (MAGIC.some((b, i) => body[i] !== b)) throw new ReplayTokenError('bad magic (expected "KSIM")')
  if (body[MAGIC.length] !== TOKEN_VERSION)
    throw new ReplayTokenError(`unsupported version ${body[MAGIC.length]}`)
  const seed = body.readBigUInt64BE(MAGIC.length + 1)
  let at = HEADER_BYTES
  const varint = (): number => {
    let [value, scale] = [0, 1]
    for (;;) {
      if (at >= body.length) throw new ReplayTokenError('truncated varint')
      const byte = body[at++]!
      value += (byte & 0x7f) * scale
      if (value > UINT32_MAX) throw new ReplayTokenError('varint exceeds uint32')
      if ((byte & 0x80) === 0) return value
      scale *= 0x80
    }
  }
  const tape = (): number[] => Array.from({ length: varint() }, varint)
  const count = varint()
  const steps: StepRecord[] = []
  for (let i = 0; i < count; i += 1)
    steps.push({ actionId: varint(), choices: tape(), schedulePicks: tape() })
  if (at !== body.length) throw new ReplayTokenError(`${body.length - at} trailing byte(s)`)
  return { seed, steps }
}

// ---- runner -----------------------------------------------------------------------------------------------------

export interface SimOptions {
  readonly seed: bigint
  readonly trials: number
  readonly stepsPerTrial: number
  readonly shrinkBudget?: ShrinkBudget
  /** A `ksim1_` token to replay instead of searching; defaults to `process.env.KOVO_SIM_REPLAY`. */
  readonly replay?: string | null
}

export type SimReport =
  | { readonly kind: 'passed'; readonly trials: number; readonly steps: number }
  | {
      readonly kind: 'failed'
      readonly origin: FailureOrigin
      readonly trace: SimTrace
      readonly token: string
      readonly originalSteps: number
      readonly secondaries: readonly FailureOrigin[]
      readonly shrinkTrials: number
      readonly rendered: string
    }

const render = <W>(model: StatefulModel<W>, trace: SimTrace): string =>
  trace.steps
    .map(
      (s, i) =>
        `  #${i} ${model.actions[s.actionId]?.name ?? `?${s.actionId}`} choices=[${s.choices}] picks=[${s.schedulePicks}]`,
    )
    .join('\n')

/** Search `trials` seeded traces (or replay one token); confirm, shrink and tokenize the first failure. */
export async function runStatefulSim<W>(
  model: StatefulModel<W>,
  options: SimOptions,
): Promise<SimReport> {
  const replay =
    options.replay === undefined ? (process.env.KOVO_SIM_REPLAY ?? null) : options.replay
  let found: Extract<Execution, { kind: 'failed' }> | null = null
  let [trials, steps] = [0, 0]
  if (replay !== null && replay !== '') {
    const result = await replayTrace(model, decodeReplayToken(replay))
    if (result.kind === 'passed')
      return { kind: 'passed', trials: 1, steps: result.trace.steps.length }
    found = result
  }
  for (let t = 0; found === null && t < options.trials; t += 1) {
    const seed = splitmix64((options.seed + BigInt(t)) & MASK64)
    const result = await execute(model, seed, [], options.stepsPerTrial)
    trials += 1
    steps += result.trace.steps.length
    if (result.kind === 'failed') found = result
  }
  if (found === null) return { kind: 'passed', trials, steps }
  const confirm = await replayTrace(model, found.trace)
  if (confirm.kind === 'passed' || confirm.origin.id !== found.origin.id)
    throw new FlakyFailure(
      found.origin,
      confirm.kind === 'passed' ? null : confirm.origin,
      encodeReplayToken(found.trace),
    )
  const shrunk = await shrink(
    model,
    found.trace,
    found.origin,
    options.shrinkBudget ?? DEFAULT_SHRINK_BUDGET,
  )
  const token = encodeReplayToken(shrunk.trace)
  return {
    kind: 'failed',
    origin: shrunk.origin,
    trace: shrunk.trace,
    token,
    originalSteps: found.trace.steps.length,
    secondaries: shrunk.secondaries,
    shrinkTrials: shrunk.trials,
    rendered:
      `${model.name}: ${shrunk.origin.id} (${shrunk.origin.detail})\n` +
      `shrunk ${found.trace.steps.length} -> ${shrunk.trace.steps.length} step(s) in ${shrunk.trials} trial(s):\n` +
      `${render(model, shrunk.trace)}\n` +
      (shrunk.secondaries.length === 0
        ? ''
        : `secondary failures: ${shrunk.secondaries.map(s => s.id).join(', ')}\n`) +
      `replay: KOVO_SIM_REPLAY=${token}`,
  }
}

/** {@link runStatefulSim}, throwing the rendered report on failure. */
export async function assertStatefulSim<W>(
  model: StatefulModel<W>,
  options: SimOptions,
): Promise<void> {
  const report = await runStatefulSim(model, options)
  if (report.kind === 'failed') throw new Error(report.rendered)
}
