/**
 * Solo fan-out for scripts/merge-batch.mjs: when a batch gate FAILS (not MAIN_RED), every member is gated solo in
 * parallel, one in-flight gate per eligible pool node, the remainder queued as nodes free up. Solo passers land on
 * a rolling basis while the remaining solos still run (`runRollingFanout`): a freed slot gates (current base +
 * waiting passers) and lands it, so a passer waits about one more gate instead of the slowest solo gate.
 * Parallelism comes only from the placement slots (no numeric cap). The rolling fan-out serves red groups of <= 2
 * members; a red group of >= 3 takes the O(log N) binary split (`runBinarySplit`: halves gated concurrently, a green
 * half lands as one batch, a red half recurses), which also isolates a rolling group whose passers fail together.
 *
 * Pure orchestration: no pool / git / gate imports (merge-batch.mjs injects them), so `.mts` stays free of the
 * untyped legacy `.mjs` modules.
 */
import { AsyncLocalStorage } from 'node:async_hooks'
import type { EjectOwners, TestOwnership } from './merge-batch-blame.mts'
import { assertNever } from './merge-infra-verdict.mts'

/** One placement slot: a pinned pool host (bisect parity: `local` pins the local node) or the gate's own placement. */
export interface FanoutSlot {
  hint: 'remote' | 'local'
  host: string
}

/** Minimal gate-result shape the fan-out reads (merge-batch.mjs `test()` result). */
export interface SoloGateResult {
  group: readonly unknown[]
  pass: boolean
}

/** Whether a merge gate may run on this host (merge-local-gate-state `localGateState`: registry and packages). */
export type LocalGate = 'enabled' | 'disabled'

/**
 * Placement slots for a solo fan-out: one per resolved pool host (pinned), or — when the pool offers no eligible
 * remote (null) — the legacy bisect pair (`remote` hint + `local` hint) on the gate's own placement. With `local`
 * disabled no slot is ever local: a lone `remote` slot (the gate's own remote-only placement), and a `local` host
 * the caller resolved is dropped. `local` defaults to 'enabled' only for callers with no registry view
 * (merge-train-batch-size `batchCeiling` sizing); merge-batch always passes `localGateState()`.
 */
export function soloFanoutSlots(
  hosts: readonly string[] | null,
  local: LocalGate = 'enabled',
): FanoutSlot[] {
  const pinned = (hosts ?? []).filter(host => local === 'enabled' || host !== 'local')
  if (!pinned.length) {
    return local === 'enabled'
      ? [
          { hint: 'remote', host: '' },
          { hint: 'local', host: '' },
        ]
      : [{ hint: 'remote', host: '' }]
  }
  return pinned.map(host => ({ hint: host === 'local' ? 'local' : 'remote', host }))
}

/** A solo passer awaiting its rolling landing: the solo gate result and when that gate passed. */
export interface RollingPasser<R> {
  readonly result: R
  readonly passedAt: number
}

export interface RollingFanoutIo<M, R> {
  /** Gate one member solo on the given slot. */
  readonly gateOne: (member: M, slot: FanoutSlot) => Promise<R>
  /** Did this solo result pass (and is it a gated member, not a conflict/NOOP drop)? */
  readonly isPass: (result: R) => boolean
  /** Gate (current base + these passers) on `slot` and land on PASS; a red group bisects itself. */
  readonly roll: (passers: readonly R[], slot: FanoutSlot) => Promise<void>
  /** After `roll`: did this passer land (MERGED / WOULD_MERGE)? */
  readonly isLanded: (result: R) => boolean
  readonly now: () => number
  /** ROLLING_LAND telemetry sink. */
  readonly say: (line: string) => void
  /** Decision-ledger sink (merge-batch-decision-ledger `rolling_land`): the passers one rolling group landed. */
  readonly landed: (landed: readonly R[]) => void
}

/**
 * Rolling solo fan-out: gate every member solo with at most `slots.length` gates in flight, and whenever a slot
 * frees up while solo passers are waiting, spend that slot on ONE rolling group (current base + every waiting
 * passer) BEFORE pulling the next solo member. At most one rolling group is in flight: groups land by CAS on the
 * base, so a second concurrent group built on the same base could only lose the race and re-gate. Passers that
 * pass while a group is in flight form the next group. Solo results are returned in member order. A gate
 * rejection propagates only after every in-flight gate/roll settles (fail closed: the caller never mistakes a crashed
 * gate for a verdict, and no sibling roll lands after the rejection is observed).
 */
export async function runRollingFanout<M, R>(
  members: readonly M[],
  slots: readonly FanoutSlot[],
  io: RollingFanoutIo<M, R>,
): Promise<R[]> {
  if (!slots.length) throw new Error('runRollingFanout: no placement slots')
  const out: R[] = new Array(members.length)
  const waiting: RollingPasser<R>[] = []
  let next = 0
  let rolling = false
  let groups = 0
  const rollGroup = async (slot: FanoutSlot) => {
    const group = waiting.splice(0)
    const k = ++groups
    await io.roll(
      group.map(p => p.result),
      slot,
    )
    const landed = group.filter(p => io.isLanded(p.result))
    if (!landed.length) return
    const waitMs = io.now() - Math.min(...landed.map(p => p.passedAt))
    io.say(formatRollingLandLine({ group: k, passers: landed.length, waitMs }))
    io.landed(landed.map(p => p.result))
  }
  // First gate/roll rejection: siblings stop pulling new work, but in-flight gates/rolls are awaited (no orphaned
  // landing keeps mutating the base after the caller has seen the rejection); then the first error is rethrown.
  let failure: { readonly error: unknown } | null = null
  // Exit only when no solo work remains and the waiting passers belong to the in-flight roller (it re-checks
  // `waiting` after its group settles, so nothing is stranded).
  const worker = async (slot: FanoutSlot) => {
    try {
      for (;;) {
        if (failure) return
        if (!rolling && waiting.length) {
          rolling = true
          try {
            await rollGroup(slot)
          } finally {
            rolling = false
          }
        } else if (next < members.length) {
          const i = next++
          out[i] = await io.gateOne(members[i], slot)
          if (io.isPass(out[i])) waiting.push({ result: out[i], passedAt: io.now() })
        } else return
      }
    } catch (error) {
      failure ??= { error }
    }
  }
  await Promise.all(slots.map(worker))
  if (failure) throw (failure as { readonly error: unknown }).error
  return out
}

/** The structured ROLLING_LAND telemetry line (one per rolling group that landed >= 1 passer). */
export function formatRollingLandLine(s: {
  group: number
  passers: number
  waitMs: number
}): string {
  return `ROLLING_LAND group=${s.group} passers=${s.passers} wait_ms=${s.waitMs}`
}

/** Split solo results into gated passers / gated failures (conflict- or NOOP-dropped members have an empty group). */
export function partitionSolo<R extends SoloGateResult>(
  results: readonly R[],
): { passed: R[]; failed: R[] } {
  const gated = results.filter(r => r.group.length > 0)
  return { passed: gated.filter(r => r.pass), failed: gated.filter(r => !r.pass) }
}

export const SOLO_FANOUT_TAG = 'SOLO_FANOUT'
/** The structured SOLO_FANOUT telemetry line (one per fan-out). */
export function formatSoloFanoutLine(s: {
  batch: number
  nodes: number
  passed: number
  failed: number
  wallMs: number
}): string {
  return `${SOLO_FANOUT_TAG} batch=${s.batch} nodes=${s.nodes} passed=${s.passed} failed=${s.failed} wall_ms=${s.wallMs}`
}

/** Who leaves a typecheck / static-only red gate (merge-batch-static-attribution), always a proper subset of it. */
export type StaticEjection<M> =
  | {
      /** The gate log's line evidence names the owners. */
      readonly kind: 'line'
      readonly own: EjectOwners<M>
      readonly note: (owner: M, files: readonly string[]) => string
    }
  /**
   * The failed checks pass on base and fail on base + each of these members alone; or only these members run the
   * container tests that refused the tip (merge-batch-settle-red.mts `settleRefusedTip`).
   */
  | { readonly kind: 'rerun'; readonly culprits: readonly M[] }

/** The attribution of a red batch gate: a static ejection, else the failing-test owner set. */
export type RedAttribution<M> =
  | StaticEjection<M>
  | {
      readonly kind: 'tests'
      readonly own: TestOwnership<M>
      readonly note: (owner: M, tests: readonly string[]) => string
    }

export interface BlameEjectionIo<M, R> {
  /** Gate the batch minus the ejected members, together (one gate on the current base). */
  readonly regate: (rest: readonly M[]) => Promise<R>
  /** Did the re-gate pass with >= 1 gated member? */
  readonly isPass: (result: R) => boolean
  /** Members the re-gate actually gated (conflict / NOOP drops excluded). */
  readonly gated: (result: R) => readonly M[]
  /** Attribute a red re-gate of round `round` (>= 2); `kept` (-> `settleRed`) when it is not static-only or names no culprit. */
  readonly attribute: (
    red: R,
    round: number,
  ) => Promise<StaticEjection<M> | { readonly kind: 'kept' }>
  /** Settle a red re-gate no round attributes as the new failure it is: the path of any failed group. */
  readonly settleRed: (red: R) => Promise<void>
  /** The failed-ticket path for a proven owner: red with it, green without it, on the failing files only it reaches. */
  readonly blame: (owner: M, tests: readonly string[], note: string) => void
  /** Land the green re-gate. */
  readonly land: (result: R) => Promise<void>
  /** Today's solo fan-out over `group`. */
  readonly fanout: (group: readonly M[]) => Promise<void>
  /** Gate each member on its own (never two together) and settle it on that gate. */
  readonly alone: (members: readonly M[]) => Promise<void>
  /** Decision-ledger sink (merge-batch-decision-ledger `blame_eject` / `blame_ambiguous`), before acting on `own`. */
  readonly record: (own: TestOwnership<M>) => void
}

/** A green re-gate without `own`: land it, blame each owner of an exclusive file, gate the shared owners solo. */
async function settleProvenOwners<M, R>(
  own: EjectOwners<M>,
  note: (owner: M, files: readonly string[]) => string,
  green: R,
  io: BlameEjectionIo<M, R>,
): Promise<void> {
  for (const o of own.owners)
    if (o.exclusive.length) io.blame(o.member, o.exclusive, note(o.member, o.exclusive))
  await io.land(green)
  const shared = own.owners.filter(o => !o.exclusive.length).map(o => o.member)
  if (shared.length) await io.fanout(shared)
}

/**
 * SPLIT-COST b, the one attribution path of a red batch:
 *  - `tests` / `ambiguous`: today's solo fan-out over the whole group;
 *  - `tests` / `eject` (`attributeFailingTests`, lib/merge-batch-blame.mts): the owner set leaves the batch and the
 *    rest re-gates as ONE group. A green re-gate lands; then each owner reaching a failing file no other member reaches
 *    is blamed (red with it, green without it) and owners whose files are all shared are gated solo (the re-gate proves
 *    only that the set holds the culprit). A red / unplaced re-gate proves nothing about the owners: they and every
 *    gated member fall back to the solo fan-out;
 *  - `line` / `rerun` (typecheck / static checks only): `ejectInRounds`, one re-gate per round of culprits.
 */
export async function runBlameEjection<M, R>(
  first: RedAttribution<M>,
  group: readonly M[],
  io: BlameEjectionIo<M, R>,
): Promise<void> {
  switch (first.kind) {
    case 'line':
      io.record(first.own)
      return ejectInRounds(first, group, io)
    case 'rerun':
      return ejectInRounds(first, group, io)
    case 'tests': {
      const { own, note } = first
      io.record(own)
      if (own.kind === 'ambiguous') return io.fanout(group)
      const ejected = new Set(own.owners.map(o => o.member))
      const again = await io.regate(group.filter(m => !ejected.has(m)))
      if (!io.isPass(again)) return io.fanout([...ejected, ...io.gated(again)])
      return settleProvenOwners(own, note, again, io)
    }
    default:
      return assertNever(first)
  }
}

function culpritsOf<M>(e: StaticEjection<M>): readonly M[] {
  switch (e.kind) {
    case 'line':
      return e.own.owners.map(o => o.member)
    case 'rerun':
      return e.culprits
    default:
      return assertNever(e)
  }
}

/**
 * Eject a static-only red gate's culprits and re-gate the rest together; a re-gate red for another static-only reason
 * is attributed and ejected the same way. Every round removes >= 1 member, so the rounds end without a cap.
 *  - Green: the rest lands. First-round line owners settle as proven (red with them, green without them). Any other
 *    culprit has no such proof (a later round was red without it too, a check re-run is no gate): it gates alone.
 *  - Red and unattributed: that result settles like any failed group's (`settleRed`), once; the culprits found so far
 *    gate alone after it.
 */
async function ejectInRounds<M, R>(
  first: StaticEjection<M>,
  group: readonly M[],
  io: BlameEjectionIo<M, R>,
): Promise<void> {
  const culprits = new Set<M>()
  let found = first
  let gated = group
  for (let round = 1; ; round++) {
    for (const m of culpritsOf(found)) culprits.add(m)
    const rest = gated.filter(m => !culprits.has(m))
    if (!rest.length || rest.length === gated.length)
      throw new Error(`static ejection round ${round}: ${rest.length} of ${gated.length} left`)
    const again = await io.regate(rest)
    if (io.isPass(again)) {
      if (round === 1 && first.kind === 'line')
        return settleProvenOwners(first.own, first.note, again, io)
      await io.land(again)
      return io.alone([...culprits])
    }
    gated = io.gated(again)
    const next = gated.length ? await io.attribute(again, round + 1) : { kind: 'kept' as const }
    if (next.kind === 'kept') {
      if (gated.length) await io.settleRed(again)
      return io.alone([...culprits])
    }
    found = next
  }
}

export interface SoloFanoutIo<M, R extends SoloGateResult> {
  /** Resolved pool hosts for the fan-out (null: the pool offers no eligible remote). */
  readonly hosts: () => Promise<readonly string[] | null>
  readonly local: () => LocalGate
  /** Decision-ledger sink (merge-batch-decision-ledger `solo_fanout`): the members and the slots they fan out to. */
  readonly fanout: (group: readonly M[], slots: readonly FanoutSlot[]) => void
  /** Decision-ledger sink (merge-batch-decision-ledger `rolling_land`): the passers one rolling group landed. */
  readonly landed: (landed: readonly R[]) => void
  readonly gateOne: (member: M, slot: FanoutSlot) => Promise<R>
  readonly roll: (passers: readonly R[], slot: FanoutSlot) => Promise<void>
  readonly isLanded: (result: R) => boolean
  /** Today's settle path for one failed solo gate (its exact solo log, or MAIN_RED). */
  readonly settle: (result: R) => Promise<void>
  readonly now: () => number
  readonly say: (line: string) => void
}

/**
 * merge-batch.mjs red batch: every member solo (one gate per placement slot); passers land in rolling groups as slots
 * free up; one SOLO_FANOUT line; then each failed solo gate settles in member order.
 */
export async function runSoloFanout<M, R extends SoloGateResult>(
  group: readonly M[],
  io: SoloFanoutIo<M, R>,
): Promise<void> {
  const t = io.now()
  const slots = soloFanoutSlots(await io.hosts(), io.local())
  io.fanout(group, slots)
  const solos = await runRollingFanout(group, slots, {
    now: io.now,
    say: io.say,
    landed: io.landed,
    gateOne: io.gateOne,
    isPass: res => res.group.length > 0 && res.pass,
    roll: io.roll,
    isLanded: io.isLanded,
  })
  const { passed, failed } = partitionSolo(solos)
  io.say(
    formatSoloFanoutLine({
      batch: group.length,
      nodes: slots.length,
      passed: passed.length,
      failed: failed.length,
      wallMs: io.now() - t,
    }),
  )
  for (const res of failed) await io.settle(res)
}

/** One half's gate outcome: `dropped` = the gate gated nobody (conflict / NOOP drops settle in `test()`). */
export type SplitOutcome = 'pass' | 'fail' | 'dropped'

/** One binary split decision: the group, its two halves and each half's gate outcome. */
export interface BinarySplitRecord<M> {
  readonly depth: number
  readonly group: readonly M[]
  readonly halves: readonly [readonly M[], readonly M[]]
  readonly outcomes: readonly [SplitOutcome, SplitOutcome]
}

/**
 * Wait for every side of a split, then rethrow the first rejection. A bare `Promise.all` would end the batch, and free
 * the merge lock, while another side can still land.
 */
export async function settleSides(sides: readonly Promise<void>[]): Promise<void> {
  const failure = (await Promise.allSettled(sides)).find(s => s.status === 'rejected')
  if (failure) throw failure.reason
}

export interface BinarySplitIo<M, R> {
  /** Gate one half (both halves are gated concurrently on the current base). */
  readonly gateHalf: (half: readonly M[], index: 0 | 1) => Promise<R>
  readonly outcome: (result: R) => SplitOutcome
  /** Land a green half as one batch. */
  readonly land: (result: R) => Promise<void>
  /** A red half: the gate-failure path, which recurses into `runBinarySplit` at `depth + 1` for >= 2 members and
   *  settles a lone member on its own log. */
  readonly settleRed: (result: R, depth: number) => Promise<void>
  /** Decision-ledger sink (merge-batch-decision-ledger `binary_split`), once both half gates returned. */
  readonly record: (split: BinarySplitRecord<M>) => void
  readonly say: (line: string) => void
}

/** The structured BINARY_SPLIT telemetry line (one per split). */
export function formatBinarySplitLine<M>(s: BinarySplitRecord<M>): string {
  return `BINARY_SPLIT depth=${s.depth} sizes=${s.halves[0].length}/${s.halves[1].length} results=${s.outcomes.join('/')}`
}

/**
 * merge-batch.mjs red group: split into two halves (first half takes the odd member) gated concurrently. Each half
 * settles as soon as its own gate returns: a green half lands without waiting for its red sibling, a red half takes
 * `settleRed` (recursion). One ledger row + one BINARY_SPLIT line per split. A rejection from either half propagates
 * only after both halves settle (no orphaned landing keeps mutating the base after the caller saw the error).
 */
export async function runBinarySplit<M, R>(
  group: readonly M[],
  depth: number,
  io: BinarySplitIo<M, R>,
): Promise<void> {
  const mid = Math.ceil(group.length / 2)
  const halves = [group.slice(0, mid), group.slice(mid)] as const
  const gates = [io.gateHalf(halves[0], 0), io.gateHalf(halves[1], 1)] as const
  const settle = async (gate: Promise<R>) => {
    const res = await gate
    const o = io.outcome(res)
    switch (o) {
      case 'pass':
        return io.land(res)
      case 'fail':
        return io.settleRed(res, depth)
      case 'dropped':
        return
      default:
        return assertNever(o)
    }
  }
  const settled = settleSides([settle(gates[0]), settle(gates[1])])
  settled.catch(() => {}) // rethrown by the last line, after the split is recorded
  const gated = await Promise.allSettled(gates)
  if (gated[0].status === 'fulfilled' && gated[1].status === 'fulfilled') {
    const split: BinarySplitRecord<M> = {
      depth,
      group,
      halves,
      outcomes: [io.outcome(gated[0].value), io.outcome(gated[1].value)],
    }
    io.record(split)
    io.say(formatBinarySplitLine(split))
  }
  return settled
}

/**
 * FIFO landing turns for concurrent split halves: a landing checks the base, awaits its post-gate checks, then CASes
 * the fast-forward, so two green halves landing at once would let the second lose the CAS and burn a retry. Each turn
 * runs after the previous one settles; its own result / rejection goes to its caller only. A landing that splits
 * again inside its turn (content refusal / landing fault -> bisect) queues its nested landings on that turn's own
 * FIFO queue: they run inside the enclosing turn (waiting on the outer queue would deadlock on itself) but still one
 * at a time, each after the previous nested landing settled, so two green sub-halves never land on one base at once.
 */
export function landingTurns(): <T>(turn: () => Promise<T>) => Promise<T> {
  type Enqueue = <T>(turn: () => Promise<T>) => Promise<T>
  const enclosing = new AsyncLocalStorage<Enqueue>()
  const queue = (): Enqueue => {
    let tail: Promise<unknown> = Promise.resolve()
    return <T,>(turn: () => Promise<T>): Promise<T> => {
      const run = tail.then(() => enclosing.run(queue(), turn))
      tail = run.then(
        () => undefined,
        () => undefined, // the rejection is the caller's (`run`); the queue only orders turns
      )
      return run
    }
  }
  const root = queue()
  return turn => (enclosing.getStore() ?? root)(turn)
}

/**
 * merge-batch.mjs's one landing path: every landing of a batch (the batch itself, rolling solo groups, split halves,
 * and a piggyback eject's lead beside its ejected riders) takes one FIFO `landingTurns()` turn. Gates stay
 * concurrent; only the landings (base check -> post-gate checks -> fast-forward CAS) serialize, each on the base it
 * saw, so a lead and its riders whose gates finish together never race one CAS against the other's moved base.
 */
export function serialLanding<A extends readonly unknown[]>(
  landNow: (...args: A) => Promise<void>,
): (...args: A) => Promise<void> {
  const turn = landingTurns()
  return (...args) => turn(() => landNow(...args))
}
