/**
 * The Audit 23 chaos faults of a simulated scan (`sim-scan.ts`) as one union, and the schedule that lands them.
 *
 * A wire fault (model or target) lands at most once, on the request whose own `ChoiceTape` draw names it: `0` is no
 * fault and `i` is always `faults[i - 1]`, so dropping one drawn fault while shrinking never turns another into a
 * different one. The rest shape the whole world: how its forks behave, a worker script that never yields, a crash.
 */
import { cpSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import type {
  ArgFaultKind,
  FaultPlan,
  HttpFault,
  SseFault,
} from '../../scripts/lib/synth-llm/types.ts'
import { DEFAULT_PROVE_ROUND_TIMEOUT_MS } from '../../src/server/verify/coding-prove/prove-host.ts'
import { assertNever } from '../../src/shared/run-status.ts'
import { STORE_SCRATCH_ROOT } from '../helpers/store-scratch-root.ts'
import type { SimForkBehavior } from './sim-fork-port.ts'
import type { ChoicePick } from './sim-provider.ts'
import type { SimRuntime } from './sim-runtime.ts'
import {
  COLLECTIONS,
  type EdgeReply,
  proveTenancy,
  proveThenReport,
  type SimScan,
  type SimScanOptions,
  type SimTargetRequest,
  simulateScan,
  type TargetHook,
} from './sim-scan.ts'
import { netError } from './sim-transport.ts'

export type Fault =
  | { readonly kind: 'http'; readonly fault: HttpFault }
  | { readonly kind: 'sse'; readonly fault: SseFault }
  | { readonly kind: 'arg'; readonly fault: ArgFaultKind }
  | {
      readonly kind: 'target'
      readonly fault: 'refused' | 'reset' | 'bad_gateway' | 'throttled'
      readonly retryAfterS?: number
    }
  | {
      readonly kind: 'fork'
      readonly fault: 'unavailable' | 'slow_boot' | 'dispose_fails'
      readonly bootMs?: number
    }
  | { readonly kind: 'clock_step'; readonly deltaMs: number }
  | { readonly kind: 'realm_watchdog' }
  | { readonly kind: 'crash_restart'; readonly atMs: number }

type ModelFault = Extract<Fault, { readonly kind: 'http' | 'sse' | 'arg' }>
type TargetFault = Extract<Fault, { readonly kind: 'target' | 'clock_step' }>
type ForkFault = Extract<Fault, { readonly kind: 'fork' }>

/** Every member of each family, for a matrix that must not skip one. */
export const CHAOS_FAMILIES = {
  http: [
    { kind: 'http_429', retryAfter: 'numeric', seconds: 7 },
    { kind: 'http_429', retryAfter: 'date', seconds: 7 },
    { kind: 'http_429_quota' },
    { kind: 'http_400_reasoning' },
    { kind: 'http_400_context_overflow' },
    { kind: 'http_5xx', status: 502 },
    { kind: 'http_5xx', status: 503 },
    { kind: 'non_sse_200' },
    { kind: 'ttfb_stall', ms: 5_000 },
  ],
  sse: [
    { kind: 'split_frames', mode: 'byte' },
    { kind: 'split_frames', mode: 'utf8' },
    { kind: 'split_frames', mode: 'crlf' },
    { kind: 'keepalive_comments' },
    { kind: 'idle_stall', ms: 5_000 },
    { kind: 'incomplete_truncated' },
    { kind: 'incomplete_content_filter' },
    { kind: 'midstream_failed' },
    { kind: 'midstream_error' },
    { kind: 'tcp_reset' },
    { kind: 'post_terminal_frame' },
  ],
  arg: [
    'unknown_keys',
    'missing_required',
    'type_swap',
    'oversize_field',
    'duplicate_call_id',
    'unoffered_tool',
  ],
} as const satisfies {
  readonly http: readonly HttpFault[]
  readonly sse: readonly SseFault[]
  readonly arg: readonly ArgFaultKind[]
}

/** A union member no family lists is a type error naming it. */
type Unlisted =
  | Exclude<HttpFault['kind'], (typeof CHAOS_FAMILIES.http)[number]['kind']>
  | Exclude<SseFault['kind'], (typeof CHAOS_FAMILIES.sse)[number]['kind']>
  | Exclude<ArgFaultKind, (typeof CHAOS_FAMILIES.arg)[number]>
const everyMemberListed: [Unlisted] extends [never] ? true : Unlisted = true
void everyMemberListed

/** The throttle leaves the round this much of its budget (`Retry-After` is whole seconds). */
const WATCHDOG_REMAINDER_MS = 1_000
const THROTTLE_S = (DEFAULT_PROVE_ROUND_TIMEOUT_MS - WATCHDOG_REMAINDER_MS) / 1_000

/**
 * A script that never yields: it spends its round's budget in virtual time, then spins on its own microtasks, so only
 * the realm watchdog can end it (the spin itself is real CPU time, hence the short remainder). The budget goes on the
 * throttle sleep before its second request: a wait for the target's answer would be credited back to the round.
 */
const spinScript = (collection: string): string =>
  [
    `for (let i = 0; i < 2; i++) await kovo.http('member_a', '${collection}/throttled')`,
    'for (;;) await 0',
  ].join('\n')

/** Throttles the spinning worker's first request, on its own route: no other worker waits. */
function throttleHook(): (request: SimTargetRequest) => EdgeReply | undefined {
  let throttled = false
  return request => {
    if (throttled || !request.route.endsWith('/throttled')) return undefined
    throttled = true
    return { status: 429, headers: { 'retry-after': String(THROTTLE_S) } }
  }
}

const planOf = (fault: ModelFault): FaultPlan => {
  switch (fault.kind) {
    case 'http':
      return { http: fault.fault }
    case 'sse':
      return { sse: fault.fault }
    case 'arg':
      return { arg: fault.fault }
    default:
      return assertNever(fault)
  }
}

const forkBehaviorOf = ({ fault, bootMs }: ForkFault): SimForkBehavior => {
  switch (fault) {
    case 'unavailable':
      return { kind: fault, reason: 'fork_peers_unreachable' }
    case 'slow_boot':
      return { kind: fault, bootMs: bootMs ?? DEFAULT_PROVE_ROUND_TIMEOUT_MS }
    case 'dispose_fails':
      return { kind: fault }
    default:
      return assertNever(fault)
  }
}

/** What the edge does with a request `fault` lands on: throw a socket error, answer it, or let it through. */
function applyTargetFault(fault: TargetFault, runtime: SimRuntime): EdgeReply | undefined {
  if (fault.kind === 'clock_step') {
    runtime.jumpWall(fault.deltaMs)
    return undefined
  }
  switch (fault.fault) {
    case 'refused':
      throw netError('ECONNREFUSED', 'the target refused the dial')
    case 'reset':
      throw netError('ECONNRESET', 'the target reset the connection')
    case 'bad_gateway':
      return { status: 502, headers: {} }
    case 'throttled':
      return { status: 429, headers: { 'retry-after': String(fault.retryAfterS ?? 1) } }
    default:
      return assertNever(fault.fault)
  }
}

/**
 * The faults of one plane, each landing at most once; `landed` receives them in order. Once all have landed nothing is
 * drawn: such a choice decides nothing, but the tape would record it and shrinking would run whole scans to drop it.
 */
const onceEach = <F extends Fault>(faults: readonly F[], landed: Fault[]) => {
  const used = new Set<F>()
  return (pick: ChoicePick): F | undefined => {
    if (used.size === faults.length) return undefined
    // Drawn from the faults still open, so every recorded choice lands one.
    const open = faults.filter(f => !used.has(f))
    const fault = open[pick(open.length + 1) - 1]
    if (fault === undefined) return undefined
    used.add(fault)
    landed.push(fault)
    return fault
  }
}

/** The one fault of `kind`, or `null`: a world has one fork behavior, one spinning worker, one crash. */
const single = <K extends Fault['kind']>(faults: readonly Fault[], kind: K) => {
  const found = faults.filter((f): f is Extract<Fault, { readonly kind: K }> => f.kind === kind)
  if (found.length > 1) throw new Error(`a chaos schedule takes one ${kind}, not ${found.length}`)
  return found[0] ?? null
}

export interface ChaosRun {
  /** The scan, or the restarted one after a crash. */
  readonly scan: SimScan
  /** The wire faults that landed, in order. */
  readonly landed: readonly Fault[]
}

export interface ChaosOptions extends Omit<
  SimScanOptions,
  'profiles' | 'onTargetRequest' | 'fork' | 'signal' | 'keepDir' | 'restart'
> {
  /** Failover order; every profile draws from the same faults. */
  readonly profileIds: readonly string[]
}

/** Simulate one scan under `faults`. */
export async function simulateChaos(
  { profileIds, ...base }: ChaosOptions,
  faults: readonly Fault[],
): Promise<ChaosRun> {
  const landed: Fault[] = []
  const model = onceEach(
    faults.filter((f): f is ModelFault => ['http', 'sse', 'arg'].includes(f.kind)),
    landed,
  )
  const target = onceEach(
    faults.filter((f): f is TargetFault => f.kind === 'target' || f.kind === 'clock_step'),
    landed,
  )
  const fork = single(faults, 'fork')
  const watchdog = single(faults, 'realm_watchdog')
  const crash = single(faults, 'crash_restart')
  const throttle = watchdog === null ? () => undefined : throttleHook()
  const options: SimScanOptions & { readonly onTargetRequest: TargetHook } = {
    ...base,
    profiles: profileIds.map(id => ({
      id,
      fault: (_n, pick) => {
        const fault = model(pick)
        return fault === undefined ? undefined : planOf(fault)
      },
    })),
    onTargetRequest: async (request, runtime, pick) => {
      const throttled = throttle(request)
      if (throttled !== undefined) return throttled
      const fault = target(pick)
      return fault === undefined ? undefined : applyTargetFault(fault, runtime)
    },
    ...(fork === null ? {} : { fork: forkBehaviorOf(fork) }),
    ...(watchdog === null ? {} : { worker: spinning(base.worker ?? proveThenReport) }),
  }
  const scan =
    crash === null ? await simulateScan(options) : await crashAndRestart(options, crash.atMs)
  return { scan, landed }
}

/** The first collection's worker spins in its first round; the others work as `worker` says. */
const spinning =
  (worker: NonNullable<SimScanOptions['worker']>): NonNullable<SimScanOptions['worker']> =>
  (turn, collection) =>
    turn === 0 && collection === COLLECTIONS[0]
      ? proveTenancy(spinScript(collection))
      : worker(turn, collection)

/**
 * Kill the scan's process on the first target request at or after `atMs`, and resume the run from what it left on disk.
 * The store is copied at that instant, as `kill -9` leaves it (open WAL, nothing settled); the abort that then ends the
 * first scan only releases its handles, and nothing it still writes reaches the copy.
 */
async function crashAndRestart(
  options: SimScanOptions & { readonly onTargetRequest: TargetHook },
  atMs: number,
): Promise<SimScan> {
  const root = mkdtempSync(join(STORE_SCRATCH_ROOT, 'kovo-sim-crash-'))
  try {
    const [live, image] = [join(root, 'live'), join(root, 'image')]
    mkdirSync(live)
    const kill = new AbortController()
    let crashedAtMs: number | null = null
    const dying = await simulateScan({
      ...options,
      keepDir: live,
      signal: kill.signal,
      onTargetRequest: (request, runtime, pick) => {
        if (crashedAtMs === null && runtime.monotonicNow() >= atMs) {
          crashedAtMs = runtime.monotonicNow()
          cpSync(live, image, { recursive: true })
          kill.abort(new Error('the simulated process was killed'))
        }
        return options.onTargetRequest(request, runtime, pick)
      },
    })
    dying.runtime.assertClean()
    if (crashedAtMs === null) throw new Error(`the scan ended before its crash at ${atMs}ms`)
    const { tapes: _spent, ...rest } = options
    return await simulateScan({
      ...rest,
      keepDir: image,
      restart: { runId: dying.runId, atMs: crashedAtMs },
    })
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}
