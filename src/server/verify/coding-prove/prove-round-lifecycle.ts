/**
 * Round lifecycle for one isolated CodingProveHost verification-script round: timeout race, abort of
 * in-flight brokered sends, bounded drain, then host settlement (anonymous controls, settlement replays)
 * BEFORE `afterEach` cleanups run (so a cleanup can never delete the object a host control observes),
 * and cleanups + final drain BEFORE the caller releases its route-family write lease.
 *
 * Every grace wait is bounded by the round's own `timeoutMs` (a structural bound, no extra magic
 * constant): a round can therefore hold its lease for at most a small multiple of its own timeout, and
 * every bound that is hit emits a `coding_prove.*` counter instead of failing silently. Each phase arms the
 * round's ONE {@link ProveRoundClock}, which also bounds every drain of the realm's own microtask queue (a
 * post-`await` script loop is terminated at the deadline, never freezing the host) and is paused while the
 * round queues behind a foreign origin quiesce hold.
 */
import type { HostHopCarrier } from './prove-host-hop.ts'
import {
  roundProbeAnchorOf,
  sentInScriptPhase,
  type RoundProbeSource,
} from './prove-round-probe.ts'
import type { HostRuntime, HostTimer } from '../../core/fx/host-runtime.ts'
import { AsyncLocalStorage } from 'node:async_hooks'
import type { Context } from 'node:vm'
import {
  type ProveRoundClock,
  REALM_PROMISE,
  type RoundClockBreakdown,
  settleFromRealm,
} from './prove-realm-microtasks.ts'
import { scriptFreeDataOf, trapFreeChain } from './prove-realm-snapshot.ts'
import {
  runSettlePoll,
  type SettlePollResult,
  type SettlePollTimer,
  type SettleSample,
  type SettleSeriesRecord,
  type SettleStopRule,
  settleBudgetMs,
} from './prove-settle-poll.ts'
import type { SettlementClock } from './prove-settlement-clock.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { decodedRequestOf, variantIdentityOf } from './prove-request-targets.ts'
import { proveOperationKeyOf } from './support/prove-exchange-custody-leaves.ts'
import { ProveHttpTransportError } from './prove-transport-error.ts'
import type { RealmCallOutcome, VmRejectionScope } from './vm-rejection-scope.ts'
import type { ProofCleanupWarning } from '../../core/ports/kovo-scan-runtime.ts'
import { isCrudMutationMethod } from '../../core/http/crud-methods.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { isUnauthenticatedPersonaId } from '../../core/auth/unauthenticated-persona.ts'

/**
 * Signal of the host phase currently executing (async-context scoped): host settlement or a `afterEach`
 * cleanup. Only work started from inside that host-invoked phase sees it; a halted script continuation
 * never does, so it can never borrow a host phase's live signal to issue new brokered writes.
 */
const cleanupSignalStore = new AsyncLocalStorage<AbortSignal>()

/** The signal governing a host call: the running host phase's own signal, else the script's round signal. */
export function effectiveRoundSignal(scriptSignal: AbortSignal): AbortSignal {
  return cleanupSignalStore.getStore() ?? scriptSignal
}

const noop = (): void => {}
const nextMacrotask = (): Promise<void> => new Promise<void>(resolve => setImmediate(resolve))

/**
 * Host-minted round-ending errors, keyed by identity. A round's caught reason may be a script-thrown value (a Proxy
 * whose `getPrototypeOf` trap never returns, a `code` getter), so it is classified without running script code on the
 * host stack: brand lookup by identity, then own data properties of a non-proxy value only.
 */
const hostRoundErrorKinds = new WeakMap<object, 'timeout' | 'cancelled'>()

export class ProveSandboxTimeoutError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'ProveSandboxTimeoutError'
    hostRoundErrorKinds.set(this, 'timeout')
  }
}

/**
 * `err instanceof cls`, decided without running script code on the host: a round's rejection may be a live realm value,
 * and a Proxy anywhere on its prototype chain (whose `getPrototypeOf` trap `instanceof` would run) is never a host error.
 */
function isHostErrorOf(err: unknown, cls: abstract new (...a: never[]) => Error): boolean {
  return err !== null && typeof err === 'object' && trapFreeChain(err) && err instanceof cls
}

/**
 * The SANDBOX's own timeout (round deadline / VM sync timeout), classified ONLY from typed signals: the host's
 * {@link ProveSandboxTimeoutError} (branded by identity) or node:vm's `ERR_SCRIPT_EXECUTION_TIMEOUT` code. Message
 * text never classifies, so a script-thrown `Error('... timed out')` or a `fetchPageBundles` `match_regex_failed` stays
 * a script error, and a brokered-send failure (`ProveHttpTransportError`) is an `http_error`, never a
 * `sandbox_timeout`. Every read is script-free (identity brand, a trap-free chain, a DATA `code`): a script getter or
 * Proxy trap never runs on the host here.
 */
export function isProveTimeoutError(err: unknown): boolean {
  if (err === null || typeof err !== 'object' || !trapFreeChain(err)) return false
  if (hostRoundErrorKinds.get(err) === 'timeout') return true
  if (isHostErrorOf(err, ProveHttpTransportError)) return false
  return scriptFreeDataOf(err, 'code') === 'ERR_SCRIPT_EXECUTION_TIMEOUT'
}

/** The cancel signal's `reason` as diagnostic text (an `Error`'s message, a string verbatim, else the generic abort). */
function cancelReasonText(reason: unknown): string {
  if (reason instanceof Error && reason.message) return reason.message
  if (typeof reason === 'string' && reason) return reason
  return 'the run was aborted'
}

/**
 * The run's upstream cancellation (run abort / horizon signal) ended the round's script phase before it finished. The
 * cancel signal's `reason` is kept verbatim as the standard `cause` and named in the message.
 */
export class ProveRoundCancelledError extends Error {
  constructor(round: 1 | 2, reason: unknown) {
    super(`Verification script round ${round} cancelled: ${cancelReasonText(reason)}`, {
      cause: reason,
    })
    this.name = 'ProveRoundCancelledError'
    hostRoundErrorKinds.set(this, 'cancelled')
  }
}

/** A host-minted {@link ProveRoundCancelledError}, by identity (never a prototype walk over a script value). */
function isHostRoundCancellation(err: unknown): boolean {
  return err !== null && typeof err === 'object' && hostRoundErrorKinds.get(err) === 'cancelled'
}

type Counter = ((name: string, delta?: number) => void) | undefined

/** Resolves `true` when `p` settles (fulfilled or rejected) within `ms`, else `false`. */
async function settlesWithin(
  runtime: HostRuntime,
  p: Promise<unknown>,
  ms: number,
): Promise<boolean> {
  let timer: HostTimer | undefined
  const settled = p.then(
    () => true,
    () => true,
  )
  const expired = new Promise<false>(resolve => {
    timer = runtime.schedule(ms, () => resolve(false), 'ref')
  })
  try {
    return await Promise.race([settled, expired])
  } finally {
    timer?.dispose()
  }
}

/** Where a timed-out script phase's wall clock went (`coding_prove.round_clock_expired.*_ms`; a zero is not counted). */
function countExpiredClock(spent: RoundClockBreakdown, onCounter: Counter): void {
  const count = (kind: string, ms: number): void => {
    if (ms > 0) onCounter?.(`coding_prove.round_clock_expired.${kind}_ms`, ms)
  }
  count('fork_wait', spent.forkWaitMs)
  count('queue_wait', spent.queueWaitMs)
  count('http_wait', spent.httpWaitMs)
  count('db_snapshot', spent.dbSnapshotMs)
  count('script', spent.scriptMs)
  count('uncredited_wait', spent.uncreditedWaitMs)
}

/** The realm a round's script runs in and the round clock bounding it. */
export interface DrivenRealm {
  readonly realm: Context
  readonly clock: ProveRoundClock
}

/**
 * Run the round's script (`start` may throw synchronously, e.g. the VM's own sync timeout) and wait for
 * every adopted host operation, under the round clock (`driven`) armed with `timeoutMs`. On any timeout the round's
 * `abort` signal fires, and in-flight host operations are drained (bounded by `timeoutMs`) before the timeout
 * error propagates — so no brokered write is still on the wire when deferred cleanups run or the write lease
 * is released.
 */
export async function runRoundScriptWithTimeout(opts: {
  readonly round: 1 | 2
  readonly timeoutMs: number
  readonly start: () => unknown
  readonly scope: Pick<VmRejectionScope, 'drain'>
  readonly abort: AbortController
  readonly driven: DrivenRealm
  /** Upstream cancellation ending the script phase like a timeout (`null`: the round has none). */
  readonly cancel: AbortSignal | null
  readonly onCounter: Counter
}): Promise<void> {
  const { realm, clock } = opts.driven
  let onCancel = noop
  // Armed BEFORE the script starts: a hop the script's synchronous part issues may already queue for a lease.
  const timeout = new Promise<never>((_resolve, reject) => {
    clock.arm(opts.timeoutMs, (cause, breakdown) => {
      if (cause === 'realm_microtasks') opts.onCounter?.('coding_prove.realm_microtasks_timeout')
      countExpiredClock(breakdown, opts.onCounter)
      reject(
        new ProveSandboxTimeoutError(
          `Verification script round ${opts.round} exceeded ${opts.timeoutMs}ms timeout`,
        ),
      )
    })
    onCancel = () => reject(new ProveRoundCancelledError(opts.round, opts.cancel?.reason))
    opts.cancel?.addEventListener('abort', onCancel, { once: true })
  })
  // Observed by the race below; a synchronous `start` throw ends the clock before it can ever reject.
  timeout.catch(noop)
  try {
    if (opts.cancel?.aborted) throw new ProveRoundCancelledError(opts.round, opts.cancel.reason)
    const run = settleFromRealm(realm, opts.start()).then(() => opts.scope.drain())
    await Promise.race([run, timeout])
  } catch (err) {
    clock.end()
    const cancelled = isHostRoundCancellation(err)
    if (cancelled || isProveTimeoutError(err)) {
      opts.abort.abort(err)
      const kind = cancelled ? 'cancel' : 'timeout'
      opts.onCounter?.(`coding_prove.${kind}_aborted_inflight`)
      if (!(await settlesWithin(clock.runtime, opts.scope.drain(), opts.timeoutMs))) {
        opts.onCounter?.(`coding_prove.${kind}_drain_grace_exceeded`)
      }
    } else {
      // T1: a plain script throw after live probe traffic lets its in-flight sends finish (recorded, bounded by
      // `timeoutMs`) BEFORE cleanups run, so no `afterEach` write overlaps a probe still on the wire. The script
      // exception itself (with its line) stays the round's reason, unless a payload it had stored already ran
      // (`prove-script-phase-outcome.ts`).
      opts.onCounter?.('coding_prove.script_threw_inflight')
      if (!(await settlesWithin(clock.runtime, opts.scope.drain(), opts.timeoutMs))) {
        opts.abort.abort(err)
        opts.onCounter?.('coding_prove.script_threw_drain_grace_exceeded')
      }
    }
    throw err
  } finally {
    clock.end()
    opts.cancel?.removeEventListener('abort', onCancel)
  }
}

/**
 * Gate for every async `kovo.*` host capability of one round.
 *
 * - Halted caller (script signal aborted, or a cleanup whose own signal expired): the call parks on a
 *   never-settling VM-realm promise that is NOT adopted by the scope, so it can neither reach the wire
 *   nor feed a synchronous `catch`-and-retry microtask loop, and it never holds up {@link VmRejectionScope.drain}.
 * - Live caller: the op runs through the scope with the caller's effective signal, and its settlement is
 *   delivered only after a macrotask turn, so no `kovo.*` loop can starve the host's timeout timer.
 */
export function createRoundCallGate(opts: {
  readonly vmContext: Context
  readonly scope: Pick<VmRejectionScope, 'run'>
  readonly scriptSignal: AbortSignal
  readonly onCounter: Counter
}): <T>(op: (signal: AbortSignal) => Promise<T> | T) => Promise<T> {
  const VmPromise = REALM_PROMISE.runInContext(opts.vmContext) as PromiseConstructor
  return <T>(op: (signal: AbortSignal) => Promise<T> | T): Promise<T> => {
    const signal = effectiveRoundSignal(opts.scriptSignal)
    if (signal.aborted) {
      opts.onCounter?.('coding_prove.halted_call_parked')
      return new VmPromise<T>(noop)
    }
    return opts.scope.run(async () => {
      try {
        return await op(signal)
      } finally {
        await nextMacrotask()
      }
    })
  }
}

/**
 * Run host settlement after the script phase has been halted (script signal aborted, so straggling script
 * continuations park) and BEFORE `afterEach` cleanups, under the round's armed {@link SettlementClock} (C93 M1):
 * settlement sends see the clock's linked signal (`AbortSignal.any([settleAbort, cancel])`), and the phase ends at
 * `min(timeoutMs, barrierHoldRemainingMs)` or on the run's upstream cancellation with a typed
 * `ProveSettlementPhaseEndedError`. A clock armed already ended (lost hold, cancelled run) never starts settlement.
 * Phase end disarms the clock, aborting anything settlement started so nothing outlives the phase.
 */
export async function runHostSettlementPhase<T>(
  clock: SettlementClock,
  settle: () => Promise<T>,
): Promise<T> {
  try {
    if (clock.signal.aborted) return await clock.ended
    // A settlement outrun by the clock settles later with its sends aborted; the race already observes that rejection.
    return await Promise.race([cleanupSignalStore.run(clock.signal, settle), clock.ended])
  } finally {
    clock.disarm()
  }
}

/**
 * Marks host work started from inside a global `afterEach(fn)` cleanup (async-context scoped, like the cleanup signal):
 * its `kovo.*` requests ride a post-verdict sub-round (never appended to the settled transcript) and every non-2xx
 * response is recorded as a {@link ProofCleanupWarning}.
 */
const afterEachPhaseStore = new AsyncLocalStorage<true>()

/** Whether the running host call was started from inside an `afterEach` cleanup. */
export const inAfterEachCleanup = (): boolean => afterEachPhaseStore.getStore() === true

/**
 * One `afterEach` cleanup (a `afterEach`-phase entry, so it runs LIFO after settlement, OOB drain and the auto
 * refused-then-done replays under the cleanup phase's own bounded clock). A thrown error is never swallowed: its
 * script-free `name` / `message` (already copied out of the realm by `VmRejectionScope.call`) is recorded as a
 * `threw` warning; the verdict is already fixed, so a warning never changes it.
 */
export async function runAfterEachCleanup(
  call: () => Promise<RealmCallOutcome>,
  warn: (w: Omit<Extract<ProofCleanupWarning, { kind: 'threw' }>, 'round'>) => void,
): Promise<void> {
  const outcome = await afterEachPhaseStore.run(true, call)
  if (!outcome.ok) warn({ kind: 'threw', name: outcome.name, message: outcome.message })
}

/** How far a script cleanup got when the cleanup phase ended without it. */
export type CleanupProgress = Extract<ProofCleanupWarning, { kind: 'abandoned' }>['progress']

/**
 * A script's `afterEach` cleanup in `RoundState.deferred`; every untagged entry there is the host's own teardown.
 * `abandoned` records that the phase ended before it finished.
 */
type ScriptCleanup = (() => unknown) & { readonly abandoned: (progress: CleanupProgress) => void }

/** Tag `run` as a script cleanup, so a race twin's re-run and the phase end can tell it from host teardown. */
export const scriptCleanupOf = (
  run: () => unknown,
  abandoned: (progress: CleanupProgress) => void,
): ScriptCleanup => Object.assign(run, { abandoned })

export const isScriptCleanup = (fn: () => unknown): fn is ScriptCleanup => 'abandoned' in fn

/** The host-recorded exchange fields {@link postProbeMutationOf} reads. */
type ProbeOrderedExchange = Pick<
  RecordedProveExchange,
  | 'exchangeId'
  | 'seq'
  | 'origin'
  | 'method'
  | 'path'
  | 'pathAndQuery'
  | 'query'
  | 'rawRequestUrl'
  | 'requestHeaders'
  | 'requestBody'
  | 'requestJson'
  | 'actorPersona'
  | 'roleTag'
  // The recorded response status (`0` / non-HTTP: no refusal attested, judged fail-closed).
  | 'status'
> &
  HostHopCarrier

/**
 * Explicit server refusals of a write (unauthenticated / forbidden / not found): the request was rejected, so it never
 * restored the probed state. Every other status (2xx / 3xx / 5xx / unknown) may have mutated it and stays judged.
 */
const REFUSED_WRITE_STATUSES: ReadonlySet<number> = new Set([401, 403, 404])

/**
 * A path's lenient comparison form for the same-path test: dot segments resolved (WHATWG `URL`), percent-decoding,
 * case, empty segments and trailing slashes folded, so every spelling a server may route to the probed object compares
 * equal. `null` = undecodable: never provably a different path (fail closed).
 */
function lenientPathOf(path: string): string | null {
  // Concatenated (never a relative reference): a `//x/...` path must not parse as an authority.
  const resolved = new URL(`http://path.invalid/${path}`).pathname
  const segments: string[] = []
  for (const raw of resolved.split('/')) {
    if (raw === '') continue
    let decoded: string
    try {
      decoded = decodeURIComponent(raw)
    } catch (err) {
      if (err instanceof URIError) return null
      throw err
    }
    segments.push(decoded.toLowerCase())
  }
  return segments.join('/')
}

/** The one server-owned call a multiplexed request names (`null`: REST, a batch, a body read in part, a GraphQL name). */
function multiplexedCallOf(e: ProbeOrderedExchange): string | null {
  const { transport, fidelity, isBatch } = decodedRequestOf(e)
  const serverNamed = transport === 'next-action' || transport === 'trpc' || transport === 'jsonrpc'
  return serverNamed && fidelity.kind === 'exact' && isBatch !== true
    ? proveOperationKeyOf(e)
    : null
}

/**
 * The two parameters whose differing values this guard takes as two handlers. It has no declaration to ask, and any other
 * pair may be an option of one handler (`?format=json`): widening this lets a restoring write through, a false positive.
 */
const namesHandler = (name: string): boolean => name === 'action' || name === 'command'

/**
 * Whether two requests to one route provably reach different handlers: they name different server-owned calls of a
 * multiplexed endpoint ({@link multiplexedCallOf}), or every action parameter both queries send names another action
 * (`POST /index.php?action=save` / `?action=notify`, `variantIdentityOf`: an id-shaped value is never an action). Any
 * other parameter may be an option of one handler (`?format=json`), so it proves nothing; neither does an action only one
 * of them sends, nor an operation name the client made up (fail closed).
 */
function dispatchesApart(e: ProbeOrderedExchange, probe: ProbeOrderedExchange): boolean {
  const [call, probed] = [multiplexedCallOf(e), multiplexedCallOf(probe)]
  if (call !== null && probed !== null && call !== probed) return true
  const actions = new URLSearchParams(variantIdentityOf(probe).dispatch)
  const shared = [...new URLSearchParams(variantIdentityOf(e).dispatch)].filter(
    ([name]) => namesHandler(name) && actions.has(name),
  )
  return (
    shared.length > 0 && shared.every(([name, action]) => !actions.getAll(name).includes(action))
  )
}

/** A refused (401 / 403 / 404) write to a concrete path provably distinct from the probed one: it restored nothing. */
function isRefusedSiblingWrite(e: ProbeOrderedExchange, probe: ProbeOrderedExchange): boolean {
  if (!REFUSED_WRITE_STATUSES.has(e.status)) return false
  const target = lenientPathOf(e.path)
  const probed = lenientPathOf(probe.path)
  return target !== null && probed !== null && target !== probed
}

/**
 * T2/T3 `finally`-laundering ban: the first UNTAGGED, credentialed mutating request (POST / PUT / PATCH / DELETE) the
 * script sent after its probe anchor (`roundProbeAnchorOf`: its `probe` slot, a `kovo.diff` probe included, else a
 * tag-free settlement's adjudicated probe) AND after its last tagged or adjudicated evidence exchange, to the probe's
 * own origin and route template (the probed object or a sibling of it). Such a trailing write lands between the
 * script's recorded readback and host settlement, so settlement would read the restored state instead of the probe's
 * effect; the round fails closed (`post_probe_mutation_before_settlement`) and the restore belongs in `afterEach(fn)`,
 * which runs after settlement. Never judged (left to the paths that already own them): tagged exchanges (declared
 * evidence roles); a request the host's own settlement sent, its decoy read included (`sentInScriptPhase`); an untagged
 * write still inside the tagged readback window (the kernel's window-mutation veto, `intervening_mutation`); and an
 * unauthenticated-persona request (no custody to restore with: the host's anonymous control / body-parity surface). A round with no probe anchor has no probe order to judge (`null`): the host
 * re-judges a tag-free round once its settlement adjudicated one (`adjudicatedProbeMutationRejectOf`). An explicitly
 * refused (401 / 403 / 404) write to a sibling's different concrete path is exempt (an exploratory write the server
 * rejected restores nothing), and so is a write that provably reaches another handler of a front controller or a
 * multiplexed endpoint ({@link dispatchesApart}: as a write to another REST route is); a same-path write, or any other
 * status, stays fail-closed. A round that tagged several
 * probes is judged against every one of them.
 */
export function postProbeMutationOf<E extends ProbeOrderedExchange>(
  round: RoundProbeSource<E>,
): E | null {
  const { exchanges } = round
  const anchor = roundProbeAnchorOf(round)
  if (anchor.kind === 'none') return null
  const probes =
    anchor.kind === 'ambiguous' ? exchanges.filter(e => e.roleTag === 'probe') : [anchor.exchange]
  // An adjudicated slot is declared evidence exactly like a tagged one (the settlement bound it).
  const evidence = (e: E): boolean =>
    e.roleTag !== undefined || (anchor.kind === 'adjudicated' && anchor.slots.has(e.exchangeId))
  const sentByHost = (e: E): boolean =>
    anchor.kind === 'adjudicated' && !sentInScriptPhase(anchor.scriptPhase, e)
  const lastTaggedSeq = Math.max(...[...probes, ...exchanges.filter(evidence)].map(e => e.seq))
  const restores = (e: E) => (probe: E) =>
    e.origin === probe.origin &&
    normalizePathTemplate(e.path) === normalizePathTemplate(probe.path) &&
    !isRefusedSiblingWrite(e, probe) &&
    !dispatchesApart(e, probe)
  for (const e of exchanges) {
    if (e.seq <= lastTaggedSeq || evidence(e) || !isCrudMutationMethod(e.method)) continue
    if (sentByHost(e) || isUnauthenticatedPersonaId(e.actorPersona)) continue
    if (probes.some(restores(e))) return e
  }
  return null
}

/**
 * The post-settlement re-judgement of {@link postProbeMutationOf} for a round whose probe only its settlement
 * adjudicated (a tag-free round has no probe order before settlement): its trailing write, else `null` (a tagged round
 * was already judged before settlement).
 */
export function adjudicatedProbeMutationOf<E extends ProbeOrderedExchange>(
  round: RoundProbeSource<E>,
): E | null {
  return roundProbeAnchorOf(round).kind === 'adjudicated' ? postProbeMutationOf(round) : null
}

const POST_PROBE_MUTATION_USAGE =
  "afterEach(async () => { await owner.fetch(url, { method: 'PUT', json: original }) })"

/**
 * The fail-closed script-phase failure of a {@link postProbeMutationOf} hit (method + route only, never a body): a typed
 * misuse the script phase classifies like every other script defect (`post_probe_mutation_before_settlement`).
 */
export function postProbeMutationError(
  mutation: Pick<ProbeOrderedExchange, 'method' | 'path'>,
): ProveSandboxApiMisuseError {
  const route = normalizePathTemplate(mutation.path)
  return new ProveSandboxApiMisuseError(
    `the script sent ${mutation.method} ${route} after its probe and before host settlement, so settlement would ` +
      'read the restored state; move restores / undo writes into afterEach(fn), which runs after the verdict settles',
    POST_PROBE_MUTATION_USAGE,
    'post_probe_mutation_before_settlement',
  )
}

/** One cleanup under the phase's signal; settles (never rejects) when it does, its failure counted, never thrown. */
async function runOneCleanup(
  cleanup: () => unknown,
  signal: AbortSignal,
  onCounter: Counter,
): Promise<void> {
  try {
    await cleanupSignalStore.run(signal, cleanup)
  } catch {
    onCounter?.('coding_prove.deferred_cleanup_error')
  }
}

/**
 * Run `afterEach` cleanups (LIFO) in ONE phase bounded by the re-armed round clock (`graceMs`, plus its credited
 * quiesce queue wait); errors never mask the verdict. Cleanups run under their OWN signal (never a re-armed script
 * signal), aborted when the phase ends so straggling cleanup work cannot send after the round's lease is released.
 * Every entry is a HOST thunk: a script cleanup was registered as its `VmRejectionScope.call` entry (`afterEach`),
 * so its code runs only inside a realm drain bounded by that clock.
 *
 * A cleanup still pending at phase end (awaiting a parked halted `kovo.*` call, or a promise nothing can settle) is
 * abandoned, never awaited. Before this returns, each script cleanup that did not finish has recorded an `abandoned`
 * warning, so the round's warnings are complete when its caller reads them. A script cleanup not yet started never
 * runs (its `kovo.*` calls could only park); every remaining host teardown (sockets, jars, mint registries) still does.
 */
export async function runDeferredCleanups(
  deferred: readonly (() => unknown)[],
  graceMs: number,
  onCounter: Counter,
  driven: DrivenRealm,
): Promise<void> {
  if (deferred.length === 0) return
  const cleanupAbort = new AbortController()
  let endPhase = noop
  const phaseEnded = new Promise<'phase_ended'>(resolve => {
    endPhase = () => resolve('phase_ended')
  })
  driven.clock.arm(graceMs, cause => {
    onCounter?.(
      cause === 'realm_microtasks'
        ? 'coding_prove.deferred_cleanup_realm_timeout'
        : 'coding_prove.deferred_cleanup_grace_exceeded',
    )
    endPhase()
  })
  const pending = [...deferred].reverse()
  try {
    for (let next = pending.shift(); next !== undefined; next = pending.shift()) {
      const settled = runOneCleanup(next, cleanupAbort.signal, onCounter)
      if ((await Promise.race([settled, phaseEnded])) === 'phase_ended') {
        if (isScriptCleanup(next)) next.abandoned('in_flight')
        break
      }
    }
  } finally {
    driven.clock.end()
    cleanupAbort.abort(new Error('deferred cleanup phase ended'))
  }
  if (pending.length === 0) return
  onCounter?.('coding_prove.deferred_cleanup_after_phase', pending.length)
  for (const cleanup of pending) {
    if (isScriptCleanup(cleanup)) cleanup.abandoned('not_started')
    else void runOneCleanup(cleanup, cleanupAbort.signal, onCounter)
  }
}

/** Stop accepting host calls and wait (bounded by `graceMs`) for in-flight ones before lease release. */
export async function closeAndDrainScope(
  runtime: HostRuntime,
  scope: Pick<VmRejectionScope, 'drain' | 'close'>,
  graceMs: number,
  onCounter: Counter,
): Promise<void> {
  scope.close()
  if (!(await settlesWithin(runtime, scope.drain(), graceMs))) {
    onCounter?.('coding_prove.close_drain_grace_exceeded')
  }
}

/**
 * Wall-clock settle timer: an abortable `setTimeout` that resolves (never rejects) on abort. Also paces the host's
 * replay of a recorded `kovo.settle` render series (`prove-control-replay.ts` `replayTwinnedChallenge`).
 */
export const HOST_SETTLE_TIMER: SettlePollTimer = {
  now: () => Date.now(),
  wait: (ms, signal) =>
    new Promise<void>(resolve => {
      if (signal.aborted) return resolve()
      const done = (): void => {
        clearTimeout(timer)
        signal.removeEventListener('abort', done)
        resolve()
      }
      const timer = setTimeout(done, ms)
      signal.addEventListener('abort', done, { once: true })
    }),
}

/**
 * One `kovo.settle` poll of a live round: {@link runSettlePoll} under the caller's effective round signal (a halted
 * script's poll stops at its next read), with its budget clamped to the round clock's remaining time
 * ({@link settleBudgetMs}). A quiesce-window round (`readsOriginQuiesceWindow`) holds its exclusive origin lease
 * through every wait; any other round yields it via `releaseLease`. The finished series (every outcome, `aborted`
 * included) is sealed onto the round's `settleSeries` ledger: each read's digested exchange id and digest, in issue
 * order, under a host-minted series id; a read that throws seals nothing (the script sees the error).
 */
export async function runRoundSettlePoll<T>(opts: {
  readonly clock: ProveRoundClock
  readonly scriptSignal: AbortSignal
  readonly windowMs: number | undefined
  readonly until: SettleStopRule<T>
  readonly readsOriginQuiesceWindow: boolean
  readonly releaseLease: () => void
  readonly read: (signal: AbortSignal) => Promise<T>
  readonly project: (value: T) => SettleSample
  /** The recorded exchange a read's digest was computed over (sealed as the series member). */
  readonly exchangeIdOf: (value: T) => string
  /** The round's sealed settle-series ledger (`RoundState.settleSeries`). */
  readonly settleSeries: SettleSeriesRecord[]
  readonly onCounter: Counter
}): Promise<SettlePollResult<T>> {
  const res = await runSettlePoll({
    read: opts.read,
    project: opts.project,
    until: opts.until,
    budgetMs: settleBudgetMs(opts.windowMs, opts.clock.drainTimeoutMs()),
    signal: effectiveRoundSignal(opts.scriptSignal),
    timer: HOST_SETTLE_TIMER,
    readsOriginQuiesceWindow: opts.readsOriginQuiesceWindow,
    releaseLease: opts.releaseLease,
    onCounter: opts.onCounter,
  })
  opts.settleSeries.push(
    Object.freeze({
      seriesId: `settle-${opts.settleSeries.length + 1}`,
      exchangeIds: Object.freeze(res.reads.map(r => opts.exchangeIdOf(r.value))),
      digests: Object.freeze(res.reads.map(r => r.digest)),
      outcome: res.outcome,
      budgetMs: res.budgetMs,
    }),
  )
  return res
}
