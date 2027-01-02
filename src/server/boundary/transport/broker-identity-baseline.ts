/**
 * The host's own question to an app before the first persona request of a run on an origin: who does each caller look like
 * on the page the operator checks sign-ins on (`personaVerifyPathOn`)? Every persona is asked in turn, then a visitor, then
 * all of them once more, so `persona-identity-reads.ts` can tell what differs by caller from what differs by time. A visitor
 * the app handed a cookie is asked again with that cookie, since a remembered visitor may be shown more than a new one.
 *
 * Each page is asked once per run and origin, before any request a scan step sends, and only where at least two personas
 * can sign in and one names such a page. A path that failed for any caller teaches nothing
 * (`broker.identity_baseline.failed`); one the broker held back is asked again before the next such request.
 */
import { randomUUID } from 'node:crypto'
import type { HostExchangeKind } from '../../core/ids/host-exchange-kind.ts'
import type { NamedSecret } from '../../redact.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { HostRuntime } from '../../core/fx/host-runtime.ts'
import { isErr, type Result, tryResult } from '../../core/fx/result.ts'
import { warnNotStored } from '../../core/fx/try-store.ts'
import { BROKER_REAUTH_DEADLINE_MS } from '../../broker-session-isolation.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import { personaVerifyPathOn } from '../custody/persona-verify-path.ts'
import { cookieHeaderPairs } from './broker-hop-cookies.ts'
import { buildPersonaHeader } from '../custody/vault.ts'
import type { ResolvedPersona } from '../custody/vault-types.ts'
import type { JarIsolationScope } from './broker-jar-key.ts'
import type { HeldBack, SlotRefusal } from './broker-errors.ts'
import type { BrokerExchangeResult, BrokerHttpRequest } from './broker-types.ts'
import { PERSONA_LIVENESS_PROBE_CLASS } from './persona-custody-host.ts'
import {
  type IdentityAnswer,
  type IdentityReader,
  isSettledStatus,
} from './persona-identity-reads.ts'
import { headerCI } from '../../core/http/header-read.ts'
import { underDeadline } from './broker-wire-deadline.ts'

/** Storage event: the pages of an origin were read as every caller. */
export const IDENTITY_BASELINE_EVENT = 'broker.identity_baseline.read'
/** Storage event: a page got no usable answer for some caller, so nothing was learned from it. */
export const IDENTITY_BASELINE_FAILED_EVENT = 'broker.identity_baseline.failed'

/** Stores one identity read the host sent and returns its id; `null`: the run cannot store exchanges yet. */
export type HostExchangeSink = (read: {
  readonly exchange: BrokerExchangeResult
  readonly secrets: readonly NamedSecret[]
  readonly attribution: {
    readonly exchangeKind: HostExchangeKind
    readonly forkId: string
    readonly workerId?: string
  }
}) => string | null

/**
 * Who asks. `new_visitor` keeps the cookies it is handed in a jar of its own, `known_visitor` sends those, and
 * `other_visitor` neither sends nor keeps any.
 */
type BaselineCaller =
  | { readonly kind: 'persona'; readonly handle: string }
  | { readonly kind: 'new_visitor' | 'known_visitor'; readonly session: string }
  | { readonly kind: 'other_visitor' }

/** One answer with what it takes to say whose it is. */
export interface BaselineAnswer extends IdentityAnswer {
  readonly exchange: Pick<BrokerExchangeResult, 'evidenceInvalid' | 'wireAuth' | 'setCookies'>
}

export interface IdentityBaselineInput {
  readonly origin: CanonicalOrigin
  readonly personas: ReadonlyMap<string, ResolvedPersona>
  /** `Err`: the broker held the request back, so the app was not asked. */
  readonly ask: (
    request: BrokerHttpRequest & JarIsolationScope,
  ) => Promise<Result<BaselineAnswer, HeldBack>>
  /** The request whose hop starts the baseline: it lends its run, assignment and lease, never its credentials. */
  readonly from: BrokerHttpRequest
  readonly releaseVisitorJar: (session: string) => void
  readonly note: (pathAndQuery: string, reader: IdentityReader, answer: IdentityAnswer) => void
  /** `page` and maybe others were read: settle what `persona`'s jar holds since, before any other jar is cloned from it. */
  readonly settlePersona: (
    persona: ResolvedPersona,
    page: BrokerHttpRequest & JarIsolationScope,
  ) => Promise<void>
  readonly event: (kind: string, message: string, detail: Record<string, unknown>) => void
}

/** The personas that can sign in on `origin`, and the pages their operators check that on. */
export function baselinePlanOf(
  personas: ReadonlyMap<string, ResolvedPersona> | undefined,
  origin: CanonicalOrigin,
): { readonly handles: readonly string[]; readonly paths: readonly string[] } | null {
  const pages = [...(personas ?? [])].map(([, p]) => personaVerifyPathOn(p, origin))
  if (pages.every(page => page === null)) return null
  const signedIn = [...(personas ?? [])].filter(([, p]) => buildPersonaHeader(p, origin) !== null)
  const paths = signedIn.flatMap(([, p]) => personaVerifyPathOn(p, origin) ?? [])
  if (signedIn.length < 2 || paths.length === 0) return null
  return { handles: signedIn.map(([handle]) => handle), paths: [...new Set(paths)] }
}

function baselineRequest(
  { from, origin }: IdentityBaselineInput,
  pathAndQuery: string,
  caller: BaselineCaller,
): BrokerHttpRequest & JarIsolationScope {
  const common: BrokerHttpRequest = {
    ...{ origin, pathAndQuery, method: 'GET', followRedirects: false, disableAutoReauth: true },
    ...{ probeClass: PERSONA_LIVENESS_PROBE_CLASS, hopCustody: from.hopCustody },
    egress: { plane: 'auth_handshake', roundId: null },
    ...(from.runId !== undefined ? { runId: from.runId } : {}),
    ...(from.assignmentId !== undefined ? { assignmentId: from.assignmentId } : {}),
    ...(from.scopeRevision !== undefined ? { scopeRevision: from.scopeRevision } : {}),
    ...(from.lane !== undefined ? { lane: from.lane } : {}),
    ...(from.leaseToken !== undefined ? { leaseToken: from.leaseToken } : {}),
    ...(from.timeoutMs !== undefined ? { timeoutMs: from.timeoutMs } : {}),
  }
  switch (caller.kind) {
    case 'persona':
      return { ...common, personaHandle: caller.handle }
    case 'new_visitor':
    case 'known_visitor':
      return { ...common, session: caller.session, jarIsolation: 'isolated' }
    case 'other_visitor':
      return { ...common, discardResponseCookies: true }
    default:
      return assertNever(caller)
  }
}

/**
 * Whether the answer to `persona` speaks for its own login: every credential sent is a vault value, an attested renewal of
 * one, or a cookie the vault does not name. A session cookie of unknown standing may be a visitor's.
 */
function speaksForPersona(
  { evidenceInvalid, wireAuth }: BaselineAnswer['exchange'],
  persona: ResolvedPersona | undefined,
  origin: CanonicalOrigin,
): boolean {
  if (evidenceInvalid !== undefined || wireAuth === undefined || persona === undefined) return false
  const header = headerCI(buildPersonaHeader(persona, origin) ?? {}, 'cookie')
  const vaultNames = new Set([
    ...cookieHeaderPairs(header).map(([name]) => name),
    ...(persona.session?.bundle?.cookies ?? []).map(({ name }) => name),
  ])
  const atoms = wireAuth.wireCredentialAtoms
  const isAttested = (a: (typeof atoms)[number]) => a.vaultOrigin !== 'in_run_jar'
  return (
    atoms.some(isAttested) &&
    atoms.every(a => isAttested(a) || (a.carrier === 'cookie' && !vaultNames.has(a.name)))
  )
}

/** An event nobody could store is logged: it never ends the baseline, nor the hop that waits for it. */
function record(
  { event }: Pick<IdentityBaselineInput, 'event'>,
  ...[kind, message, detail]: Parameters<IdentityBaselineInput['event']>
): void {
  tryResult(
    () => event(kind, message, detail),
    cause => warnNotStored('event_not_stored', kind, cause),
  )
}

const errorClassOf = (err: unknown): string => (err instanceof Error ? err.name : typeof err)

/**
 * What became of one page: `failed` says no more when asked again, `held_back` was never asked to the end, and nor was
 * `no_turn`, where no other page gets a turn now either.
 */
type PageOutcome = 'read' | 'failed' | 'held_back' | 'no_turn'

function outcomeOf({ kind }: SlotRefusal): PageOutcome {
  switch (kind) {
    case 'no_turn':
      return 'no_turn'
    case 'circuit_open':
    case 'throttled':
      return 'held_back'
    default:
      return assertNever(kind, 'SlotRefusal')
  }
}

/** Ask one page as every caller; the answers count together or not at all. */
async function readPage(
  x: IdentityBaselineInput,
  handles: readonly string[],
  pathAndQuery: string,
  signal: AbortSignal,
): Promise<PageOutcome> {
  const session = `visitor-${randomUUID().replaceAll('-', '').slice(0, 20)}`
  const personas = handles.map((handle): BaselineCaller => ({ kind: 'persona', handle }))
  const callers: BaselineCaller[] = [
    ...personas,
    { kind: 'new_visitor', session },
    ...personas,
    { kind: 'other_visitor' },
  ]
  const answers: (readonly [IdentityReader, IdentityAnswer])[] = []
  try {
    for (let caller = callers.shift(); caller !== undefined; caller = callers.shift()) {
      signal.throwIfAborted()
      const answer = await x.ask(baselineRequest(x, pathAndQuery, caller))
      if (isErr(answer)) return outcomeOf(answer.error.refusal)
      const { status, body, exchange } = answer.value
      if (!isSettledStatus(status)) {
        record(x, IDENTITY_BASELINE_FAILED_EVENT, 'An identity page did not answer every caller.', {
          ...{ origin: x.origin, pathAndQuery, caller: caller.kind, status },
        })
        return 'failed'
      }
      if (caller.kind === 'new_visitor' && exchange.setCookies.length > 0)
        callers.push({ kind: 'known_visitor', session })
      // An answer to nobody the host can name is held against every persona, like a visitor's.
      const reader: IdentityReader =
        caller.kind === 'persona' &&
        speaksForPersona(exchange, x.personas.get(caller.handle), x.origin)
          ? { kind: 'persona', handle: caller.handle }
          : { kind: 'visitor' }
      answers.push([reader, { status, body }])
    }
    // A run disposed meanwhile keeps nothing.
    signal.throwIfAborted()
  } catch (err) {
    if (err instanceof KillSwitchTrippedError) throw err
    record(x, IDENTITY_BASELINE_FAILED_EVENT, 'An identity page did not answer every caller.', {
      ...{ origin: x.origin, pathAndQuery },
      errorClass: errorClassOf(err),
    })
    return 'failed'
  } finally {
    x.releaseVisitorJar(session)
  }
  for (const [reader, answer] of answers) x.note(pathAndQuery, reader, answer)
  return 'read'
}

/** One origin's question. */
type OriginBaseline =
  /** Under way or answered. `leaseToken`: the quiesce lease it rides; a caller with another one would wait for itself. */
  | {
      readonly kind: 'asked'
      readonly settled: Promise<void>
      readonly leaseToken: string | undefined
    }
  /** Only `paths` still have to be asked. */
  | { readonly kind: 'open'; readonly paths: readonly string[] }

/** The baselines of every live run, one per run and origin, each under a clock of its own rather than any caller's. */
export class IdentityBaselines {
  readonly #origins = new Map<string, Map<string, OriginBaseline>>()
  readonly #stops = new Map<string, AbortController>()
  readonly #runtime: HostRuntime

  constructor(runtime: HostRuntime) {
    this.#runtime = runtime
  }

  /**
   * Wait until `origin` was asked in run `runKey`, asking now what nobody asked yet. It never throws; an aborted
   * caller stops waiting and the others go on. `inputOf` gets the signal its requests run under.
   */
  async ensure(
    runKey: string,
    x: Pick<IdentityBaselineInput, 'origin' | 'personas' | 'from' | 'event'>,
    inputOf: (signal: AbortSignal) => IdentityBaselineInput,
    caller: AbortSignal,
  ): Promise<void> {
    const origins = this.#origins.get(runKey) ?? new Map<string, OriginBaseline>()
    const known = origins.get(x.origin)
    if (known?.kind !== 'asked') {
      const plan = baselinePlanOf(x.personas, x.origin)
      if (plan === null) return
      this.#origins.set(runKey, origins)
      const stop = this.#stops.get(runKey) ?? new AbortController()
      this.#stops.set(runKey, stop)
      const paths = known?.paths ?? plan.paths
      const settled = this.#ask({ ...plan, paths }, x, inputOf, stop.signal).then(open => {
        if (open.length > 0) origins.set(x.origin, { kind: 'open', paths: open })
      })
      origins.set(x.origin, { kind: 'asked', settled, leaseToken: x.from.leaseToken })
      return untilAborted(settled, caller)
    }
    if (x.from.leaseToken !== undefined && x.from.leaseToken !== known.leaseToken) return
    return untilAborted(known.settled, caller)
  }

  /** The pages that are still open: those the broker held back, or all of `paths` when Kovo stopped or got no turn. */
  async #ask(
    { handles, paths }: NonNullable<ReturnType<typeof baselinePlanOf>>,
    asked: Pick<IdentityBaselineInput, 'origin' | 'event'>,
    inputOf: (signal: AbortSignal) => IdentityBaselineInput,
    stop: AbortSignal,
  ): Promise<readonly string[]> {
    const held: string[] = []
    let gotNoTurn = false
    try {
      await underDeadline(this.#runtime, BROKER_REAUTH_DEADLINE_MS, async deadline => {
        const signal = AbortSignal.any([stop, deadline])
        const x = inputOf(signal)
        const finished: string[] = []
        let read = 0
        for (const path of paths) {
          const page = await readPage(x, handles, path, signal)
          if (page === 'no_turn') {
            gotNoTurn = true
            return
          }
          if (page === 'held_back') held.push(path)
          else finished.push(path)
          if (page === 'read') read += 1
        }
        for (const handle of read > 0 ? handles : []) {
          const persona = x.personas.get(handle)
          const page = finished[0]
          if (persona === undefined || page === undefined) continue
          signal.throwIfAborted()
          await x.settlePersona(persona, baselineRequest(x, page, { kind: 'persona', handle }))
        }
        if (finished.length === 0) return
        const detail = { origin: x.origin, personas: handles.length, pages: finished.length, read }
        record(x, IDENTITY_BASELINE_EVENT, 'Identity pages read as every caller.', detail)
      })
      return stop.aborted || gotNoTurn ? paths : held
    } catch (err) {
      if (stop.aborted || err instanceof KillSwitchTrippedError) return paths
      record(asked, IDENTITY_BASELINE_FAILED_EVENT, 'The identity pages could not be settled.', {
        ...{ origin: asked.origin, errorClass: errorClassOf(err) },
      })
      return held
    }
  }

  disposeRun(runKey: string): void {
    this.#stops.get(runKey)?.abort()
    this.#stops.delete(runKey)
    this.#origins.delete(runKey)
  }
}

/** `work`, or until `signal` aborts: the caller's own pipeline then reports the abort. */
async function untilAborted(work: Promise<void>, signal: AbortSignal): Promise<void> {
  if (signal.aborted) return
  const { promise, resolve } = Promise.withResolvers<void>()
  const onAbort = () => resolve()
  signal.addEventListener('abort', onAbort, { once: true })
  try {
    await Promise.race([work, promise])
  } finally {
    signal.removeEventListener('abort', onAbort)
  }
}
