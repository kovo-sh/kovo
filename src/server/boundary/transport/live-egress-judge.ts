/**
 * The live egress judge (`layer: boundary`): the ONE decision whether a broker hop may reach a run's live target, minted
 * behind the branded core port (`core/ports/egress-judge.ts`).
 *
 * A proof write that changes a shared persona on a live target outlives its round, while a forkable target could have
 * taken it on a disposable fork. The live target is every origin its seal names, not its primary one alone, and every
 * loopback service: scope admits a granted loopback origin as a target even when it has no role there, so one the seal does
 * not name is judged like the sealed ones. A hop to any other origin is scope policy's to decide. So a hop of a sealed run ({@link LiveEgressJudges.bindRun}) that dials the
 * live target is refused before the wire when it is
 *   - a state-changing HTTP request whose path names a shared persona's wire-attested own principal id;
 *   - a WebSocket message nothing proves read-only (it need not name its subject: the socket's session is one);
 *   - a WebSocket upgrade or tunnel whose client bytes no host reads.
 * An upgrade whose messages ARE judged is a `GET` and is admitted.
 *
 * A run nobody sealed, or a disposed one, sends nothing at all: every hop of it is refused. Only a flow that names no run
 * keeps its scope admission alone.
 *
 * The run's `S_0` attestation alone opens the live target: a `permanently_unforkable` witness admits, `forkable` refuses,
 * and a reading that settled nothing (or a resolver that threw) refuses too. No refusal reason is ever parsed.
 *
 * Refusals and the revert exemption belong to one `(runId, roundId)`: the ledger learns ids as the run reads them, so a
 * round whose own live write (method, path and query) was admitted before that may repeat it (a revert by the same call
 * must reach the universe the write changed). No other round, and no hop outside a round, inherits it. A round's release closes its judge for
 * good: a late hop of the round sends nothing more, and a refusal it latched stays readable until the run ends.
 */
import type {
  EgressDialTarget,
  EgressForwardJudge,
  EgressHop,
  EgressPlane,
  EgressRefusalCode,
  EgressScope,
  EgressVerdict,
} from '../../core/ports/egress-judge.ts'
import type {
  ForkabilityReading,
  ForkabilityResolver,
} from '../../core/ports/target-forkability.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { normalizeHostname } from '../../public-suffix.ts'
import { isProvenReadOnlyClientMessage } from '../../protocol/ws-client-message-proof.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { RuntimeForkDial } from '../../core/ports/kovo-scan-runtime-http.ts'
import { classifyHostLiteral } from '../egress/gateway-address.ts'
import { isCrossSiteVirtualHost } from '../egress/gateway-virtual-upstream.ts'
import type { GrantLoopbackOriginRemap } from './broker-origin-remap.ts'
import { normalizeRunKey, type PublicAddress } from './broker-types.ts'
import type { PersonaSelfPrincipalLedger } from './persona-self-principal.ts'

/** What seals a run's live target. */
export interface RunEgressSeal {
  /**
   * Who sealed it. The `run_session` reads the fork universe its own rounds check out; a `grant` built beside it (inline
   * verify, retest) reads the process's, which may know less of the same target.
   */
  readonly authority: 'grant' | 'run_session'
  /** Every origin scope may treat as the run's target (`run-egress-seal.ts`), canonical (`URL.origin`). */
  readonly approvedOrigins: readonly string[]
  /** The personas other rounds share; a round-provisioned disposable account is not one. */
  readonly sharedPersonas: ReadonlySet<string>
  /** The target's frozen `S_0` forkability. */
  readonly forkability: ForkabilityResolver
}

export type EgressRefusal = Extract<EgressVerdict, { readonly kind: 'refuse' }>

const FORK_ADVICE =
  'It was not sent. Wrap the whole script (setup, probe, revert) in kovo.fork, or aim it at an account this round created.'
/** `kovo.crossSite` never runs on a fork, so a cross-site hop has no fork to move to. */
const CROSS_SITE_ADVICE =
  'It was not sent. Aim the page at a record or account this round created: a cross-site page never runs on a fork.'

/** What a hop does that a forkable live target may not take. */
type LiveConcern = Exclude<EgressRefusalCode, 'forkability_unsettled' | 'read_only_write_refused'>

const REFUSED: Readonly<Record<LiveConcern, string>> = {
  live_principal_write:
    'this write addresses the account of a persona every other round shares, on the live target, and this target can fork.',
  cross_site_principal_write:
    'this cross-site request changes the account of a persona every other round shares, on the live target.',
  ws_frame_shared_principal:
    'this WebSocket message goes to the live target, this target can fork, and the host cannot prove the message ' +
    'read-only: it may change an account every other round shares, even when it names none.',
  opaque_live_tunnel:
    'this tunnel goes to the live target, this target can fork, and the host cannot read what the tunnel writes.',
  untapped_page_ws:
    'this WebSocket goes to the live target, this target can fork, and the host cannot read its client messages.',
}

const crossSite = (plane: EgressPlane): boolean =>
  plane === 'cross_site_http' || plane === 'cross_site_ws' || plane === 'cross_site_tunnel'

/** The broker's `reasonCode` of a refusal: the target is forkable, or its forkability did not settle. */
export const egressRefusalReasonCode = (
  refusal: EgressRefusal,
): 'fork_scope_unsupported' | 'fork_unavailable' =>
  refusal.code === 'forkability_unsettled' ? 'fork_unavailable' : 'fork_scope_unsupported'

const portOf = (url: URL): string =>
  url.port || (url.protocol === 'https:' || url.protocol === 'wss:' ? '443' : '80')

/** A URL's host as DNS compares it: `app.test.` is `app.test`. */
const hostOf = (url: URL): string => normalizeHostname(url.hostname)

/** `localhost`, any `*.localhost` (RFC 6761) and every loopback address literal. */
const isLoopbackHost = (host: string): boolean => classifyHostLiteral(host) === 'loopback'

/** Whether the hop lands on this machine's loopback, by name or by address; the host's own cross-site page is no target. */
function dialsLoopback(dial: Exclude<EgressDialTarget, { kind: 'fork' }>): boolean {
  const host = hostOf(new URL(dial.origin))
  if (isCrossSiteVirtualHost(host)) return false
  return isLoopbackHost(host) || (dial.kind === 'pinned' && isLoopbackHost(dial.address))
}

/** Whether the hop really reaches the sealed origin `target`; every loopback spelling of its host is the same machine. */
function reachesTarget(dial: Exclude<EgressDialTarget, { kind: 'fork' }>, target: URL): boolean {
  if (String(dial.port) !== portOf(target)) return false
  const [host, sealed] = [hostOf(new URL(dial.origin)), hostOf(target)]
  if (host === sealed) return true
  return isLoopbackHost(sealed) && dialsLoopback(dial)
}

/** The live origin the hop reaches (`null`: none of the target's): a sealed one, else any loopback service. */
function liveOriginOf(
  dial: Exclude<EgressDialTarget, { kind: 'fork' }>,
  seal: RunEgressSeal,
): string | null {
  const sealed = seal.approvedOrigins.find(origin => reachesTarget(dial, new URL(origin)))
  if (sealed !== undefined) return sealed
  return dialsLoopback(dial) ? dial.origin : null
}

/**
 * Where a broker hop is dialed. A fork dial covers its own canonical origin alone: a redirect that leaves it (another
 * spelling of the loopback host included) is dialed live, as the origin remap leaves it.
 */
export function brokerDialOf(hop: {
  readonly url: URL
  readonly address: PublicAddress
  readonly forkDial: RuntimeForkDial | null
  readonly originRemap: GrantLoopbackOriginRemap | null
}): EgressDialTarget {
  const { url, address, forkDial, originRemap } = hop
  if (forkDial !== null && url.origin === forkDial.canonicalOrigin)
    return { kind: 'fork', forkId: forkDial.forkId }
  const remapped = originRemap !== null && url.origin === originRemap.logicalOrigin
  const dialed = remapped ? new URL(originRemap.physicalOrigin) : url
  return {
    kind: 'pinned',
    origin: dialed.origin,
    address: remapped ? originRemap.physicalAddress.address : address.address,
    port: Number(portOf(dialed)),
  }
}

/** What makes `hop` unfit for a forkable live target (`null`: nothing does). */
function liveConcern(
  hop: EgressHop,
  addressesShared: (path: string) => boolean,
): LiveConcern | null {
  switch (hop.kind) {
    case 'http_request':
      if (isReplaySafeReadMethod(hop.method) || !addressesShared(hop.url.pathname)) return null
      return crossSite(hop.plane) ? 'cross_site_principal_write' : 'live_principal_write'
    case 'ws_upgrade':
      return hop.frameInterception === 'untapped_opaque' ? 'untapped_page_ws' : null
    case 'ws_c2s_frame':
      return isProvenReadOnlyClientMessage(hop) ? null : 'ws_frame_shared_principal'
    case 'opaque_tunnel':
      return hop.wsPermit === null ? 'opaque_live_tunnel' : null
    default:
      return assertNever(hop, 'EgressHop')
  }
}

const ADMITTED = (hop: EgressHop): EgressVerdict =>
  ({ kind: 'admit', ticket: { hop } }) as EgressVerdict

type SharedLedger = Pick<PersonaSelfPrincipalLedger, 'sharedPrincipalAddressedBy'>

/** The run key of a flow that names no run (login bootstrap, operator probes). */
const NO_RUN_KEY = normalizeRunKey(null)

type RunSealState =
  | { readonly kind: 'no_run' }
  | { readonly kind: 'unbound' }
  | { readonly kind: 'bound'; readonly seal: RunEgressSeal }
  | { readonly kind: 'disposed' }

const NO_RUN: RunSealState = { kind: 'no_run' }
const UNBOUND: RunSealState = { kind: 'unbound' }
const DISPOSED: RunSealState = { kind: 'disposed' }

/**
 * One seal of a run bound twice: whatever either protects stays protected, and a `grant` never replaces the forkability a
 * `run_session` attests. Between equals the later one is asked.
 */
function mergedSeal(held: RunEgressSeal, next: RunEgressSeal): RunEgressSeal {
  const outranked = held.authority === 'run_session' && next.authority === 'grant'
  const { authority, forkability } = outranked ? held : next
  return {
    ...{ authority, forkability },
    approvedOrigins: [...new Set([...held.approvedOrigins, ...next.approvedOrigins])],
    sharedPersonas: new Set([...held.sharedPersonas, ...next.sharedPersonas]),
  }
}

interface MintedJudge {
  readonly judge: EgressForwardJudge
  /** From here on the judge refuses every hop; its latch stays readable. */
  readonly close: () => void
}

function mintJudge(
  scope: EgressScope,
  stateOf: () => RunSealState,
  addressesShared: (seal: RunEgressSeal, path: string) => boolean,
): MintedJudge {
  let first: EgressRefusal | null = null
  let closed = false
  /** `method + live origin + path + query` of what this round's admitted writes already changed on the live target. */
  const liveWrites = new Set<string>()
  const refuse = (
    hop: EgressHop,
    code: EgressRefusalCode,
    problem: string,
    advice = crossSite(hop.plane) ? CROSS_SITE_ADVICE : FORK_ADVICE,
  ): EgressRefusal => {
    const message = `${problem} ${advice}`
    // A withheld write reads as "the target changed nothing", which is what a negative control must prove.
    const refusal = { kind: 'refuse', code, message, plane: hop.plane, voidsRound: true } as const
    first ??= refusal
    return refusal
  }
  /** Why no hop at all may leave through this judge (`null`: the hop itself decides). */
  const shut = (hop: EgressHop, state: RunSealState): EgressRefusal | null => {
    const problem =
      state.kind === 'disposed'
        ? 'the run this hop belongs to already ended.'
        : closed
          ? 'the round this hop belongs to already ended.'
          : state.kind === 'unbound'
            ? 'the live target of this run is not sealed yet, so nothing of the run may be sent.'
            : null
    return problem === null
      ? null
      : refuse(hop, 'forkability_unsettled', problem, 'It was not sent.')
  }
  const judge = async (hop: EgressHop, signal: AbortSignal): Promise<EgressVerdict> => {
    const state = stateOf()
    const refused = shut(hop, state)
    if (refused !== null) return refused
    if (state.kind !== 'bound' || hop.dial.kind === 'fork') return ADMITTED(hop)
    const { seal } = state
    const reached = liveOriginOf(hop.dial, seal)
    if (reached === null) return ADMITTED(hop)
    const written =
      hop.kind === 'http_request' && !isReplaySafeReadMethod(hop.method)
        ? `${hop.method.toUpperCase()} ${reached}${hop.url.pathname}${hop.url.search}`
        : null
    if (written !== null && liveWrites.has(written)) return ADMITTED(hop)
    const concern = liveConcern(hop, path => addressesShared(seal, path))
    if (concern === null) {
      if (written !== null && scope.kind === 'round') liveWrites.add(written)
      return ADMITTED(hop)
    }
    let reading: ForkabilityReading
    try {
      reading = await seal.forkability(signal)
    } catch (err) {
      signal.throwIfAborted()
      const why = err instanceof Error ? err.name : typeof err
      return refuse(
        hop,
        'forkability_unsettled',
        `the target's forkability could not be read (${why}).`,
      )
    }
    // The round or the run may have ended while the attestation was read.
    const ended = shut(hop, stateOf())
    if (ended !== null) return ended
    if (reading.kind === 'unsettled')
      return refuse(
        hop,
        'forkability_unsettled',
        `whether this target can fork did not settle (${reading.fault}), so the live target stays closed.`,
      )
    switch (reading.value.kind) {
      case 'permanently_unforkable':
        return ADMITTED(hop)
      case 'forkable':
        return refuse(hop, concern, REFUSED[concern])
      default:
        return assertNever(reading.value, 'TargetForkability')
    }
  }
  return {
    judge: Object.freeze({
      scope,
      fence: stateOf().kind === 'no_run' ? 'non_run_explicit_policy' : 'live_principal_seal',
      judge,
      firstRefusal: () => first,
    }) as EgressForwardJudge,
    close: () => {
      closed = true
      liveWrites.clear()
    },
  }
}

/** The run seals and the per-`(runId, roundId)` judges of one broker. */
export class LiveEgressJudges {
  readonly #ledger: SharedLedger
  readonly #seals = new Map<string, RunSealState>()
  /** `runKey` -> round id (`null`: outside any round) -> its judge. */
  readonly #judges = new Map<string, Map<string | null, MintedJudge>>()

  constructor(ledger: SharedLedger) {
    this.#ledger = ledger
  }

  /**
   * Seal `runKey`'s live target; the run's judges already handed out keep their latch and obey the seal from here on. A
   * run already sealed is never opened wider by a later binding ({@link mergedSeal}); a disposed one starts over.
   */
  bindRun(runKey: string, seal: RunEgressSeal): void {
    const held = this.#stateOf(runKey)
    const bound = held.kind === 'bound' ? mergedSeal(held.seal, seal) : seal
    this.#seals.set(runKey, { kind: 'bound', seal: bound })
  }

  #stateOf(runKey: string): RunSealState {
    return this.#seals.get(runKey) ?? (runKey === NO_RUN_KEY ? NO_RUN : UNBOUND)
  }

  /**
   * The judge of one round (`null`: of the run's hops outside any round) for its next hop. A round's first hop mints it.
   * Round ids are unique per prove host, so a released id is never a new round: its judge stays closed.
   */
  judgeOf(runKey: string, roundId: string | null): EgressForwardJudge {
    return this.#entryOf(runKey, roundId).judge
  }

  /**
   * The judge to read a round's latched refusal from, a released round's included; `null` when no hop or release named
   * the round. A lookup only: reading mints nothing.
   */
  latchOf(runKey: string, roundId: string): EgressForwardJudge | null {
    return this.#judges.get(runKey)?.get(roundId)?.judge ?? null
  }

  #entryOf(runKey: string, roundId: string | null): MintedJudge {
    const held = this.#judges.get(runKey)?.get(roundId)
    if (held !== undefined) return held
    const minted = mintJudge(
      roundId === null
        ? { kind: 'run_level', runId: runKey }
        : { kind: 'round', runId: runKey, roundId },
      () => this.#stateOf(runKey),
      (seal, path) =>
        this.#ledger.sharedPrincipalAddressedBy(runKey, path, seal.sharedPersonas).kind ===
        'addressed',
    )
    // Held before the run is sealed too, so an early refusal survives the binding. A flow with no run never refuses, and
    // a disposed run always does: neither has a latch to hold. Nobody could close the latter's judge later, so it is
    // closed now: the run bound again must not open it.
    const { kind } = this.#stateOf(runKey)
    if (kind === 'disposed') minted.close()
    if (kind === 'no_run' || kind === 'disposed') return minted
    const rounds = this.#judges.get(runKey) ?? new Map<string | null, MintedJudge>()
    rounds.set(roundId, minted)
    this.#judges.set(runKey, rounds)
    return minted
  }

  /**
   * Round end: no hop of the round leaves any more, neither through a judge already handed out (a socket still open) nor
   * through a later lookup. The closed judge is held until {@link disposeRun}, a round that sent nothing included.
   */
  releaseRound(runKey: string, roundId: string): void {
    this.#entryOf(runKey, roundId).close()
  }

  /** Run end: every late hop is refused, until the run is bound again; a judge handed out before stays closed even then. */
  disposeRun(runKey: string): void {
    for (const held of this.#judges.get(runKey)?.values() ?? []) held.close()
    this.#judges.delete(runKey)
    // A run nobody sealed is disposed too: its late hops must not mint judges nobody would drop.
    if (runKey !== NO_RUN_KEY) this.#seals.set(runKey, DISPOSED)
  }
}
