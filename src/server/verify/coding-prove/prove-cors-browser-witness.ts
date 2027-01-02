/**
 * Host-minted `BrowserCrossOriginReadWitness` producer (`layer: verify`) for the untouched `header_contract`
 * `cors_credentialed_read` kernel rule. The kernel alone decides when a witness is needed (it rejects
 * `cors_browser_witness_missing` only after every header / private-leaf check passed); this module then drives ONE real
 * Chromium credentialed read of the variant's exact URL from the host-minted canary origin through the run browser's
 * persona-scoped port (`ProveCorsReadPort`, boundary-owned credential custody: this layer never sees a cookie). Only when
 * Chromium's own CORS enforcement let the canary page script read the body AND that body carries one of the owner
 * read's private leaves (absent from the anonymous control) does it mint the witness; a blocked read, a read missing every
 * private leaf (e.g. `SameSite` kept the cookie home), a read nobody answered, or no browser runtime returns no witness, so the kernel keeps its
 * fail-closed rejection. Never fabricated: the leaked-leaf digest is computed from the bytes the page script read.
 */
import { createHash, randomUUID } from 'node:crypto'
import { assertNever } from '../../../shared/run-status.ts'
import { isErr, type Result } from '../../core/fx/result.ts'
import { roundSessionBrokerHandle, type LoginUniverse } from '../../broker-session-isolation.ts'
import type {
  CorsCrossOriginReadOutcome,
  CorsReadUnansweredCause,
  CrossSiteCookieSource,
  PersonaCorsReadTarget,
} from '../../boundary/browser/cross-site-browser-session.ts'
import { createHostVerifiedExchangeWitness, evaluateHeaderContract } from '../../kernel/index.ts'
import type { BrowserCrossOriginReadWitness } from '../../kernel/index.ts'
import {
  extractWireLeafSet,
  privateWireLeaves,
  requestHeaderValues,
  wireLeafValueDigest,
  type WitnessedWireExchange,
} from '../../kernel/wire-leaves.ts'
import { copyDialError, type CopyDialRefusal } from './prove-auto-fork.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import type { RoundState } from './prove-round-state.ts'

/** The kernel's own "needs a browser witness" rejection (every header and private-leaf check already passed). */
const CORS_BROWSER_WITNESS_MISSING = 'cors_browser_witness_missing'

/**
 * The run browser's persona-scoped cross-origin read (`bound`: seeds ONLY that persona's issued cookies for the target
 * origin into an isolated Chromium); `unavailable` => no witness is ever produced (the kernel rejects fail-closed).
 */
export type ProveCorsReadPort =
  | {
      readonly kind: 'bound'
      readonly read: (
        persona: string,
        target: PersonaCorsReadTarget,
      ) => Promise<CorsCrossOriginReadOutcome>
    }
  | { readonly kind: 'unavailable'; readonly reason: string }

export interface CorsBrowserWitnessInput {
  readonly canaryOrigin: string
  /** The sealed credentialed variant (its persona, method and exact URL are replayed). */
  readonly victimRead: WitnessedWireExchange
  readonly anonControl: WitnessedWireExchange
  /** The copy of the target the arms ran on. */
  readonly universe: LoginUniverse
  /** The session jar the arms rode. */
  readonly cookieSource: CrossSiteCookieSource
  readonly signal: AbortSignal
}

export type CorsBrowserWitnessResult =
  | { readonly kind: 'witnessed'; readonly witness: BrowserCrossOriginReadWitness }
  | { readonly kind: 'none'; readonly code: CorsBrowserWitnessGap; readonly detail: string }

export type CorsBrowserWitnessGap =
  | 'cors_browser_page_refused'
  | 'cors_browser_port_unavailable'
  | 'cors_browser_method_not_read'
  | 'cors_browser_no_private_leaf'
  | 'cors_browser_account_has_no_cookie'
  | 'cors_browser_runtime_unavailable'
  | 'cors_browser_target_unanswered'
  | 'cors_browser_read_blocked'
  | 'cors_browser_read_missing_private_leaf'

const none = (code: CorsBrowserWitnessGap, detail: string): CorsBrowserWitnessResult => ({
  kind: 'none',
  code,
  detail,
})

const readMethodOf = (method: string): 'GET' | 'HEAD' | null => {
  const m = method.toUpperCase()
  return m === 'GET' || m === 'HEAD' ? m : null
}

/**
 * The document the replay reads from: the one whose `Origin` the recorded variant sent. A lone `Origin: null` is a
 * sandboxed frame of the canary page; every other request is the canary page's own.
 */
function readerOf(v: WitnessedWireExchange): PersonaCorsReadTarget['from'] {
  const origins = requestHeaderValues(v, 'origin')
  return origins.length === 1 && origins[0] === 'null' ? 'opaque_child' : 'canary'
}

/** The outcomes of a read a browser page really sent. */
type SentRead = Exclude<CorsCrossOriginReadOutcome, { kind: 'unavailable' | 'no_cookie' }>
type DeliveredRead = Extract<CorsCrossOriginReadOutcome, { kind: 'read' }>

/** Seeded vs Chromium-attached cookie counts (CDP ExtraInfo; `unobserved` when no ExtraInfo arrived). */
function cookieCustodyOf(outcome: SentRead): string {
  const attached = outcome.attachedCookies === null ? 'unobserved' : String(outcome.attachedCookies)
  return `${outcome.seededCookies} cookie(s) seeded, ${attached} attached by Chromium`
}

/** What the page got instead of the app's whole answer, in plain words for the agent. */
function unansweredText(cause: CorsReadUnansweredCause): string {
  switch (cause.kind) {
    case 'own_proxy':
      return `Kovo's own proxy got no whole answer from the app: ${cause.why}`
    case 'body_cut':
      return `the app sent status ${cause.status} and its headers, then the body broke off`
    case 'no_answer': {
      const { chromium } = cause
      const said = chromium.kind === 'load_error' ? chromium.errorText : `load ${chromium.kind}`
      return `no answer of the app was seen, Chromium reports: ${said}`
    }
    default:
      return assertNever(cause, 'CorsReadUnansweredCause')
  }
}

/** The first leaf of the page-read body whose value digest is an owner-private leaf of the witnessed read. */
function leakedLeafDigest(
  outcome: DeliveredRead,
  privateDigests: ReadonlySet<string>,
): string | null {
  const read = extractWireLeafSet({ body: outcome.body, contentType: outcome.contentType })
  for (const leaf of read.leaves) {
    const digest = wireLeafValueDigest(leaf.value)
    if (privateDigests.has(digest)) return digest
  }
  return null
}

/** The witness of a body the page read, if it holds one of the owner's private leaves. */
export function witnessOfRead(
  outcome: DeliveredRead,
  canaryOrigin: string,
  privateDigests: ReadonlySet<string>,
): CorsBrowserWitnessResult {
  const digest = leakedLeafDigest(outcome, privateDigests)
  if (!digest) {
    return none(
      'cors_browser_read_missing_private_leaf',
      `status ${outcome.status}, ${cookieCustodyOf(outcome)}`,
    )
  }
  const bodyDigest = createHash('sha256').update(outcome.body, 'utf8').digest('hex')
  return {
    kind: 'witnessed',
    witness: Object.freeze({
      hostWitness: createHostVerifiedExchangeWitness(
        `cors-browser-${randomUUID()}`,
        'proof_receipt',
        bodyDigest,
      ),
      engine: 'chromium' as const,
      isolated: true,
      crossOriginRead: true,
      canaryOrigin,
      initiator: outcome.initiator,
      leakedLeafDigest: digest,
    }),
  }
}

/** Drive one real Chromium cross-origin read and mint the witness only from what the canary page actually read. */
export async function produceCorsBrowserWitness(
  port: ProveCorsReadPort,
  input: CorsBrowserWitnessInput,
): Promise<CorsBrowserWitnessResult> {
  if (port.kind === 'unavailable') return none('cors_browser_port_unavailable', port.reason)
  const v = input.victimRead
  const method = readMethodOf(v.method)
  if (!method) return none('cors_browser_method_not_read', v.method)
  const diff = privateWireLeaves(v, input.anonControl)
  if (diff.reason) return none('cors_browser_no_private_leaf', diff.reason)
  const privateDigests = new Set(diff.leaves.map(l => wireLeafValueDigest(l.value)))
  const outcome = await port.read(v.principal, {
    canaryOrigin: input.canaryOrigin,
    from: readerOf(v),
    targetUrl: new URL(v.path, v.origin).href,
    method,
    universe: input.universe,
    cookieSource: input.cookieSource,
    signal: input.signal,
  })
  switch (outcome.kind) {
    case 'no_cookie':
      return none(
        'cors_browser_account_has_no_cookie',
        `${outcome.reason}; this account signs in without a cookie that a browser would send by itself`,
      )
    case 'unavailable':
      return none('cors_browser_runtime_unavailable', outcome.reason)
    case 'unanswered':
      return none(
        'cors_browser_target_unanswered',
        `${unansweredText(outcome.cause)}; this says nothing about the app's cross-site policy, ` +
          `and the round can be run again; ${cookieCustodyOf(outcome)}`,
      )
    case 'blocked':
      return none('cors_browser_read_blocked', `${outcome.detail}; ${cookieCustodyOf(outcome)}`)
    case 'read':
      return witnessOfRead(outcome, input.canaryOrigin, privateDigests)
    default:
      return assertNever(outcome, 'CorsCrossOriginReadOutcome')
  }
}

/**
 * The session jar a round's cross-site pages read their persona cookies through: the round's own, keyed as its
 * `kovo.http` hops key it, or the persona's baseline jar when the round has no broker custody to name that key.
 */
export function roundCookieSourceOf(
  core: Pick<ProveHostCore, 'originQuiesce'>,
  state: Pick<RoundState, 'session' | 'caller'>,
): CrossSiteCookieSource {
  const port = core.originQuiesce
  switch (port.kind) {
    case 'bound': {
      const session = roundSessionBrokerHandle(state.session)
      return { kind: 'round_jar', session, assignmentId: port.assignmentOf(state.caller) }
    }
    case 'unavailable':
      return { kind: 'persona_baseline' }
    default:
      return assertNever(port, 'ProveOriginQuiescePort')
  }
}

/** The round's live browser binding (`unavailable` => no cross-origin read port). */
function corsReadPortOf(core: Pick<ProveHostCore, 'browser'>): ProveCorsReadPort {
  return core.browser.kind === 'bound'
    ? core.browser.crossOriginRead
    : { kind: 'unavailable', reason: core.browser.reason }
}

/** The round's cross-origin read witness, or none with the host diagnostic for the rejection hint (`''`: not needed). */
export type CorsReadWitness =
  | { readonly kind: 'cors_read'; readonly witness: BrowserCrossOriginReadWitness }
  | { readonly kind: 'none'; readonly gap: string }

/**
 * The `cors_credentialed_read` witness step: the kernel first reads the round with no browser witness; only its own
 * `cors_browser_witness_missing` rejection (every header / private-leaf check already passed) triggers the real Chromium
 * read. A page no copy serves is a gap too (the runner replays a round the host forked on the live target), and only what
 * `universeOf` names: any throw stays a host defect. Any gap mints no witness, so the kernel keeps its fail-closed
 * rejection when the settlement judges the round.
 */
export async function corsReadWitnessOf(
  core: Pick<ProveHostCore, 'browser' | 'onCounter' | 'originQuiesce'>,
  state: Pick<RoundState, 'signal' | 'session' | 'caller'>,
  arms: Omit<CorsBrowserWitnessInput, 'signal' | 'universe' | 'cookieSource'>,
  /** The arms' own copy of the target: the live one never holds what a forked round created. */
  universeOf: () => Promise<Result<LoginUniverse, CopyDialRefusal>>,
): Promise<CorsReadWitness> {
  const bare = evaluateHeaderContract({
    mode: 'cors_credentialed_read',
    ...arms,
    browserExecWitness: null,
  })
  if (bare.confirmed || bare.rejectedBy !== CORS_BROWSER_WITNESS_MISSING)
    return { kind: 'none', gap: '' }
  const universe = await universeOf()
  const signal = effectiveRoundSignal(state.signal)
  // Round cancellation stays a cancellation.
  if (isErr(universe)) signal.throwIfAborted()
  const produced = isErr(universe)
    ? none('cors_browser_page_refused', copyDialError(universe.error).message)
    : await produceCorsBrowserWitness(corsReadPortOf(core), {
        ...{ ...arms, universe: universe.value, signal },
        cookieSource: roundCookieSourceOf(core, state),
      })
  if (produced.kind === 'none') {
    core.onCounter?.(`coding_prove.cors_browser_witness.${produced.code}`)
    return { kind: 'none', gap: `host browser witness: ${produced.code} (${produced.detail})` }
  }
  core.onCounter?.('coding_prove.cors_browser_witness.minted')
  return { kind: 'cors_read', witness: produced.witness }
}
