/**
 * Decoy-first chain value ablation (Council c82 W1-B, `layer: verify`). A hop whose request carries a `kovo.bindFromHop`
 * chain value handle is preceded on the wire by its ablation control: the SAME request with every chain value swapped
 * for a fresh host decoy (same length, same charset, unequal at every alphanumeric position), sent and answered
 * strictly before the real request is handed to the transport. The decoy is minted under its own opaque handle and
 * the raw request is rewritten handle-for-handle, then resolved by the one {@link resolveProveWire} the real hop
 * uses, so every other header / query / body leaf is byte-identical by construction. It keeps the hop's sign-in too: its
 * session, its `kovo.jar({ bearer })` token and its substituted `user.secret` values.
 *
 * The decoy claims no custody: its fact is stamped `replayAttempt: 'ablation_control'` (the kernel's control arm),
 * never a boolean / expression custody stamp, capability handle or injected request digest. Its recorded
 * `usedHandles` are the decoy handles only (no canary attribution) and it rides its own role tag, so no settlement
 * reads it as a probe / setup / anonymous arm. It shares the round's session jar, so it is never `cleanSession`; that jar
 * absorbs no cookie its answer sets (`discardResponseCookies`), so the real hop starts from the same cookies.
 *
 * A hop sent as an unauthenticated persona gets its decoy too (an anonymous chain consumer is ablated like any other),
 * strictly isolated from every anonymous control: the decoy rides the hop's own persona on the wire, but the round
 * records it under the ledger actor {@link chainAblationActorOf} (`chain_ablation:<persona>`), so no settlement that
 * selects anonymous controls by persona ever reads a decoy the target denied as one; only chain settlement pairs it.
 */
import { asRawCallerHeaders, type RawCallerHeaders } from '../../core/http/header-planes.ts'
import { randomInt } from 'node:crypto'
import { err, isErr, mapResult, ok, type Result } from '../../core/fx/result.ts'
import { assertNever } from '../../run-status.ts'
import {
  SyntheticWireTargetError,
  translateSyntheticWireTarget,
} from '../../protocol/wire-target.ts'
import {
  swapHandles,
  type AblationNotSentReason,
  type ChainValueHandle,
} from './prove-chain-types.ts'
import {
  type NonceRecipient,
  replaceHandlesRaw,
  substituteBodyHandles,
  substituteUrlHandles,
} from './prove-handle-subst.ts'
import { mintHandle } from './prove-host-mints-nonauthz.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import type { RoundState } from './prove-round-state.ts'
import type { ProveHttpRequest } from './prove-sandbox-api.ts'
import { noAnswer, type NoAnswer } from './prove-transport-error.ts'
import type { ProveWireBody } from './prove-http-body.ts'
import { mapProveWireBodyText, proveWireBodyRequestText } from './prove-recorded-wire-body.ts'

/** Live counter: a decoy-first chain ablation control reached the wire before its real request. */
const CHAIN_ABLATION_SENT_COUNTER = 'coding_prove.chain_ablation_sent'
/** Live counter prefix: a chain hop went out without its ablation control (`.<AblationNotSentReason>`). */
const CHAIN_ABLATION_NOT_SENT_COUNTER = 'coding_prove.chain_ablation_not_sent'
/** Role tag of the decoy exchange: no oracle mode names it, so no settlement reads the decoy as one of its arms. */
const CHAIN_ABLATION_ROLE = 'chain_ablation'

/**
 * The round ledger actor of a chain ablation decoy of `persona`'s hop: the persona itself for an authenticated hop (its
 * own session sent it), `chain_ablation:<persona>` for an unauthenticated one (never the anonymous persona id, so no
 * anonymous-control selection reads the decoy).
 */
export function chainAblationActorOf(persona: string, authenticated: boolean): string {
  return authenticated ? persona : `${CHAIN_ABLATION_ROLE}:${persona}`
}

/** One hop's handle-bearing request pieces (the script's raw request, before mint substitution). */
export interface ProveRawWire {
  readonly method: string
  readonly url: string
  readonly headers: RawCallerHeaders
  readonly wireBody: ProveWireBody | undefined
  readonly body: string | undefined
}

/** One hop's request with every mint handle substituted for the wire. */
interface ResolvedProveWire {
  readonly resolvedHref: string
  readonly resolvedUrl: URL
  readonly resolvedHeaders: Readonly<Record<string, string>>
  readonly resolvedWireBody: ProveWireBody | undefined
  readonly resolvedBody: string | undefined
  /** Who the substituted request is sent as. */
  readonly recipient: NonceRecipient
}

/**
 * `raw` with a synthetic operation key (`#next-action:<id>`, `#gql:<opId>`, ...) already spelled as the request it names:
 * the `Next-Action` header set, a query written after the key folded into the url, the key itself gone. The egress then
 * has nothing left to translate, so it cannot re-route the hop to another mount: the url the round records, replays as a
 * control and seals is the one the target served. A key that names no sendable request is refused with zero hops.
 */
function withoutOperationKey(
  targetOrigin: string,
  raw: ProveRawWire,
  resolvedText: string | undefined,
  multipartParts: ProveWireBody['multipartParts'],
): Result<Pick<ProveRawWire, 'url' | 'headers'>, NoAnswer> {
  const url = new URL(raw.url, targetOrigin)
  const path = `${url.pathname}${url.search}${url.hash}`
  const { method, headers } = raw
  const body = resolvedText ?? null
  const wire = translateSyntheticWireTarget({ method, path, headers, body, multipartParts })
  if (!wire.ok) return err(noAnswer(new SyntheticWireTargetError(wire).message, wire.errorCode))
  if (wire.translated === null) return ok(raw)
  return ok({ url: `${url.origin}${wire.path}`, headers: asRawCallerHeaders(wire.headers) })
}

/** The one handle resolver of a `kovo.http` hop and of its chain ablation decoy, both sent as `recipient`. */
export function resolveProveWire(
  targetOrigin: string,
  mints: RoundState['mints'],
  recipient: NonceRecipient,
  raw: ProveRawWire,
): Result<ResolvedProveWire, NoAnswer> {
  const resolvedWireBody = raw.wireBody
    ? mapProveWireBodyText(raw.wireBody, t => replaceHandlesRaw(t, mints))
    : undefined
  const resolvedBody = resolvedWireBody
    ? proveWireBodyRequestText(resolvedWireBody)
    : substituteBodyHandles(raw.body, raw.headers, mints)
  const parts = resolvedWireBody?.multipartParts
  return mapResult(withoutOperationKey(targetOrigin, raw, resolvedBody, parts), named => {
    const resolvedHref = substituteUrlHandles(named.url, targetOrigin, mints)
    const resolvedUrl = new URL(resolvedHref)
    const resolvedHeaders = Object.fromEntries(
      Object.entries(named.headers).map(([k, v]) => [k, replaceHandlesRaw(v, mints)] as const),
    )
    return { resolvedHref, resolvedUrl, resolvedHeaders, resolvedWireBody, resolvedBody, recipient }
  })
}

/** The prepared-hop pieces a decoy is derived from. */
interface ChainDecoySource {
  readonly rawReq: ProveHttpRequest
  readonly rawHeaders: Readonly<Record<string, string>>
  readonly rawBody: string | undefined
  readonly wireBody: ProveWireBody | undefined
  readonly usedHandles: ReadonlySet<string>
  readonly recipient: NonceRecipient
}

/**
 * The decoy hop: the source's raw pieces with chain handles swapped for decoy handles, resolved for the wire, and the
 * round ledger actor it is recorded under ({@link chainAblationActorOf}; the wire still rides the hop's persona).
 */
interface ChainDecoyWire extends ChainDecoySource, ResolvedProveWire {
  readonly ledgerActor: string
}

/** No decoy answer: none came, or the host declined to send one in the hop's universe (`prove-host-dispatch.ts`). */
type ChainDecoyFailure =
  | NoAnswer
  | { readonly kind: 'declined'; readonly reason: AblationNotSentReason }

/** Sends and records the decoy hop (its value is not read: the recorded exchange is the decoy's record). */
type ChainDecoySend = (decoy: ChainDecoyWire) => Promise<Result<unknown, ChainDecoyFailure>>

/** Why a decoy without an answer counts as `not_sent`; the real request still goes out after it. */
function decoyNotSentReasonOf(
  failure: ChainDecoyFailure,
  signal: RoundState['signal'],
): AblationNotSentReason {
  switch (failure.kind) {
    case 'declined':
      return failure.reason
    case 'no_answer':
      return effectiveRoundSignal(signal).aborted ? 'deadline_exceeded' : 'egress_refused'
    default:
      return assertNever(failure, 'ChainDecoyFailure')
  }
}

const DIGITS = '0123456789'
const LOWER = 'abcdefghijklmnopqrstuvwxyz'
const UPPER = LOWER.toUpperCase()
const HEX_LOWER = '0123456789abcdef'
const HEX_UPPER = '0123456789ABCDEF'

const within = (text: string, alphabet: string): boolean =>
  [...text].every(ch => alphabet.includes(ch))

/**
 * A decoy of `value`: same length, every alphanumeric position replaced by a different character of the value's own
 * alphabet (lowercase / uppercase hex when the value is hex with a letter, else per-position digit / lower / upper),
 * every other character (separators) kept verbatim. `null` = no alphanumeric position to ablate.
 */
export function synthesizeChainDecoy(value: string): string | null {
  const alnum = [...value].filter(ch => within(ch, DIGITS + LOWER + UPPER)).join('')
  if (alnum.length === 0) return null
  const hex = within(alnum, DIGITS)
    ? null
    : within(alnum, HEX_LOWER)
      ? HEX_LOWER
      : within(alnum, HEX_UPPER)
        ? HEX_UPPER
        : null
  const alphabetOf = (ch: string): string | null =>
    hex !== null && hex.includes(ch)
      ? hex
      : ([DIGITS, LOWER, UPPER].find(alphabet => alphabet.includes(ch)) ?? null)
  return [...value]
    .map(ch => {
      const alphabet = alphabetOf(ch)
      if (alphabet === null) return ch
      const others = alphabet.replace(ch, '')
      return others[randomInt(others.length)]!
    })
    .join('')
}

/**
 * Send the decoy-first ablation control of one proof hop before its real request (no-op for an explore round or a
 * hop carrying no chain value handle). The sent decoy's only record is its wire fact (`ablation_control` stamp, its
 * own exchange id, decoy `usedHandles`); an unsent one is counted by reason. No module-side outcome ledger is kept:
 * chain settlement reads ablation arms from the round's recorded exchanges, never from an unattested side table.
 * A {@link ChainDecoyFailure} is counted `not_sent`; the real request still goes out after it. A bug throws.
 */
export async function sendChainDecoyFirst(
  state: RoundState,
  targetOrigin: string,
  hop: ChainDecoySource & { readonly persona: string; readonly authenticated: boolean },
  send: ChainDecoySend,
  onCounter: (name: string, delta: number) => void,
): Promise<void> {
  if (state.explore) return
  const handles = [...hop.usedHandles].filter(
    (h): h is ChainValueHandle => state.mints.get(h)?.kind === 'chainValue',
  )
  if (handles.length === 0) return
  const notSent = (reason: AblationNotSentReason): void => {
    onCounter(`${CHAIN_ABLATION_NOT_SENT_COUNTER}.${reason}`, 1)
  }
  const swaps = new Map<ChainValueHandle, ChainValueHandle>()
  for (const handle of handles) {
    const decoy = synthesizeChainDecoy(state.mints.get(handle)!.plaintext)
    if (decoy === null) return notSent('handle_unresolved')
    const decoyHandle = mintHandle(decoy) as ChainValueHandle
    state.mints.set(decoyHandle, { handle: decoyHandle, kind: 'chainValue', plaintext: decoy })
    swaps.set(handle, decoyHandle)
  }
  const rawHeaders = Object.fromEntries(
    Object.entries(hop.rawHeaders).map(([k, v]) => [k, swapHandles(v, swaps)]),
  )
  const rawReq: ProveHttpRequest = {
    ...hop.rawReq,
    url: swapHandles(hop.rawReq.url, swaps),
    role: CHAIN_ABLATION_ROLE,
  }
  const rawBody = hop.rawBody === undefined ? undefined : swapHandles(hop.rawBody, swaps)
  const wireBody = hop.wireBody && mapProveWireBodyText(hop.wireBody, t => swapHandles(t, swaps))
  const headers = asRawCallerHeaders(rawHeaders)
  const method = (rawReq.method ?? 'GET').toUpperCase()
  const raw = { method, url: rawReq.url, headers, wireBody, body: rawBody }
  const wire = resolveProveWire(targetOrigin, state.mints, hop.recipient, raw)
  const sent = isErr(wire)
    ? wire
    : await send({
        ...wire.value,
        ...{ rawReq, rawHeaders, rawBody, wireBody, usedHandles: new Set(swaps.values()) },
        ledgerActor: chainAblationActorOf(hop.persona, hop.authenticated),
      })
  if (isErr(sent)) return notSent(decoyNotSentReasonOf(sent.error, state.signal))
  onCounter(CHAIN_ABLATION_SENT_COUNTER, 1)
}
