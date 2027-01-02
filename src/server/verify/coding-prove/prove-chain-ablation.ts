/**
 * The handle resolver every prove hop shares, and the decoy value of a chain's ablation control (`layer: verify`).
 *
 * A chain's ablation control is its terminal request with the handed-on value swapped for a fresh host decoy (same length,
 * same charset, unequal at every alphanumeric position). The host sends it once the script and its settlement are over
 * (`prove-wire-chain.ts`), never between two hops of the script. It claims no custody: its fact is stamped
 * `replayAttempt: 'ablation_control'` (the kernel's control arm) and it rides its own role tag, so no settlement reads it as
 * an arm. The round's jar absorbs no cookie its answer sets (`discardResponseCookies`), so the terminal sent after it
 * starts from the same cookies. A decoy of an unauthenticated hop is recorded under {@link chainAblationActorOf}, so
 * nothing that selects anonymous controls by persona reads it as one.
 *
 * An opaque `__KOVO_MINT_<hex>__` handle resolves only against the mints of the round that dispatches it
 * ({@link hopMintHandlesOf}). A well-formed handle this round never minted (kept from an earlier round or an explore run)
 * would reach the target as literal text and fail far from its cause; the hop refuses it before any request is sent. A
 * `kovo.mint('stepUpFactor')` handle lives in the round's secret custody instead of its mints (`factorHandles`): it is live
 * and attributed to the hop like any mint handle, and its code is substituted after the mints.
 */
import { asRawCallerHeaders, type RawCallerHeaders } from '../../core/http/header-planes.ts'
import { randomInt } from 'node:crypto'
import { err, mapResult, ok, type Result } from '../../core/fx/result.ts'
import {
  SyntheticWireTargetError,
  translateSyntheticWireTarget,
} from '../../protocol/wire-target.ts'
import {
  type NonceRecipient,
  replaceHandlesRaw,
  substituteBodyHandles,
  substituteUrlHandles,
} from './prove-handle-subst.ts'
import type { RoundState } from './prove-round-state.ts'
import { extractHandles, ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import { noAnswer, type NoAnswer } from './prove-transport-error.ts'
import type { ProveWireBody } from './prove-http-body.ts'
import {
  mapProveWireBodyText,
  proveWireBodyHandleCarrier,
  proveWireBodyRequestText,
} from './prove-recorded-wire-body.ts'

/** Role tag of the decoy exchange: no oracle mode names it, so no settlement reads the decoy as one of its arms. */
export const CHAIN_ABLATION_ROLE = 'chain_ablation'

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

/** The one handle resolver of a hop sent as `recipient`. */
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

const STALE_HANDLE_USAGE =
  "const h = kovo.mint('victimCanary') // mint inside this script: every round re-runs it and mints fresh handles"

/** A raw hop refused for carrying a mint handle this round never minted (zero hops sent). */
const STALE_MINT_HANDLE_COUNTER = 'coding_prove.http.stale_mint_handle_refused'

/** Every mint handle of the hop, and those its URL carries. */
interface HopMintHandles {
  readonly urlHandles: ReadonlySet<string>
  readonly usedHandles: Set<string>
}

/** The hop's mint handles, each one a live mint of the dispatching round; a stale handle raises `sandbox_api_misuse`. */
export function hopMintHandlesOf(
  mints: RoundState['mints'],
  factorHandles: ReadonlySet<string>,
  hop: ProveRawWire,
  onCounter: ((name: string) => void) | undefined,
): HopMintHandles {
  const carried = (field: string, text: string | undefined): string[] => {
    const handles = extractHandles(text, mints)
    const stale = handles.find(h => !mints.has(h) && !factorHandles.has(h))
    if (stale === undefined) return handles
    onCounter?.(STALE_MINT_HANDLE_COUNTER)
    throw new ProveSandboxApiMisuseError(
      `user.fetch: ${field} carries ${stale}, a mint handle this round never minted (a stale handle kept from an ` +
        'earlier round or run); nothing was sent',
      STALE_HANDLE_USAGE,
    )
  }
  const urlHandles = new Set(carried('the url', hop.url))
  const usedHandles = new Set([
    ...urlHandles,
    ...carried('the body', hop.body),
    ...(hop.wireBody ? carried('the body', proveWireBodyHandleCarrier(hop.wireBody)) : []),
    ...Object.entries(hop.headers).flatMap(([name, v]) => carried(`header "${name}"`, v)),
  ])
  return { urlHandles, usedHandles }
}
