/**
 * Host custody stamps for `CodingProveHost` exchanges (C38 W3 S8c).
 *
 * A proof script only ever handles opaque mint handles; the host knows which host-minted challenge a dispatched
 * exchange carries. The transport that records the exchange in the run fact log calls the stamper with the
 * broker-assigned exchange id, so every `query_differential` arm carries a per-exchange `hostBooleanPair` stamp and
 * every `compute_expr` probe a per-exchange `hostExpressionChallenge` stamp — bound (origin, method, route, param,
 * exchangeId) on the SAME host oracle `verifyFinding` custody verifies against. Kernel custody checks are untouched:
 * an exchange carrying zero or several custody-bearing handles gets no stamp, so custody fails closed.
 */
import {
  exactPathnameOf,
  type HostMintedBooleanPairChallenge,
  type HostMintedExpressionChallenge,
  type HostMintedOracle,
  type HostStampedBooleanPair,
} from '../../proof-receipt.ts'
import { paramMapFromArmArgs } from '../inline/verify-prove-handlers-shared.ts'
import type { ProveMultipartWirePart } from './prove-http-body.ts'

/** The recorded wire shape of one dispatched prove exchange (the broker's exchange id + the sent request). */
export interface ProveExchangeCustodyTarget {
  readonly exchangeId: string
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly requestBody?: string | null
}

/** Exactly one host-minted custody stamp per exchange (a stamper only exists for a single custody-bearing mint). */
export type ProveExchangeCustodyStamps =
  | { readonly hostBooleanPair: HostStampedBooleanPair }
  | { readonly hostExpressionChallenge: HostMintedExpressionChallenge }

/** Called by the recording transport once the exchange id is known; never sees plaintext beyond the sent request. */
export type ProveExchangeStamper = (
  target: ProveExchangeCustodyTarget,
) => ProveExchangeCustodyStamps

/** A custody-bearing mint a dispatched request carries (boolean arm or arithmetic challenge). */
export type ProveCustodyMint =
  | {
      readonly kind: 'boolean'
      readonly arm: 'baseline' | 'true' | 'false'
      readonly challenge: HostMintedBooleanPairChallenge
    }
  | { readonly kind: 'expression'; readonly challenge: HostMintedExpressionChallenge }

/** `Content-Disposition` field name of one multipart part head. */
const PART_NAME_RE = /^content-disposition:[^\r\n]*?;\s*name="([^"]*)"/im

/**
 * `body:<name>` -> value of every text part of a sent multipart body: the byte transport's structured parts first,
 * else a text-transport `multipart/form-data` body split on its own leading boundary line. `null` = not multipart.
 */
function multipartSlotsOf(
  parts: readonly ProveMultipartWirePart[] | undefined,
  body: string | null | undefined,
): Record<string, string> | null {
  const out: Record<string, string> = {}
  if (parts) {
    for (const p of parts) if (p.value !== undefined) out[`body:${p.name}`] = p.value
    return out
  }
  const delimiter = body?.startsWith('--') ? body.slice(0, body.indexOf('\r\n')) : ''
  if (delimiter.length <= 2) return null
  for (const chunk of body!.split(delimiter).slice(1)) {
    const split = chunk.indexOf('\r\n\r\n')
    const name = split < 0 ? undefined : PART_NAME_RE.exec(chunk.slice(0, split).trim())?.[1]
    if (name !== undefined) out[`body:${name}`] = chunk.slice(split + 4).replace(/\r\n$/, '')
  }
  // No form-data part head: a `--`-led text body that is not multipart keeps the generic projection.
  return Object.keys(out).length > 0 ? out : null
}

/** The sole request slot whose value carries `needle` (exact for boolean arms, substring for expressions). */
function carrierSlot(
  target: ProveExchangeCustodyTarget,
  matches: (value: string) => boolean,
  parts?: readonly ProveMultipartWirePart[],
): string | null {
  // The real method reaches the shared document view: only a GET carries a tRPC / GraphQL document in its query.
  const query = paramMapFromArmArgs({ path: target.pathAndQuery, method: target.method })
  const multipart = multipartSlotsOf(parts, target.requestBody)
  const params = multipart
    ? { ...query, ...multipart }
    : paramMapFromArmArgs({
        path: target.pathAndQuery,
        method: target.method,
        ...(target.requestBody ? { body: target.requestBody } : {}),
      })
  const keys = Object.keys(params).filter(k => matches(params[k]!))
  return keys.length === 1 ? keys[0]! : null
}

/**
 * The stamper for one dispatched exchange: exactly one custody-bearing mint -> its per-exchange stamp; none or an
 * ambiguous mix -> `undefined` (unstamped; `verifyFinding` custody rejects it). `multipartParts` is the resolved
 * structured body a byte transport sends, so a multipart field stamps its exact part name.
 */
export function proveExchangeStamper(
  oracle: HostMintedOracle,
  mints: readonly ProveCustodyMint[],
  multipartParts?: readonly ProveMultipartWirePart[],
): ProveExchangeStamper | undefined {
  if (mints.length !== 1) return undefined
  const mint = mints[0]!
  return target => {
    const binding = {
      origin: target.origin,
      method: target.method.toUpperCase(),
      route: exactPathnameOf(target.pathAndQuery),
      exchangeId: target.exchangeId,
    }
    if (mint.kind === 'boolean') {
      const c = mint.challenge
      const value =
        mint.arm === 'baseline' ? c.baseValue : mint.arm === 'true' ? c.trueValue : c.falseValue
      const param = c.param ?? carrierSlot(target, v => v === value, multipartParts)
      return { hostBooleanPair: oracle.stampBooleanPairArm(c, mint.arm, { ...binding, param }) }
    }
    const param = carrierSlot(
      target,
      v => v.includes(mint.challenge.expressionSyntax),
      multipartParts,
    )
    const bound = oracle.bindExpressionChallenge(
      mint.challenge,
      { ...binding, armRole: 'probe', ...(param ? { param } : {}) },
      target.exchangeId,
    )
    return { hostExpressionChallenge: bound }
  }
}
