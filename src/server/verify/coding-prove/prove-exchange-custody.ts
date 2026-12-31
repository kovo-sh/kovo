/**
 * Host custody stamps for `CodingProveHost` exchanges (C38 W3 S8c).
 *
 * A proof script only ever handles opaque mint handles; the host knows which host-minted challenge a dispatched
 * exchange carries. The transport that records the exchange in the run fact log calls the stamper with the
 * broker-assigned exchange id, so every `query_differential` arm carries a per-exchange `hostBooleanPair` stamp and
 * every `compute_expr` probe a per-exchange `hostExpressionChallenge` stamp (and every webhook delivery signed with a
 * minted inline key a `hostWebhookKey` stamp) — bound (origin, method, route, param,
 * exchangeId) on the SAME host oracle `verifyFinding` custody verifies against. Kernel custody checks are untouched:
 * an exchange carrying zero or several custody-bearing handles gets no stamp, so custody fails closed.
 */
import { hasMediaType, headerCI, type HeaderBag } from '../../core/http/header-read.ts'
import type {
  HostMintedExpressionChallenge,
  HostMintedWebhookKey,
} from '../../core/receipts/receipt-records.ts'
import type {
  HostMintedBooleanPairChallenge,
  HostStampedBooleanPair,
} from '../../kernel/support/boolean-parity-core.ts'
import type { HostMintedOracle } from '../../kernel/support/host-mint-oracle.ts'
import { exactPathnameOf } from '../../kernel/support/origin-and-body-primitives.ts'
import { decodeMultipartEnvelope } from '../../protocol/operation-ir.ts'
import { armRequestDocumentOf } from '../inline/arm-request-document.ts'
import { wireKeyRecord } from '../wire-key-fold.ts'
import type { RuntimeMultipartPart } from '../../core/ports/kovo-scan-runtime-http.ts'

/** The recorded wire shape of one dispatched prove exchange (the broker's exchange id + the sent request). */
export interface ProveExchangeCustodyTarget {
  readonly exchangeId: string
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly requestBody?: string | null
  /** The sent request headers; their `Content-Type` frames the body (absent = a header-less capture). */
  readonly requestHeaders?: NonNullable<HeaderBag>
}

/**
 * Exactly one host stamp per exchange: a custody stamp (a stamper only exists for a single custody-bearing mint), or
 * the ablation-control mark of a host-synthesized chain decoy ({@link chainAblationStamper}).
 */
export type ProveExchangeCustodyStamps =
  | { readonly hostBooleanPair: HostStampedBooleanPair }
  | { readonly hostExpressionChallenge: HostMintedExpressionChallenge }
  | { readonly hostWebhookKey: HostMintedWebhookKey }
  | { readonly replayAttempt: 'ablation_control' }

/** Called by the recording transport once the exchange id is known; never sees plaintext beyond the sent request. */
export type ProveExchangeStamper = (
  target: ProveExchangeCustodyTarget,
) => ProveExchangeCustodyStamps

/**
 * Physical JSON nesting bound for {@link paramMapFromArmArgs}: deep enough that nested filter arrays
 * (`body:query.filters[0].values[0]`, leaf depth 5) keep their leaves; deeper leaves are not parameters.
 */
const MAX_ARM_PARAM_FLATTEN_DEPTH = 8

/**
 * Flat param map of a normalized arm: raw URL query params (`k`) plus `body:<path>` leaves of its structured request
 * document (`armRequestDocumentOf`: JSON / form / multipart body, or the GET-carried tRPC `input` / GraphQL document,
 * whose raw query keys it replaces), so a captured slot resolves identically on every carrier.
 */
export function paramMapFromArmArgs(armArgs: Record<string, unknown>): Record<string, string> {
  const out = wireKeyRecord<string>()
  const pathStr = String(armArgs.path ?? '/')
  const qIdx = pathStr.indexOf('?')
  const doc = armRequestDocumentOf({ ...armArgs, path: pathStr })
  if (qIdx >= 0) {
    for (const [k, v] of new URLSearchParams(pathStr.slice(qIdx + 1)).entries()) {
      if (!doc?.queryKeys.includes(k)) out[k] = v
    }
  }
  if (!doc) return out
  if (doc.carrier === 'text') {
    out['body:$'] = String(doc.document)
    return out
  }
  // JSON objects and arrays flatten alike (`body:[0].f`), matching the host request-param extractor.
  const flatten = (val: unknown, prefix = '', depth = 0): void => {
    if (depth > MAX_ARM_PARAM_FLATTEN_DEPTH || val === null || val === undefined) return
    if (typeof val === 'string' || typeof val === 'number' || typeof val === 'boolean') {
      out[`body:${prefix || '$'}`] = String(val)
      return
    }
    if (Array.isArray(val)) {
      // kovo-cap: physical:ARM_PARAM_FLATTEN_ARRAY_WIDTH — per-array fan-out bound of the depth-bounded flatten walk.
      val.slice(0, 16).forEach((item, idx) => flatten(item, `${prefix}[${idx}]`, depth + 1))
      return
    }
    if (typeof val === 'object') {
      for (const [k, child] of Object.entries(val as Record<string, unknown>)) {
        flatten(child, prefix ? `${prefix}.${k}` : k, depth + 1)
      }
    }
  }
  if (doc.carrier === 'json' || doc.carrier === 'query_input' || doc.carrier === 'query_envelope') {
    flatten(doc.document)
    return out
  }
  // Form / multipart fields: one leaf per field (a repeated field reads its last value).
  for (const [k, v] of Object.entries(doc.document as Record<string, unknown>)) {
    const last = Array.isArray(v) ? v.at(-1) : v
    if (last !== undefined && last !== null) out[`body:${k}`] = String(last)
  }
  return out
}

/** A custody-bearing mint a dispatched request carries (boolean arm, arithmetic challenge or webhook key). */
export type ProveCustodyMint =
  | {
      readonly kind: 'boolean'
      readonly arm: 'baseline' | 'true' | 'false'
      readonly challenge: HostMintedBooleanPairChallenge
    }
  | { readonly kind: 'expression'; readonly challenge: HostMintedExpressionChallenge }
  | { readonly kind: 'webhook_key'; readonly challenge: HostMintedWebhookKey }

/**
 * `body:<name>` -> value of every named part of a sent multipart body: the byte transport's structured parts first,
 * else the text-transport body decoded by the kernel's shared RFC 2046 codec (`decodeMultipartEnvelope`). A declared
 * `multipart/form-data` body that does not decode (malformed / no close delimiter) has NO slots — never a garbled
 * urlencoded reading. A header-less capture infers its boundary from the body. `null` = not multipart.
 */
function multipartSlotsOf(
  parts: readonly RuntimeMultipartPart[] | undefined,
  target: ProveExchangeCustodyTarget,
): Record<string, string> | null {
  const out = wireKeyRecord<string>()
  if (parts) {
    for (const p of parts) if (p.value !== undefined) out[`body:${p.name}`] = p.value
    return out
  }
  const body = target.requestBody ?? undefined
  const declared = hasMediaType(target.requestHeaders, 'multipart/form-data')
  const contentType = headerCI(target.requestHeaders, 'content-type')
  if (!declared && contentType !== '') return null
  const env = decodeMultipartEnvelope(declared ? contentType : undefined, body)
  for (const part of env?.parts ?? [])
    if (part.name !== null) out[`body:${part.name}`] = part.rawBody
  // Header-less: a `--`-led text body without a named form-data part keeps the generic projection.
  return declared || Object.keys(out).length > 0 ? out : null
}

/** The sole request slot whose value carries `needle` (exact for boolean arms, substring for expressions). */
export function carrierSlot(
  target: ProveExchangeCustodyTarget,
  matches: (value: string) => boolean,
  parts?: readonly RuntimeMultipartPart[],
): string | null {
  // The shared document view needs the real method (only a GET carries a tRPC / GraphQL document in its query) and the
  // sent headers (a declared `Content-Type` frames the body, whatever spelling its form fields use).
  const arm = {
    path: target.pathAndQuery,
    method: target.method,
    headers: target.requestHeaders,
  }
  const multipart = multipartSlotsOf(parts, target)
  const params = multipart
    ? { ...paramMapFromArmArgs(arm), ...multipart }
    : paramMapFromArmArgs(target.requestBody ? { ...arm, body: target.requestBody } : arm)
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
  multipartParts?: readonly RuntimeMultipartPart[],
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
    if (mint.kind === 'webhook_key') {
      const bound = oracle.bindWebhookKeyToExchange(mint.challenge, binding)
      // A refused binding leaves the unbound root stamp, which the kernel never verifies for an exchange.
      return { hostWebhookKey: bound ?? mint.challenge }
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

/**
 * The stamper of a chain value ablation decoy (`prove-chain-ablation.ts`): the fact log records it as an ablation
 * control (the kernel's `isCtrlArm`). It carries no custody stamp, capability handle or injected request digest, so it
 * can never stand in for a custody arm or circumvent the kernel's live-digest ablation check.
 */
export const chainAblationStamper: ProveExchangeStamper = () => ({
  replayAttempt: 'ablation_control',
})
