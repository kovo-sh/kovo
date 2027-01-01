/**
 * Proof Kernel — the legacy receipt rules' echo / anti-reflection predicates (`R3-17`). Carrier normalization, header planes
 * and JSON flattening live in `kernel/support/wire-carrier-primitives.ts`, `core/http/rfc-transport-headers.ts` and
 * `kernel/support/origin-and-body-primitives.ts`; this file re-exports them for callers not yet moved.
 */

import { stripTrailingRun } from '../core/http/auth-denial-codes.ts'
import { queryValues } from '../kernel/support/resource-identity.ts'
import {
  type NormalizedRequestCarrier,
  decodePercentSafe,
  sealedBodyPlane,
  sealedRequestPlane,
  stripInertSanitizerChars,
} from '../kernel/support/wire-carrier-primitives.ts'
export {
  TRANSPORT_HEADERS,
  isNonTransportRequestHeader,
} from '../core/http/rfc-transport-headers.ts'
export {
  flattenJson,
  type FlatJsonReading,
  flattenJsonPathExact,
} from '../kernel/support/origin-and-body-primitives.ts'
export {
  type RequestCarrierInput,
  type NormalizeCarrierOptions,
  type CarrierParams,
  type NormalizedRequestCarrier,
  MalformedCarrierError,
  stripHtmlComments,
  decodeHtmlAndNumericEntities,
  normalizeRequestCarrier,
  carrierEchoesSignedUrlNeedles,
  differingParams,
  hasTraversalOrSeparatorDifferential,
} from '../kernel/support/wire-carrier-primitives.ts'

export interface ExpressionChallengeShape {
  readonly operandA: number
  readonly operandB: number
  readonly operator: '*' | '+'
  readonly expectedOutput: string
}

export interface SignedUrlResponseInput {
  responseBody?: string | null
  responseJson?: unknown
  responseHeaders?: Record<string, string> | null
}

/**
 * Host-side (`verify/coding-prove`) credential-stripping vocabulary for anonymous replay and CSRF-carrier selection only.
 * The confirmation kernel never decides on it (`AUTH-BYPASS-STRUCTURAL-NON-TRANSPORT`): kernel credential / bypass
 * carriers are structural (`isNonTransportRequestHeader`).
 */
export const AUTH_OR_BYPASS_HEADER_RE =
  /^(?:authorization|proxy-authorization|cookie|x-api-key|api-key|x-auth(?:[-_][a-z0-9_-]+)?|x-access-token|x-token(?:[-_][a-z0-9_-]+)?|x-session(?:[-_][a-z0-9_-]+)?|x-user(?:name|[-_][a-z0-9_-]+)?|x-forwarded-(?:for|host|proto|user|email|groups|roles|uri|url)|x-original-(?:url|uri|forwarded-for)|x-rewrite-url|x-real-ip|x-client-ip|x-remote-(?:user|addr|ip)|x-custom-ip-authorization|x-admin(?:[-_][a-z0-9_-]+)?|x-role(?:s)?|x-impersonate(?:[-_][a-z0-9_-]+)?|x-internal(?:[-_][a-z0-9_-]+)?|x-bypass(?:[-_][a-z0-9_-]+)?|x-middleware-(?:subrequest|invoke)|forwarded|client-ip|true-client-ip|cf-connecting-ip|x-tenant(?:[-_][a-z0-9_-]+)?|x-signature|x-hub-signature(?:[-_][a-z0-9_-]+)?)$/i
const SIGNED_URL_INLINE_RE = /https?:\/\/[^\s"'<>\\]+/gi
const NONCE_LIKE_RUN_RE = /[A-Za-z0-9_-]{16,}/g
const safeJsonText = (value: unknown): string => {
  try {
    return JSON.stringify(value) ?? ''
  } catch {
    return ''
  }
}

const decodePercentLenient = (raw: string, plusAsSpace = false): string =>
  decodePercentSafe(raw, plusAsSpace, false).decoded

/**
 * R3-05 review: an object-id query key (`id`/`uuid`/`slug`, `*_id`, `*Id`) carried by BOTH requests whose values may name
 * different objects. Keys and values decode losslessly with every repeated copy kept (QA 7d9f4030b n6: a last-wins
 * fold of `?id=A&id=B` or a raw `?i%64=A` key hid the swap), so any server reading (first-, last- or any-of) that can
 * act on a second object counts; an undecodable or `?`/`;`-ambiguous query fails closed (veto fires).
 */
export function swapsQueryObjectId(
  a: string | null | undefined,
  b: string | null | undefined,
): boolean {
  // R3-05 review: `+` is a space to a form decoder but a literal plus elsewhere; a swap under either reading counts.
  return ['+', '%2B'].some(plus => {
    const qa = queryValues((a ?? '').replaceAll('+', plus)),
      qb = queryValues((b ?? '').replaceAll('+', plus))
    if (!qa || !qb) return true
    return [...qa].some(([k, va]) => {
      const vb = qb.get(k)
      return (
        vb !== undefined &&
        /^(?:\w+[_-])?(?:id|uuid|slug)$|[a-z\d]Id$/.test(k) &&
        new Set([...va, ...vb]).size > 1
      )
    })
  })
}

function maskExpressionOperands(text: string, challenge: ExpressionChallengeShape): string {
  const a = String(challenge.operandA),
    b = String(challenge.operandB)
  if (!a || !b) return text
  let out = '',
    cursor = 0,
    searchFrom = 0
  while (searchFrom <= text.length - a.length) {
    const pos = text.indexOf(a, searchFrom)
    if (pos === -1) break
    let i = pos + a.length,
      opMatched = false
    while (i < text.length && /\s/.test(text[i]!)) i += 1
    if (challenge.operator === '+') {
      if (text[i] === '+') {
        i += 1
        opMatched = true
      }
    } else if (text[i] === '\\' && text[i + 1] === '*') {
      i += 2
      opMatched = true
    } else if (text[i] === '*') {
      i += 1
      opMatched = true
    }
    if (opMatched) {
      while (i < text.length && /\s/.test(text[i]!)) i += 1
      if (text.startsWith(b, i)) {
        out += `${text.slice(cursor, pos)} `
        cursor = i + b.length
        searchFrom = cursor
        continue
      }
    }
    searchFrom = pos + 1
  }
  return cursor === 0 ? text : out + text.slice(cursor)
}

function isOrderedSubsequence(needle: string, haystack: string): boolean {
  if (!needle) return false
  let j = 0
  for (let i = 0; i < haystack.length && j < needle.length; i += 1)
    if (haystack[i] === needle[j]) j += 1
  return j === needle.length
}

/** Anti-reflection predicate for host-minted evaluated-expression challenges (`R4-C-2`). */
export function carrierReflectsExpressionOutput(
  carrier: NormalizedRequestCarrier,
  challenge: ExpressionChallengeShape,
): boolean {
  if (carrier.malformedEscape) return true
  const expected = challenge.expectedOutput,
    expectedDigits = expected.replace(/[^0-9]/g, '')
  if (!expected || !expectedDigits) return true
  for (const comp of carrier.inputComponents) {
    if (comp.includes(expected)) return true
    const cleaned = stripInertSanitizerChars(comp)
    if (cleaned.includes(expected) || cleaned.replace(/[^0-9]/g, '').includes(expectedDigits))
      return true
    if (
      isOrderedSubsequence(
        expectedDigits,
        maskExpressionOperands(cleaned, challenge).replace(/[^0-9]/g, ''),
      )
    )
      return true
  }
  const joinedCleaned = stripInertSanitizerChars(carrier.combinedDecoded)
  if (
    joinedCleaned.includes(expected) ||
    joinedCleaned.replace(/[^0-9]/g, '').includes(expectedDigits)
  )
    return true
  return carrier.transportHeaderComponents.some(
    th => th.includes(expected) || stripInertSanitizerChars(th).includes(expected),
  )
}

/**
 * Extract signed URL and signature needles from an HTTP response for anti-reflection checks. Needles only veto, so every
 * sealed rendering is a haystack: the wire text, its JSON reading (unescaped `\/`) and the record's own rendering.
 * Every inline-URL query value of `>= 16` chars is a needle whatever its key (C71 M4: signature key names vary by issuer).
 */
export function extractSignedUrlNeedlesFromResponse(exchange: SignedUrlResponseInput): string[] {
  const haystacks: string[] = []
  for (const arm of [exchange, { ...exchange, responseBody: undefined }]) {
    const plane = sealedBodyPlane(arm, 'response')
    if ('text' in plane) haystacks.push(plane.text)
    if (plane.kind === 'json') haystacks.push(safeJsonText(plane.value))
  }
  for (const v of Object.values(exchange.responseHeaders ?? {})) if (v) haystacks.push(v)
  const needles = new Set<string>()
  for (const text of haystacks) {
    for (const m of text.matchAll(SIGNED_URL_INLINE_RE)) {
      const rawUrl = stripTrailingRun(m[0], '),.;')
      if (rawUrl.length >= 24) needles.add(rawUrl)
      try {
        for (const [, v] of new URL(rawUrl).searchParams.entries()) {
          if (v.length < 16) continue
          needles.add(v)
          const dec = decodePercentLenient(v)
          if (dec.length >= 16) needles.add(dec)
        }
      } catch {
        /* ignore malformed URL */
      }
    }
  }
  return [...needles]
}

const looksVolatileValue = (text: string): boolean =>
  /(?=.*[A-Za-z])(?=.*[0-9])[A-Za-z0-9_-]{8,}/.test(text) || /[0-9a-f]{12,}/i.test(text)

function stripInjectedAndNonces(text: string, injected: readonly string[]): string {
  let out = text
  for (const v of injected) if (v) out = out.split(v).join('')
  return out.replace(NONCE_LIKE_RUN_RE, '').trim()
}

/** Boolean-differential anti-reflection predicate (`R3-17`). */
export function isBooleanDifferentialEchoOnly(
  controlRaw: string,
  probeRaw: string,
  leaf: string,
  param: string,
  injectedValues: readonly string[],
): boolean {
  const lowerLeaf = leaf.toLowerCase(),
    lowerParam = param.toLowerCase()
  return (
    lowerLeaf === lowerParam ||
    lowerLeaf.endsWith(lowerParam) ||
    (probeRaw !== controlRaw &&
      stripInjectedAndNonces(probeRaw, injectedValues) ===
        stripInjectedAndNonces(controlRaw, injectedValues)) ||
    (probeRaw !== controlRaw &&
      looksVolatileValue(probeRaw) &&
      (controlRaw === '' || looksVolatileValue(controlRaw))) ||
    (probeRaw.includes(param) && controlRaw.includes(param))
  )
}

/** Request payload arms compared by `bodyProbeAdditions` (`requestBody` is the raw wire text when not JSON). */
export interface RequestPayload {
  readonly requestJson?: unknown
  readonly requestBody?: string | null
}

/** Recursively key-sorted JSON (key order is no request difference; every leaf, at any depth, is compared). */
const sortedJson = (v: unknown): string =>
  JSON.stringify(v, (_k, x: unknown) =>
    x && typeof x === 'object' && !Array.isArray(x)
      ? Object.fromEntries(Object.entries(x).sort(([p], [q]) => (p < q ? -1 : p > q ? 1 : 0)))
      : x,
  )

/**
 * R3-05 review: every JSON number reads back as exactly its wire numeral. A double decode folds `2^53 + 1` onto `2^53`
 * (and `1.0` / `-0` / `1e2` onto other numerals), which would hide a changed object id behind an added carrier.
 */
function exactJsonNumerals(text: string): boolean {
  let exact = true
  JSON.parse(text, (_k: string, v: unknown, ctx?: { readonly source?: string }) => {
    if (typeof v === 'number' && String(v) !== ctx?.source) exact = false
    return v
  })
  return exact
}

/**
 * Body probe additions (`BH85`, structural, key-name free): `null` unless the probe payload equals the control's after
 * dropping probe-added top-level carriers (a key the control lacks or leaves empty whose value is a primitive or a flat
 * object of them). Nested wrappers, a changed subtree, raw form / GraphQL text or a leaf past any walk never hide another
 * operation; JSON never matches raw. Else whether the probe adds >= 1 non-empty carrier value. C60: both arms are sealed
 * body planes; identical wire text adds nothing, and a body with no single lossless reading never credits (`null`).
 */
export function bodyProbeAdditions(control: RequestPayload, probe: RequestPayload): boolean | null {
  const [c, p] = [sealedRequestPlane(control), sealedRequestPlane(probe)]
  if (c.kind === 'unseen' || p.kind === 'unseen') return null
  if (('text' in c ? c.text : '') === ('text' in p ? p.text : '')) return false
  if ((c.kind !== 'json' && c.kind !== 'none') || (p.kind !== 'json' && p.kind !== 'none'))
    return null
  if ([c, p].some(b => b.kind === 'json' && !exactJsonNumerals(b.text))) return null
  const ctl = c.kind === 'json' ? c.value : {}
  const prb = p.kind === 'json' ? p.value : {}
  const plain = (v: unknown): v is Record<string, unknown> =>
    v !== null && typeof v === 'object' && !Array.isArray(v)
  if (!plain(ctl) || !plain(prb)) return sortedJson(ctl) === sortedJson(prb) ? false : null
  const filled = (v: unknown): boolean => v !== null && String(v).trim().length > 0
  const leaf = (v: unknown): boolean => v === null || typeof v !== 'object'
  const ctlRest = { ...ctl }
  const prbRest = { ...prb }
  let added = false
  for (const [k, v] of Object.entries(prb)) {
    if (Object.hasOwn(ctl, k) && !(leaf(ctl[k]) && !filled(ctl[k]))) continue
    if (!leaf(v) && !(plain(v) && Object.values(v).every(leaf))) return null
    added ||= (plain(v) ? Object.values(v) : [v]).some(filled)
    delete ctlRest[k]
    delete prbRest[k]
  }
  return sortedJson(ctlRest) === sortedJson(prbRest) ? added : null
}
