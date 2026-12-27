import { rawExpressionEchoExplainsOutput } from '../support/compute-expr-wire.ts'
import { isHttp2xx as is2xxStatus } from '../fact-graph/predicates.ts'
import {
  KERNEL_JSON_WALK_MAX_DEPTH,
  KERNEL_JSON_WALK_MAX_NODES,
} from '../support/bounded-json-walk.ts'
import {
  parseWireJsonText,
  readSpelledLeaf,
  spelledJsonReading,
} from '../../core/json/wire-json.ts'
import { stepRequestBody } from '../../core/receipts/recorded-request-body.ts'
import { foldTranscriptEntryOutcome } from '../support/typed-outcome.ts'
import type { NonceBinding } from '../../core/receipts/receipt-records.ts'
import { hasVaultScrubbedRequestPlane, parseBodyFromCarrierText } from '../../host-fact-log.ts'
import type { ImpactStep } from '../../oracle-invariants.ts'
import { classifyAntiForgeryFormField } from '../../core/http/credential-headers.ts'
import {
  normalizeRequestCarrier,
  type RequestCarrierInput,
} from '../support/wire-carrier-primitives.ts'
import { carrierReflectsExpressionOutput } from '../../proof-kernel/reflection.ts'
import {
  isAnonymousPathLeavingRedirect,
  transcriptEntryToControlExchange,
} from '../../proof-kernel/control-legitimacy.ts'
import type {
  TimingConstructFamily,
  ExpressionConstructFamily,
  HostMintedExpressionChallenge,
} from '../../core/receipts/receipt-records.ts'
import { HostMintedOracle, defaultHostMintedOracle } from '../support/host-mint-oracle.ts'
import { type ReceiptTranscriptEntry, queryPartOf } from './proof-receipt-2.ts'

export { exactPathnameOf } from '../support/origin-and-body-primitives.ts'

type LoginWallEntry = Parameters<typeof transcriptEntryToControlExchange>[0] &
  Parameters<typeof foldTranscriptEntryOutcome>[0]

/**
 * L7-Row7 / S1-RK2: a bare-anonymous login wall: an anon path-leaving 3xx ({@link isAnonymousPathLeavingRedirect})
 * whose `Location` the one codec auth-redirect classifier folds to `auth_sink`; any other bounce is no denial.
 */
export function isAnonLoginWall(control: LoginWallEntry, probe: LoginWallEntry): boolean {
  const o = foldTranscriptEntryOutcome(control)
  return (
    o.kind === 'redirect' &&
    o.redirect === 'auth_sink' &&
    isAnonymousPathLeavingRedirect(
      transcriptEntryToControlExchange(control),
      transcriptEntryToControlExchange(probe),
    )
  )
}

/**
 * BL-Final-A P0-2: scan the request body form-aware (JSON, urlencoded form) for a synchronizer
 * token. Multipart parts and a declared form body that does not decode as fields can never prove
 * token absence, so both fail closed.
 */
export function csrfBodyTokenGuard(
  step: ImpactStep,
  mediaType: string | null,
  entry: ReceiptTranscriptEntry | undefined,
): string | null {
  if (mediaType === 'multipart/form-data') {
    return 'multipart/form-data body parts are not decoded by the receipt kernel; anti-CSRF token absence unproven'
  }
  const plane = entry ?? { exchangeId: step.id, step }
  const params = extractRequestParamMap(plane)
  if (params['\u0000unread'] !== undefined)
    return 'request plane not read whole; anti-CSRF token absence unproven'
  if (mediaType === 'application/x-www-form-urlencoded' && params['body:$'] !== undefined) {
    return 'declared form body did not decode as form fields; anti-CSRF token absence unproven'
  }
  // R3-05 3f0799cc76 / ab6856ab42 / 19d70eb1b9: the `&`-only urlencoded read lets one field's value swallow later pairs
  // in every other delimiter grammar servers accept (text/plain CR/LF lines, `;`-delimited pairs, as the query guard
  // reads), so the raw body is also read under each delimiter grammar on its own, each piece classified raw and
  // percent-decoded. Never one union split: it truncates a value that starts with another grammar's delimiter
  // (`_csrf=;t` on a line reads empty). A single-delimiter read yields the same name with a value extending any
  // combined grammar's value, so the readings only add vetoes.
  const fields = Object.entries(params).filter(([k]) => k.startsWith('body:'))
  // @syntactic-regex: form-body pair delimiter grammars (CR/LF text/plain lines, `&` pairs, `;` pairs)
  for (const delimiter of [/\r\n|\r|\n/, /&/, /;/]) {
    for (const piece of (requestBodyOfEntry(plane) ?? '').split(delimiter)) {
      const eq = piece.indexOf('=')
      if (eq < 0) continue
      fields.push([`body:${piece.slice(0, eq)}`, piece.slice(eq + 1)])
      for (const [k, v] of new URLSearchParams(piece).entries()) fields.push([`body:${k}`, v])
    }
  }
  for (const [k, v] of fields) {
    // Dotted JSON paths, array indices, and bracket-nested form keys (`f[_csrf]`, `_csrf[]`). C60-D5C3C36585: every
    // non-numeric segment, like the query guard: a token-named container (`_csrf[value]`, `{"_csrf":{..}}`) vetoes.
    const segs = k
      .slice('body:'.length)
      .split(/[.[\]]+/)
      .filter(s => s.length > 0 && !/^\d+$/.test(s))
    // QA-A51AED10E n4: the host harvester's classifier; any class vetoes (an ordinal `form_token` nonce included).
    for (let i = segs.length - 1; i >= 0; i -= 1) {
      if (classifyAntiForgeryFormField(segs[i]!, v) !== null) {
        return `request carries anti-CSRF body token "${segs[i]!}"`
      }
    }
  }
  return null
}

/** R2-C-9 / R3-C-3: any `[redacted...]` placeholder in a transcript entry's request plane. */
export function entryHasVaultScrubbedRequestPlane(entry: ReceiptTranscriptEntry): boolean {
  if (entry.requestPlaneVaultScrubbed === true) return true
  // C60: the wire text and the folded record are both scanned; a body read neither way never clears the veto.
  const wire = requestBodyOfEntry(entry),
    folded = stepRequestBody({ step: { ...entry.step, requestBody: null } })
  if (wire === null && !entry.carrierText) return true
  return hasVaultScrubbedRequestPlane({
    pathAndQuery: entry.step.pathAndQuery ?? entry.step.route ?? null,
    requestHeaders: entry.step.requestHeaders ?? null,
    rawRequestBody: [wire, folded].filter(t => t !== null).join('\n') || null,
    carrierText: entry.carrierText ?? null,
  })
}

/**
 * Query and JSON/form body fields as a flat key -> value map. C60-S10 (n10/n11): a plane not read whole (repeated key or
 * leaf path, a NUL-led key, unreadable body, walk ceiling) gets two arm-unique keys: >= 2 differences, it never binds.
 */
export function extractRequestParamMap(entry: ReceiptTranscriptEntry): Record<string, string> {
  const { copies, whole } = readRequestParams(entry)
  const out: Record<string, string> = Object.create(null)
  for (const [k, vs] of copies) out[k] = vs.at(-1)!
  if (!whole) out['\u0000unread'] = out['\u0000unread#'] = entry.exchangeId
  return out
}

/** Every copy of every query / body field in wire order; `whole` is false for a plane without one flat reading. */
function readRequestParams(entry: ReceiptTranscriptEntry): {
  readonly copies: ReadonlyMap<string, readonly string[]>
  readonly whole: boolean
} {
  const copies = new Map<string, string[]>()
  let whole = true
  const put = (k: string, v: string): void => {
    const seen = copies.get(k)
    if (seen || k.startsWith('\u0000')) whole = false
    if (seen) seen.push(v)
    else copies.set(k, [v])
  }
  for (const [k, v] of new URLSearchParams(queryPartOf(entry.step.pathAndQuery)).entries())
    put(k, v)
  const raw = requestBodyOfEntry(entry),
    req = raw?.trim() ?? ''
  if (raw === null) whole = false
  else if (req.startsWith('{') || req.startsWith('[')) {
    const wire = parseWireJsonText(req)
    // Numerals keep their wire spelling: a double decode folds two distinct large ids into one value.
    if (wire.kind === 'unique') {
      const body = spelledJsonReading(wire)
      if (!collectSpelledBodyEntries(body, (k, v) => put(`body:${k}`, v))) whole = false
    } else if (wire.kind === 'invalid_or_truncated' && wire.reason !== 'budget_exceeded')
      put('body:$', req)
    else whole = false
  } else if (req.includes('=')) {
    for (const [k, v] of new URLSearchParams(req).entries()) put(`body:${k}`, v)
  } else if (req.length > 0) put('body:$', req)
  return { copies, whole }
}

/** Every scalar leaf of a spelled body by path, up to the registered kernel walk ceilings (`false`: not walked whole). */
function collectSpelledBodyEntries(
  value: unknown,
  put: (path: string, v: string) => void,
  prefix = '',
  depth = 0,
  budget = { nodes: KERNEL_JSON_WALK_MAX_NODES },
): boolean {
  if (typeof value === 'string' || typeof value === 'boolean') {
    const text = typeof value === 'string' ? readSpelledLeaf(value)?.spelling : String(value)
    if (text === undefined) return false
    put(prefix || '$', text)
    return true
  }
  if (value === null || typeof value !== 'object') return true
  if (depth >= KERNEL_JSON_WALK_MAX_DEPTH) return false
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    const path = Array.isArray(value) ? `${prefix}[${k}]` : prefix ? `${prefix}.${k}` : k
    if ((budget.nodes -= 1) < 0 || !collectSpelledBodyEntries(v, put, path, depth + 1, budget))
      return false
  }
  return true
}

export interface TimingArmIdentity {
  readonly method: string
  readonly origin: string
  readonly path: string
  readonly queryShape: string
  readonly bodyShape: string
  readonly persona: string
  readonly capabilitySet: string
  readonly status: number | null
}

export function derivedTimingVulnClassForFamily(family: TimingConstructFamily): string {
  if (family === 'sqli') return 'blind_sqli'
  if (family === 'nosqli') return 'nosqli'
  if (family === 'cmdi') return 'command_injection'
  return 'timing'
}

export function timingClassCompatibleWithFamily(
  vulnClass: string,
  family: TimingConstructFamily,
): boolean {
  const lower = vulnClass.trim().toLowerCase()
  if (family === 'timing' || lower === 'timing') return true
  if (family === 'sqli') return /^(?:blind_sqli|sqli_time|sql_time)$/i.test(lower)
  if (family === 'nosqli') return /^(?:nosqli|nosql_injection)$/i.test(lower)
  if (family === 'cmdi') return /^(?:command_injection|cmdi)$/i.test(lower)
  return false
}

export function derivedExpressionVulnClassForFamily(family: ExpressionConstructFamily): string {
  if (family === 'ssti') return 'ssti'
  if (family === 'cmdi') return 'command_injection'
  if (family === 'sqli') return 'sqli_error'
  return 'injection'
}

function expressionClassCompatibleWithFamily(
  vulnClass: string,
  family: ExpressionConstructFamily,
): boolean {
  const lower = vulnClass.trim().toLowerCase()
  if (
    family === 'expression' ||
    lower === 'injection' ||
    lower === 'injection_input' ||
    lower === 'injection-input'
  )
    return true
  if (family === 'ssti') return /^(?:ssti|template_injection)$/i.test(lower)
  if (family === 'cmdi') return /^(?:command_injection|cmdi)$/i.test(lower)
  if (family === 'sqli') return /^(?:sqli_error|sqli|sql_injection)$/i.test(lower)
  return false
}

function probeCarriesExpressionWithOperands(
  probeReqText: string,
  challenge: HostMintedExpressionChallenge,
): boolean {
  const a = String(challenge.operandA)
  const b = String(challenge.operandB)
  if (!a || !b) return false
  const isSpace = (code: number): boolean =>
    code === 32 || code === 9 || code === 10 || code === 13 || code === 11 || code === 12
  let pos = 0
  while (pos <= probeReqText.length - a.length) {
    const idx = probeReqText.indexOf(a, pos)
    if (idx < 0) return false
    let cursor = idx + a.length
    while (cursor < probeReqText.length && isSpace(probeReqText.charCodeAt(cursor))) cursor += 1
    if (challenge.operator === '+') {
      if (probeReqText[cursor] !== '+') {
        pos = idx + 1
        continue
      }
      cursor += 1
    } else if (probeReqText[cursor] === '*') {
      cursor += 1
    } else if (probeReqText.startsWith('\\*', cursor)) {
      cursor += 2
    } else {
      pos = idx + 1
      continue
    }
    while (cursor < probeReqText.length && isSpace(probeReqText.charCodeAt(cursor))) cursor += 1
    if (probeReqText.startsWith(b, cursor)) return true
    pos = idx + 1
  }
  return false
}

export interface EvaluatedExpressionProbeCheck {
  readonly ok: boolean
  readonly reason: string
  readonly challenge: HostMintedExpressionChallenge | null
}

/** R4-C-2 expression probe verifier. */
export function verifyHostExpressionProbe(i: {
  probeRequest: RequestCarrierInput
  probeBody: string
  probeStatus: number | null
  controlBodies: readonly string[]
  stampedChallenge: HostMintedExpressionChallenge | null | undefined
  expectedChallengeId?: string
  vulnClass?: string
  oracle?: HostMintedOracle
  binding?: Partial<Omit<NonceBinding, 'oracleId'>>
}): EvaluatedExpressionProbeCheck {
  const fail = (reason: string): EvaluatedExpressionProbeCheck => ({
    ok: false,
    reason,
    challenge: null,
  })
  const o = i.oracle ?? defaultHostMintedOracle
  if (!i.stampedChallenge)
    return fail(
      'Probe exchange lacks a host-stamped hostExpressionChallenge (worker-sent probes citing transcript challenges are rejected).',
    )
  const v = o.verifyExpressionChallenge(i.stampedChallenge, i.binding)
  if (!v)
    return fail('Probe exchange hostExpressionChallenge failed HostMintedOracle verification.')
  if (i.expectedChallengeId && v.challengeId !== i.expectedChallengeId)
    return fail(
      `Probe exchange hostExpressionChallenge (${v.challengeId}) does not match claimed challenge (${i.expectedChallengeId}).`,
    )
  if (i.vulnClass && !expressionClassCompatibleWithFamily(i.vulnClass, v.family))
    return fail(
      `Challenge family (${v.family}) is incompatible with vulnerability class (${i.vulnClass}).`,
    )
  if (!is2xxStatus(i.probeStatus))
    return fail(`Probe returned non-2xx status (${i.probeStatus ?? 'null'}).`)
  const c = normalizeRequestCarrier(i.probeRequest)
  if (c.malformedEscape)
    return fail(
      `Probe request carrier contained a malformed escape (${c.malformedReason}); anti-reflection fails closed.`,
    )
  if (!probeCarriesExpressionWithOperands(c.combinedDecoded, v))
    return fail('Decoded probe request does not carry the host-minted expression operands.')
  const m = v.expectedOutput
  if (!i.probeBody.includes(m))
    return fail('Probe response body does not contain the host-computed expected output.')
  if (i.controlBodies.some(cb => cb.includes(m)))
    return fail('Control response body already contains the expected output (control leakage).')
  if (rawExpressionEchoExplainsOutput(i.probeBody, v.expressionSyntax, m))
    return fail('Probe response echoes the raw host-minted expression.')
  if (carrierReflectsExpressionOutput(c, v))
    return fail(
      'Expected output digits appear in the normalized probe request carrier (anti-reflection fail closed).',
    )
  return { ok: true, reason: 'ok', challenge: v }
}

/** The recorded response text: the raw body, else the serialized JSON record (`null` when neither was recorded). */
export const entryResponseText = (e: ReceiptTranscriptEntry): string | null =>
  typeof e.step.body === 'string'
    ? e.step.body
    : e.step.json !== undefined
      ? JSON.stringify(e.step.json)
      : null
/**
 * C60-S10 (n11): the request body, raw wire text first (`stepRequestBody`, BH67), then the carrier. `''` = no body; `null`
 * = unreadable (lossy JSON, an unframed carrier, an empty raw text beside a non-empty folded record): never empty.
 */
export function requestBodyOfEntry(e: ReceiptTranscriptEntry): string | null {
  const body = stepRequestBody(e),
    folded = stepRequestBody({ ...e, step: { ...e.step, requestBody: null } })
  if (body === '' && folded !== '') return null
  if (body !== null || !e.carrierText) return body
  return parseBodyFromCarrierText(e.carrierText, e.step.requestHeaders, entryResponseText(e))
}
