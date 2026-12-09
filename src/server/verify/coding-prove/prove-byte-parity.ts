/**
 * Strict byte-envelope arm parity verifier and open-ended `booleanOperands` mint/arm helper (`layer: verify`).
 *
 * Guarantees that across `(baselineReq, trueReq, falseReq)` — method, URL origin/path, query params outside
 * minted handle spans, non-volatile headers, and every single byte of the request body outside the exact minted
 * operand handle spans are 100% byte-for-byte identical. Fails closed on even a 1-byte discrepancy or a
 * missing/mangled operand handle.
 */
import { randomBytes, randomInt } from 'node:crypto'
import {
  findHandleSpans,
  tryParseJson,
  type BooleanOperandFormat,
  type MintHandleSpan,
} from './prove-sandbox-api.ts'
import { booleanPairCarrierRejection } from './boolean-carrier-guard.ts'
import {
  verifyBooleanArmBaseParity,
  type HostMintedBooleanPair,
} from '../../kernel/support/boolean-pair.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'

export interface ByteParityRequest {
  readonly method: string
  readonly url: string
  readonly headers?: Readonly<Record<string, string>> | undefined
  readonly body?: string | undefined
}

export interface ByteParityHandleSpans {
  readonly trueHandles: readonly string[]
  readonly falseHandles: readonly string[]
  readonly baselineHandles?: readonly string[] | undefined
}

export interface VerifyByteEnvelopeArmParityInput {
  readonly baselineReq: ByteParityRequest
  readonly trueReq: ByteParityRequest
  readonly falseReq: ByteParityRequest
  readonly handleSpans: ByteParityHandleSpans
  readonly targetOrigin?: string | undefined
  readonly onCounter?: ((name: string, delta?: number) => void) | undefined
}

export type ByteEnvelopeParityReasonCode = 'arm_envelope_mismatch' | 'missing_minted_operand_handle'

export type ByteEnvelopeParityResult =
  | { readonly ok: true }
  | {
      readonly ok: false
      readonly reasonCode: ByteEnvelopeParityReasonCode
      readonly detail: string
    }

export interface BooleanOperandsMintRecord {
  readonly challengeId: string
  readonly aHandle: string
  readonly bEqualHandle: string
  readonly bUnequalHandle: string
  readonly format: BooleanOperandFormat
  readonly aValue: string
  readonly bEqualValue: string
  readonly bUnequalValue: string
}

interface MaskedPart {
  readonly masked: string
  readonly spans: readonly MintHandleSpan[]
}

interface MaskedArm {
  readonly url: URL
  readonly rawBody: string
  readonly search: MaskedPart
  readonly headers: ReadonlyArray<readonly [string, MaskedPart]>
  readonly body: MaskedPart
  readonly seen: ReadonlySet<string>
}

const VOLATILE_HEADERS: ReadonlySet<string> = new Set([
  'content-length',
  'date',
  'connection',
  'keep-alive',
  'transfer-encoding',
  'host',
])
const ALNUM_LEAD = 'abcdefghijklmnopqrstuvwxyz'
const ALNUM_BODY = 'abcdefghijklmnopqrstuvwxyz0123456789'

const fail = (
  reasonCode: ByteEnvelopeParityReasonCode,
  detail: string,
): ByteEnvelopeParityResult => ({ ok: false, reasonCode, detail })

const utf8Equal = (a: string, b: string): boolean =>
  Buffer.compare(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8')) === 0

function parseUrl(raw: string, base: string): URL | null {
  try {
    return new URL(raw, base)
  } catch {
    return null
  }
}

function normalizeHeaders(
  headers: Readonly<Record<string, string>> | undefined,
): Array<readonly [string, string]> {
  const map = new Map<string, string>()
  for (const [k, v] of Object.entries(headers ?? {})) {
    const lower = k.trim().toLowerCase()
    if (!VOLATILE_HEADERS.has(lower)) map.set(lower, String(v))
  }
  return [...map.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
}

function maskSpans(text: string, handles: readonly string[], seen: Set<string>): MaskedPart {
  const indexByHandle = new Map(handles.map((h, i) => [h, i] as const))
  const spans = findHandleSpans(text, new Set(handles))
  if (spans.length === 0) return { masked: text, spans }
  let out = ''
  let cursor = 0
  for (const s of spans) {
    seen.add(s.handle)
    out += text.slice(cursor, s.start)
    out += `\u0000KOVO_SLOT_${indexByHandle.get(s.handle)!}\u0000`
    cursor = s.end
  }
  return { masked: out + text.slice(cursor), spans }
}

function maskArm(req: ByteParityRequest, url: URL, handles: readonly string[]): MaskedArm {
  const seen = new Set<string>()
  const rawBody = req.body ?? ''
  return {
    url,
    rawBody,
    search: maskSpans(url.search, handles, seen),
    headers: normalizeHeaders(req.headers).map(
      ([k, v]) => [k, maskSpans(v, handles, seen)] as const,
    ),
    body: maskSpans(rawBody, handles, seen),
    seen,
  }
}

function checkRequiredHandles(
  armLabel: string,
  handles: readonly string[],
  seen: ReadonlySet<string>,
): ByteEnvelopeParityResult | null {
  for (const h of handles) {
    if (!seen.has(h)) {
      return fail(
        'missing_minted_operand_handle',
        `${armLabel} is missing required minted operand handle ${h}.`,
      )
    }
  }
  return null
}

function compareMaskedArms(
  left: MaskedArm,
  right: MaskedArm,
  label: string,
): ByteEnvelopeParityResult | null {
  if (!utf8Equal(left.search.masked, right.search.masked)) {
    return fail('arm_envelope_mismatch', `${label}: query string differs outside handle spans.`)
  }
  if (left.headers.length !== right.headers.length) {
    return fail('arm_envelope_mismatch', `${label}: non-volatile header set differs.`)
  }
  for (let i = 0; i < left.headers.length; i += 1) {
    const [[lk, lv], [rk, rv]] = [left.headers[i]!, right.headers[i]!]
    if (lk !== rk || !utf8Equal(lv.masked, rv.masked)) {
      return fail('arm_envelope_mismatch', `${label}: header "${lk}" differs outside handle spans.`)
    }
  }
  if (!utf8Equal(left.body.masked, right.body.masked)) {
    return fail('arm_envelope_mismatch', `${label}: request body differs outside handle spans.`)
  }
  return null
}

function jsonStringSpans(raw: string): Array<{ readonly start: number; readonly end: number }> {
  const spans: Array<{ readonly start: number; readonly end: number }> = []
  let i = 0
  while (i < raw.length) {
    if (raw[i] === '"') {
      const start = i
      i += 1
      while (i < raw.length) {
        if (raw[i] === '\\') i += 2
        else if (raw[i] === '"') {
          i += 1
          spans.push({ start, end: i })
          break
        } else i += 1
      }
    } else i += 1
  }
  return spans
}

function scanJsonScalarEnd(raw: string, pos: number): number {
  if (pos >= raw.length) return -1
  if (raw[pos] === '"') {
    let i = pos + 1
    while (i < raw.length) {
      if (raw[i] === '\\') i += 2
      else if (raw[i] === '"') return i + 1
      else i += 1
    }
    return -1
  }
  let i = pos
  while (i < raw.length && !' \t\r\n,}]'.includes(raw[i]!)) i += 1
  if (i <= pos) return -1
  try {
    const parsed: unknown = JSON.parse(raw.slice(pos, i))
    return parsed === null || typeof parsed !== 'object' ? i : -1
  } catch {
    return -1
  }
}

function jsonBaselineMatches(
  baseBody: string,
  trueBody: string,
  handleSpans: readonly MintHandleSpan[],
): boolean {
  if (tryParseJson(baseBody) === undefined || tryParseJson(trueBody) === undefined) return false
  const carriers = jsonStringSpans(trueBody).filter(s =>
    handleSpans.some(h => h.start >= s.start && h.end <= s.end),
  )
  if (
    carriers.length === 0 ||
    !handleSpans.every(h => carriers.some(c => h.start >= c.start && h.end <= c.end))
  ) {
    return false
  }
  let [truePos, basePos] = [0, 0]
  for (const c of carriers) {
    const prefix = trueBody.slice(truePos, c.start)
    if (!baseBody.startsWith(prefix, basePos)) return false
    basePos += prefix.length
    const baseEnd = scanJsonScalarEnd(baseBody, basePos)
    if (baseEnd < 0) return false
    basePos = baseEnd
    truePos = c.end
  }
  return utf8Equal(baseBody.slice(basePos), trueBody.slice(truePos))
}

function kvBaselineMatches(
  baseRaw: string,
  trueRaw: string,
  handles: ReadonlySet<string>,
): boolean {
  const [baseParts, trueParts] = [
    baseRaw.length > 0 ? baseRaw.split('&') : [],
    trueRaw.length > 0 ? trueRaw.split('&') : [],
  ]
  if (baseParts.length !== trueParts.length) return false
  for (let i = 0; i < trueParts.length; i += 1) {
    const [bPart, tPart] = [baseParts[i]!, trueParts[i]!]
    if (findHandleSpans(tPart, handles).length === 0) {
      if (!utf8Equal(bPart, tPart)) return false
    } else {
      const [bEq, tEq] = [bPart.indexOf('='), tPart.indexOf('=')]
      if (bEq < 0 || tEq < 0 || !utf8Equal(bPart.slice(0, bEq + 1), tPart.slice(0, tEq + 1))) {
        return false
      }
    }
  }
  return true
}

function rawBaselineMatches(
  baseBody: string,
  trueBody: string,
  handleSpans: readonly MintHandleSpan[],
  handles: ReadonlySet<string>,
): boolean {
  if (baseBody.length === 0) return false
  if (tryParseJson(trueBody) !== undefined)
    return jsonBaselineMatches(baseBody, trueBody, handleSpans)
  if (trueBody.includes('=') && !trueBody.includes('\n')) {
    return kvBaselineMatches(baseBody, trueBody, handles)
  }
  let prefix = 0
  const maxPrefix = Math.min(baseBody.length, trueBody.length)
  while (prefix < maxPrefix && baseBody.charCodeAt(prefix) === trueBody.charCodeAt(prefix))
    prefix += 1
  let suffix = 0
  const maxSuffix = Math.min(baseBody.length - prefix, trueBody.length - prefix)
  while (
    suffix < maxSuffix &&
    baseBody.charCodeAt(baseBody.length - 1 - suffix) ===
      trueBody.charCodeAt(trueBody.length - 1 - suffix)
  ) {
    suffix += 1
  }
  const trueDiffEnd = trueBody.length - suffix
  return handleSpans.every(h => h.start >= prefix && h.end <= trueDiffEnd)
}

function compareLiteralBaseline(
  baselineReq: ByteParityRequest,
  baseUrl: URL,
  trueArm: MaskedArm,
  trueHandles: readonly string[],
): ByteEnvelopeParityResult | null {
  const baseHdrs = normalizeHeaders(baselineReq.headers)
  if (baseHdrs.length !== trueArm.headers.length) {
    return fail(
      'arm_envelope_mismatch',
      'Baseline non-volatile header set differs from probe arms.',
    )
  }
  for (let i = 0; i < baseHdrs.length; i += 1) {
    const [[bk, bv], [tk, tv]] = [baseHdrs[i]!, trueArm.headers[i]!]
    if (bk !== tk)
      return fail('arm_envelope_mismatch', `Baseline header "${bk}" differs from probe arms.`)
    if (tv.spans.length === 0 && !utf8Equal(bv, tv.masked)) {
      return fail('arm_envelope_mismatch', `Baseline header "${bk}" value differs from probe arms.`)
    }
  }
  const handleSet = new Set(trueHandles)
  if (trueArm.search.spans.length === 0) {
    if (!utf8Equal(baseUrl.search, trueArm.url.search)) {
      return fail('arm_envelope_mismatch', 'Baseline query string differs from probe arms.')
    }
  } else if (!kvBaselineMatches(baseUrl.search.slice(1), trueArm.url.search.slice(1), handleSet)) {
    return fail(
      'arm_envelope_mismatch',
      'Baseline query parameters differ outside operand carrier slot.',
    )
  }
  const baseBody = baselineReq.body ?? ''
  if (trueArm.body.spans.length === 0) {
    if (!utf8Equal(baseBody, trueArm.rawBody)) {
      return fail('arm_envelope_mismatch', 'Baseline request body differs from probe arms.')
    }
  } else if (!rawBaselineMatches(baseBody, trueArm.rawBody, trueArm.body.spans, handleSet)) {
    return fail(
      'arm_envelope_mismatch',
      'Baseline request body differs outside operand carrier slot.',
    )
  }
  return null
}

/**
 * Verify strict byte-envelope parity across `(baselineReq, trueReq, falseReq)`.
 * Emits `coding_prove.byte_envelope_parity_checked` on every call.
 */
export function verifyByteEnvelopeArmParity(
  input: VerifyByteEnvelopeArmParityInput,
): ByteEnvelopeParityResult {
  input.onCounter?.('coding_prove.byte_envelope_parity_checked')
  const { baselineReq, trueReq, falseReq, handleSpans } = input
  const { trueHandles, falseHandles, baselineHandles } = handleSpans
  if (
    trueHandles.length === 0 ||
    trueHandles.length !== falseHandles.length ||
    trueHandles.some(h => h.length === 0) ||
    falseHandles.some(h => h.length === 0)
  ) {
    return fail(
      'missing_minted_operand_handle',
      'True and false arms require paired minted operand handles.',
    )
  }

  const [bm, tm, fm] = [baselineReq, trueReq, falseReq].map(r => r.method.trim().toUpperCase())
  if (bm !== tm || tm !== fm) {
    return fail('arm_envelope_mismatch', `HTTP method mismatch across arms (${bm}/${tm}/${fm}).`)
  }
  const originBase = input.targetOrigin ?? 'http://parity.invalid'
  const [baseUrl, trueUrl, falseUrl] = [baselineReq, trueReq, falseReq].map(r =>
    parseUrl(r.url, originBase),
  )
  if (!baseUrl || !trueUrl || !falseUrl) {
    return fail('arm_envelope_mismatch', 'Malformed request URL on one or more arms.')
  }
  if (
    baseUrl.origin !== trueUrl.origin ||
    trueUrl.origin !== falseUrl.origin ||
    !utf8Equal(baseUrl.pathname, trueUrl.pathname) ||
    !utf8Equal(trueUrl.pathname, falseUrl.pathname) ||
    !utf8Equal(baseUrl.hash, trueUrl.hash) ||
    !utf8Equal(trueUrl.hash, falseUrl.hash)
  ) {
    return fail('arm_envelope_mismatch', 'URL origin, pathname, or hash differs across arms.')
  }

  const [trueArm, falseArm] = [
    maskArm(trueReq, trueUrl, trueHandles),
    maskArm(falseReq, falseUrl, falseHandles),
  ]
  const missing =
    checkRequiredHandles('True arm', trueHandles, trueArm.seen) ??
    checkRequiredHandles('False arm', falseHandles, falseArm.seen)
  if (missing) return missing

  const armDiff = compareMaskedArms(trueArm, falseArm, 'True/false arm envelope mismatch')
  if (armDiff) return armDiff

  if (baselineHandles && baselineHandles.length > 0) {
    if (baselineHandles.length !== trueHandles.length) {
      return fail(
        'missing_minted_operand_handle',
        'Baseline handle count does not match arm handle count.',
      )
    }
    const baseArm = maskArm(baselineReq, baseUrl, baselineHandles)
    return (
      checkRequiredHandles('Baseline arm', baselineHandles, baseArm.seen) ??
      compareMaskedArms(baseArm, trueArm, 'Baseline/true arm envelope mismatch') ?? { ok: true }
    )
  }
  return compareLiteralBaseline(baselineReq, baseUrl, trueArm, trueHandles) ?? { ok: true }
}

/** Project one recorded round exchange to its raw pre-substitution parity view. */
function byteParityRequestOf(ex: RecordedProveExchange): ByteParityRequest {
  return {
    method: ex.method,
    url: ex.rawRequestUrl,
    headers: ex.rawRequestHeaders,
    body: ex.rawRequestBody,
  }
}

/** Replace each `(from, to)` handle pair verbatim in `text`. */
export function swapHandleMap(
  text: string | undefined,
  pairs: readonly (readonly [string, string])[],
): string | undefined {
  if (text === undefined) return undefined
  return pairs.reduce((out, [from, to]) => out.split(from).join(to), text)
}

function randomOperandValue(format: BooleanOperandFormat): string {
  if (format === 'numeric') return String(randomInt(100_000, 999_999))
  const bytes = randomBytes(8)
  let out = ALNUM_LEAD[bytes[0]! % ALNUM_LEAD.length]!
  for (let i = 1; i < bytes.length; i += 1) out += ALNUM_BODY[bytes[i]! % ALNUM_BODY.length]!
  return out
}

/** Mint fresh cryptographic `{ a, bEqual, bUnequal }` operand handles (distinct from `usedPlaintexts`). */
export function mintBooleanOperands(
  usedPlaintexts: Set<string>,
  format: BooleanOperandFormat,
  mintHandle: () => string,
): BooleanOperandsMintRecord {
  const nextFresh = (exclude?: string): string => {
    for (let i = 0; i < 64; i += 1) {
      const candidate = randomOperandValue(format)
      if (candidate !== exclude && !usedPlaintexts.has(candidate)) {
        usedPlaintexts.add(candidate)
        return candidate
      }
    }
    const fallback =
      format === 'numeric'
        ? String(randomInt(1_000_000, 9_999_999))
        : `k${randomBytes(4).toString('hex')}`
    usedPlaintexts.add(fallback)
    return fallback
  }
  const aValue = nextFresh()
  const bUnequalValue = nextFresh(aValue)
  return {
    challengeId: `bo_${randomBytes(4).toString('hex')}`,
    aHandle: mintHandle(),
    bEqualHandle: mintHandle(),
    bUnequalHandle: mintHandle(),
    format,
    aValue,
    bEqualValue: aValue,
    bUnequalValue,
  }
}

interface MatchedBooleanOperandsRow {
  readonly rec: BooleanOperandsMintRecord
  readonly baselineEx: RecordedProveExchange
  readonly trueEx: RecordedProveExchange
  readonly falseEx: RecordedProveExchange
}

type ResolveBooleanOperandsResult =
  | {
      readonly ok: true
      readonly first: MatchedBooleanOperandsRow
      readonly second?: MatchedBooleanOperandsRow | undefined
      readonly inUrlOrBody: boolean
    }
  | {
      readonly ok: false
      readonly failedStage: string
      readonly reasonCode: string
      readonly hint: string
      readonly path?: string | undefined
    }

/** Match minted `booleanOperands` records to round exchanges and enforce `verifyByteEnvelopeArmParity`. */
function resolveBooleanOperandArms(
  records: readonly BooleanOperandsMintRecord[],
  exchanges: readonly RecordedProveExchange[],
  targetOrigin: string,
  onCounter?: (name: string, delta?: number) => void,
): ResolveBooleanOperandsResult {
  const rows = records.map(rec => {
    const trueEx =
      exchanges.find(
        e =>
          e.usedHandles.includes(rec.bEqualHandle) && !e.usedHandles.includes(rec.bUnequalHandle),
      ) ?? exchanges.find(e => e.roleTag === 'trueArm' || e.roleTag === 'true')
    const falseEx =
      exchanges.find(
        e =>
          e.usedHandles.includes(rec.bUnequalHandle) && !e.usedHandles.includes(rec.bEqualHandle),
      ) ?? exchanges.find(e => e.roleTag === 'falseArm' || e.roleTag === 'false')
    const baselineEx =
      exchanges.find(e => e.roleTag === 'baseline' && (!trueEx || e.path === trueEx.path)) ??
      exchanges.find(
        e =>
          e !== trueEx &&
          e !== falseEx &&
          (!trueEx || e.path === trueEx.path) &&
          !e.usedHandles.includes(rec.bEqualHandle) &&
          !e.usedHandles.includes(rec.bUnequalHandle),
      )
    return { rec, baselineEx, trueEx, falseEx }
  })

  const first = rows.find(r => r.trueEx && r.falseEx) ?? rows[0]!
  if (!first.trueEx || !first.falseEx) {
    onCounter?.('coding_prove.byte_envelope_parity_checked')
    return {
      ok: false,
      failedStage: 'missing_minted_operand_handle',
      reasonCode: 'missing_minted_operand_handle',
      hint: 'Send trueArm carrying ops.a and ops.bEqual, and falseArm carrying ops.a and ops.bUnequal.',
    }
  }
  if (!first.baselineEx) {
    return {
      ok: false,
      path: first.trueEx.path,
      failedStage: 'missing_baseline_exchange',
      reasonCode: 'missing_baseline_exchange',
      hint: 'Send the clean baseline request (role: "baseline") before sending trueArm and falseArm.',
    }
  }

  const checkRow = (
    base: RecordedProveExchange,
    tEx: RecordedProveExchange,
    fEx: RecordedProveExchange,
    rec: BooleanOperandsMintRecord,
  ) =>
    verifyByteEnvelopeArmParity({
      baselineReq: byteParityRequestOf(base),
      trueReq: byteParityRequestOf(tEx),
      falseReq: byteParityRequestOf(fEx),
      handleSpans: {
        trueHandles: [rec.aHandle, rec.bEqualHandle],
        falseHandles: [rec.aHandle, rec.bUnequalHandle],
      },
      targetOrigin,
      onCounter,
    })

  const p1 = checkRow(first.baselineEx, first.trueEx, first.falseEx, first.rec)
  if (!p1.ok) {
    return {
      ok: false,
      path: first.trueEx.path,
      failedStage: p1.reasonCode,
      reasonCode: p1.reasonCode,
      hint: p1.detail,
    }
  }

  const second = rows.find(r => r !== first && r.trueEx && r.falseEx)
  let matchedSecond: MatchedBooleanOperandsRow | undefined
  if (second?.trueEx && second.falseEx) {
    const base2 = second.baselineEx ?? first.baselineEx
    const p2 = checkRow(base2, second.trueEx, second.falseEx, second.rec)
    if (!p2.ok) {
      return {
        ok: false,
        path: second.trueEx.path,
        failedStage: p2.reasonCode,
        reasonCode: p2.reasonCode,
        hint: p2.detail,
      }
    }
    matchedSecond = {
      rec: second.rec,
      baselineEx: base2,
      trueEx: second.trueEx,
      falseEx: second.falseEx,
    }
  }

  const inUrlOrBody = [first.rec.aHandle, first.rec.bEqualHandle].some(
    h =>
      first.trueEx!.rawRequestUrl.includes(h) ||
      (first.trueEx!.rawRequestBody?.includes(h) ?? false),
  )
  return {
    ok: true,
    first: {
      rec: first.rec,
      baselineEx: first.baselineEx,
      trueEx: first.trueEx,
      falseEx: first.falseEx,
    },
    ...(matchedSecond ? { second: matchedSecond } : {}),
    inUrlOrBody,
  }
}

interface BooleanPairRecordView {
  readonly baseHandle: string
  readonly trueHandle: string
  readonly falseHandle: string
  readonly pair: HostMintedBooleanPair
}

type ResolveBooleanPairResult =
  | {
      readonly ok: true
      readonly baselineEx: RecordedProveExchange
      readonly trueEx: RecordedProveExchange
      readonly falseEx: RecordedProveExchange
    }
  | {
      readonly ok: false
      readonly failedStage: string
      readonly reasonCode: string
      readonly hint: string
      readonly path?: string | undefined
    }

/** Validate minted `booleanPair` arms (DSL-slot guard, base parity, and byte-envelope parity). */
function resolveBooleanPairArms(
  records: readonly BooleanPairRecordView[],
  exchanges: readonly RecordedProveExchange[],
  targetOrigin: string,
  onCounter?: (name: string, delta?: number) => void,
): ResolveBooleanPairResult {
  const usedPairs = records
    .map(bp => ({
      bp,
      baseEx: exchanges.find(e => e.usedHandles.includes(bp.baseHandle)),
      trueEx: exchanges.find(e => e.usedHandles.includes(bp.trueHandle)),
      falseEx: exchanges.find(e => e.usedHandles.includes(bp.falseHandle)),
    }))
    .filter(
      (
        row,
      ): row is {
        bp: BooleanPairRecordView
        baseEx: RecordedProveExchange | undefined
        trueEx: RecordedProveExchange
        falseEx: RecordedProveExchange
      } => row.trueEx !== undefined && row.falseEx !== undefined,
    )
  if (usedPairs.length === 0) {
    return {
      ok: false,
      failedStage: 'missing_host_boolean_pair',
      reasonCode: 'missing_host_boolean_pair',
      hint: 'Mint a boolean predicate pair via kovo.mint("booleanPair", { baseValue, style }) or kovo.mint("booleanOperands") and send base, trueArm, and falseArm.',
    }
  }
  for (const { bp, baseEx, trueEx } of usedPairs) {
    const dslSlot =
      (baseEx &&
        booleanPairCarrierRejection(baseEx, bp.baseHandle, bp.pair.baseValue, bp.pair.style)) ||
      booleanPairCarrierRejection(trueEx, bp.trueHandle, bp.pair.baseValue, bp.pair.style)
    if (dslSlot) {
      return {
        ok: false,
        path: trueEx.path,
        failedStage: dslSlot,
        reasonCode: dslSlot,
        hint:
          'The request arg carrying the boolean pair is a query-DSL expression the endpoint evaluates by design; ' +
          'send pair.base / trueArm / falseArm as the WHOLE value of a data-literal slot, never inside a filter clause.',
      }
    }
  }
  const first = usedPairs[0]!
  const baselineEx =
    first.baseEx ?? exchanges.find(e => e.roleTag === 'baseline' && e.path === first.trueEx.path)
  if (!baselineEx) {
    return {
      ok: false,
      path: first.trueEx.path,
      failedStage: 'missing_baseline_exchange',
      reasonCode: 'missing_baseline_exchange',
      hint: 'Send the baseline request carrying pair.base before sending pair.trueArm and pair.falseArm.',
    }
  }
  for (const row of usedPairs) {
    const parity = verifyBooleanArmBaseParity({
      controlValue: row.bp.pair.trueValue,
      variantValue: row.bp.pair.falseValue,
      baselineValue: row.bp.pair.baseValue,
      hostPair: row.bp.pair,
    })
    if (!parity.ok) {
      return {
        ok: false,
        path: row.trueEx.path,
        failedStage: 'boolean_arm_parity_failed',
        reasonCode: 'boolean_arm_parity_failed',
        hint: `Host boolean arm parity check failed: ${parity.reason}`,
      }
    }
  }
  const byteParity = verifyByteEnvelopeArmParity({
    baselineReq: byteParityRequestOf(baselineEx),
    trueReq: byteParityRequestOf(first.trueEx),
    falseReq: byteParityRequestOf(first.falseEx),
    handleSpans: {
      ...(first.baseEx ? { baselineHandles: [first.bp.baseHandle] } : {}),
      trueHandles: [first.bp.trueHandle],
      falseHandles: [first.bp.falseHandle],
    },
    targetOrigin,
    onCounter,
  })
  if (!byteParity.ok) {
    return {
      ok: false,
      path: first.trueEx.path,
      failedStage: byteParity.reasonCode,
      reasonCode: byteParity.reasonCode,
      hint: byteParity.detail,
    }
  }
  return { ok: true, baselineEx, trueEx: first.trueEx, falseEx: first.falseEx }
}

export type ResolveQueryDiffArmsResult =
  | {
      readonly ok: true
      readonly baselineEx: RecordedProveExchange
      readonly trueEx: RecordedProveExchange
      readonly falseEx: RecordedProveExchange
      readonly pair2TrueEx?: RecordedProveExchange | undefined
      readonly pair2FalseEx?: RecordedProveExchange | undefined
      readonly freshOperandReplay?: BooleanOperandsMintRecord | undefined
    }
  | {
      readonly ok: false
      readonly failedStage: string
      readonly reasonCode: string
      readonly hint: string
      readonly path?: string | undefined
    }

/** Single entry for `CodingProveHost.settleQueryDifferential`: routes `booleanPair` or `booleanOperands` through byte parity. */
export function resolveQueryDifferentialArms(
  booleanPairs: readonly BooleanPairRecordView[],
  booleanOperands: readonly BooleanOperandsMintRecord[],
  exchanges: readonly RecordedProveExchange[],
  targetOrigin: string,
  onCounter?: (name: string, delta?: number) => void,
): ResolveQueryDiffArmsResult {
  const hasUsedPair = booleanPairs.some(
    bp =>
      exchanges.some(e => e.usedHandles.includes(bp.trueHandle)) &&
      exchanges.some(e => e.usedHandles.includes(bp.falseHandle)),
  )
  if (!hasUsedPair && booleanOperands.length > 0) {
    const resolved = resolveBooleanOperandArms(booleanOperands, exchanges, targetOrigin, onCounter)
    if (!resolved.ok) return resolved
    return {
      ok: true,
      baselineEx: resolved.first.baselineEx,
      trueEx: resolved.first.trueEx,
      falseEx: resolved.first.falseEx,
      ...(resolved.second
        ? { pair2TrueEx: resolved.second.trueEx, pair2FalseEx: resolved.second.falseEx }
        : resolved.inUrlOrBody
          ? { freshOperandReplay: resolved.first.rec }
          : {}),
    }
  }
  return resolveBooleanPairArms(booleanPairs, exchanges, targetOrigin, onCounter)
}
