/**
 * Strict byte-envelope arm parity verifier and open-ended `booleanOperands` mint/arm helper (`layer: verify`).
 *
 * Guarantees that across `(baselineReq, trueReq, falseReq)` — method, URL origin, path and query params outside
 * minted handle spans, non-volatile headers, and every single byte of the request body outside the exact minted
 * operand handle spans are 100% byte-for-byte identical. Fails closed on even a 1-byte discrepancy or a
 * missing/mangled operand handle.
 */
import { randomBytes, randomInt } from 'node:crypto'
import { findHandleSpans, tryParseJson, type MintHandleSpan } from './prove-sandbox-api.ts'
import type { BooleanOperandFormat } from './prove-boolean-operands-opts.ts'
import { booleanPairCarrierRejection } from './boolean-carrier-guard.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import {
  verifyBooleanArmBaseParity,
  type HostMintedBooleanPair,
} from '../../kernel/support/boolean-pair.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'

export interface ByteParityRequest {
  /** Attested sender persona: every arm of one differential MUST share it (`arm_actor_mismatch`). */
  readonly actorPersona: string
  /** Host credential fingerprint the arm was sent with (`null` = unauthenticated); must match across arms. */
  readonly credentialFingerprint: string | null
  readonly method: string
  readonly url: string
  readonly headers?: NonNullable<HeaderBag> | undefined
  readonly body?: string | undefined
}

/** One minted operand handle plus the symbolic record slot it came from (`ops.bEqual`, `pair.trueArm`). */
export interface ByteParityHandleSlot {
  readonly slot: string
  readonly handle: string
}

export interface ByteParityHandleSpans {
  readonly trueHandles: readonly ByteParityHandleSlot[]
  readonly falseHandles: readonly ByteParityHandleSlot[]
  readonly baselineHandles?: readonly ByteParityHandleSlot[] | undefined
}

export interface VerifyByteEnvelopeArmParityInput {
  readonly baselineReq: ByteParityRequest
  readonly trueReq: ByteParityRequest
  readonly falseReq: ByteParityRequest
  readonly handleSpans: ByteParityHandleSpans
  readonly targetOrigin?: string | undefined
  readonly onCounter?: ((name: string, delta?: number) => void) | undefined
}

export type ByteEnvelopeParityReasonCode =
  | 'arm_envelope_mismatch'
  | 'missing_minted_operand_handle'
  | 'arm_actor_mismatch'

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
  /** Host-attested entropy of the two fresh words (the `query_differential` round canary, QA-C60-D6BF58B14D). */
  readonly entropyBits: number
}

interface MaskedPart {
  readonly masked: string
  readonly spans: readonly MintHandleSpan[]
}

interface MaskedArm {
  readonly url: URL
  readonly rawBody: string
  readonly path: MaskedPart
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
): Extract<ByteEnvelopeParityResult, { ok: false }> => ({ ok: false, reasonCode, detail })

const utf8Equal = (a: string, b: string): boolean =>
  Buffer.compare(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8')) === 0

function parseUrl(raw: string, base: string): URL | null {
  try {
    return new URL(raw, base)
  } catch {
    return null
  }
}

function normalizeHeaders(headers: HeaderBag): Array<readonly [string, string]> {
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
    path: maskSpans(url.pathname, handles, seen),
    search: maskSpans(url.search, handles, seen),
    headers: normalizeHeaders(req.headers).map(
      ([k, v]) => [k, maskSpans(v, handles, seen)] as const,
    ),
    body: maskSpans(rawBody, handles, seen),
    seen,
  }
}

const handlesOf = (slots: readonly ByteParityHandleSlot[]): string[] => slots.map(s => s.handle)
const slotsLine = (slots: readonly ByteParityHandleSlot[]): string =>
  slots.length === 1 ? slots[0]!.slot : `BOTH ${slots.map(s => s.slot).join(' and ')}`

/**
 * First required slot the arm never carried, named by its symbolic record slot (never the opaque handle token)
 * plus the paired per-arm invariant, so the script author knows exactly which handle to add.
 */
function checkRequiredHandles(
  armLabel: string,
  slots: readonly ByteParityHandleSlot[],
  seen: ReadonlySet<string>,
  spans: ByteParityHandleSpans,
): ByteEnvelopeParityResult | null {
  const absent = slots.find(s => !seen.has(s.handle))
  if (!absent) return null
  return fail(
    'missing_minted_operand_handle',
    `${armLabel} is missing required minted operand ${absent.slot}. Each arm must carry every handle of ` +
      `its slot set: true arm requires ${slotsLine(spans.trueHandles)}; false arm requires ` +
      `${slotsLine(spans.falseHandles)}.`,
  )
}

function compareMaskedArms(
  left: MaskedArm,
  right: MaskedArm,
  label: string,
): ByteEnvelopeParityResult | null {
  if (!utf8Equal(left.path.masked, right.path.masked)) {
    return fail('arm_envelope_mismatch', `${label}: URL pathname differs outside handle spans.`)
  }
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

/** Every string literal of a JSON text (quotes included), in order. */
export function jsonStringSpans(
  raw: string,
): Array<{ readonly start: number; readonly end: number }> {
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

/** Same segment count, and only a segment of `truePath` that carries a handle may differ from the literal baseline's. */
function pathBaselineMatches(
  basePath: string,
  truePath: string,
  handles: ReadonlySet<string>,
): boolean {
  const [base, arm] = [basePath.split('/'), truePath.split('/')]
  return (
    base.length === arm.length &&
    arm.every((seg, i) => findHandleSpans(seg, handles).length > 0 || utf8Equal(base[i]!, seg))
  )
}

/** Whether `baseline` was sent to the true arm's own path outside the segments that carry `handles`. */
export function sharesArmPath(
  baseline: RecordedProveExchange,
  trueEx: RecordedProveExchange,
  handles: readonly string[],
): boolean {
  const [base, arm] = [baseline, trueEx].map(e => parseUrl(e.rawRequestUrl, e.origin))
  return !!base && !!arm && pathBaselineMatches(base.pathname, arm.pathname, new Set(handles))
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
  if (!pathBaselineMatches(baseUrl.pathname, trueArm.url.pathname, handleSet)) {
    return fail(
      'arm_envelope_mismatch',
      'Baseline URL pathname differs outside operand carrier segment.',
    )
  }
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
 * Same-actor invariant of one differential: every arm (baseline, true, false, and any replayed second pair) was sent
 * by the identical attested persona AND credential fingerprint. A persona switch between arms would turn an
 * authorization difference into a fake boolean differential, so it fails closed before any kernel dispatch.
 */
export function armActorParityFailure(
  arms: readonly Pick<ByteParityRequest, 'actorPersona' | 'credentialFingerprint'>[],
): Extract<ByteEnvelopeParityResult, { ok: false }> | null {
  const [head, ...rest] = arms
  if (!head) return null
  const off = rest.some(
    a =>
      a.actorPersona !== head.actorPersona ||
      a.credentialFingerprint !== head.credentialFingerprint,
  )
  return off
    ? fail(
        'arm_actor_mismatch',
        'Baseline, true and false arms must be sent by the same persona with the same credential.',
      )
    : null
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
  const actorMismatch = armActorParityFailure([baselineReq, trueReq, falseReq])
  if (actorMismatch) return actorMismatch
  const { trueHandles, falseHandles, baselineHandles } = handleSpans
  if (
    trueHandles.length === 0 ||
    trueHandles.length !== falseHandles.length ||
    trueHandles.some(h => h.handle.length === 0) ||
    falseHandles.some(h => h.handle.length === 0)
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
    !utf8Equal(baseUrl.hash, trueUrl.hash) ||
    !utf8Equal(trueUrl.hash, falseUrl.hash)
  ) {
    return fail('arm_envelope_mismatch', 'URL origin or hash differs across arms.')
  }

  const [trueArm, falseArm] = [
    maskArm(trueReq, trueUrl, handlesOf(trueHandles)),
    maskArm(falseReq, falseUrl, handlesOf(falseHandles)),
  ]
  const missing =
    checkRequiredHandles('True arm', trueHandles, trueArm.seen, handleSpans) ??
    checkRequiredHandles('False arm', falseHandles, falseArm.seen, handleSpans)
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
    const baseArm = maskArm(baselineReq, baseUrl, handlesOf(baselineHandles))
    return (
      checkRequiredHandles('Baseline arm', baselineHandles, baseArm.seen, handleSpans) ??
      compareMaskedArms(baseArm, trueArm, 'Baseline/true arm envelope mismatch') ?? { ok: true }
    )
  }
  return (
    compareLiteralBaseline(baselineReq, baseUrl, trueArm, handlesOf(trueHandles)) ?? { ok: true }
  )
}

/** Project one recorded round exchange to its raw pre-substitution parity view (with its attested actor). */
export function byteParityRequestOf(ex: RecordedProveExchange): ByteParityRequest {
  return {
    actorPersona: ex.actorPersona,
    credentialFingerprint: ex.credentialFingerprint,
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

/** A fresh operand word and the entropy (bits) of the draw that produced it. */
interface FreshWord {
  readonly value: string
  readonly bits: number
}

/**
 * `shape`: an earlier operand whose letter / digit layout this one copies (pattern-symmetric `x.y` / `y.x` arms).
 * Bits count a uniform draw per position (a byte mod 10 / 26 / 36 loses under 0.01 bits a char; the sum is floored).
 */
function randomOperandValue(format: BooleanOperandFormat, shape?: string): FreshWord {
  if (format === 'numeric')
    return { value: String(randomInt(100_000, 999_999)), bits: Math.log2(899_999) }
  const bytes = randomBytes(8)
  let out = ALNUM_LEAD[bytes[0]! % ALNUM_LEAD.length]!
  let bits = Math.log2(ALNUM_LEAD.length)
  for (let i = 1; i < bytes.length; i += 1) {
    const alphabet =
      shape === undefined ? ALNUM_BODY : /\d/.test(shape[i] ?? '') ? '0123456789' : ALNUM_LEAD
    out += alphabet[bytes[i]! % alphabet.length]!
    bits += Math.log2(alphabet.length)
  }
  return { value: out, bits }
}

/**
 * Mint fresh cryptographic `{ a, bEqual, bUnequal }` operand handles (distinct from `usedPlaintexts`). `a` = `bEqual` =
 * `x.y` and `bUnequal` = `y.x` over two fresh words `x != y` (a decimal literal unquoted, a plain string quoted): the
 * true arm `a == bEqual` and the false arm `a == bUnequal` carry one word-token multiset; `y` copies `x`'s letter / digit
 * layout, so both arms also share one character and operator-pattern multiset and `query_differential`'s
 * `operand_token_asymmetry` precondition holds (no search or input filter can tell the arms apart).
 */
export function mintBooleanOperands(
  usedPlaintexts: Set<string>,
  format: BooleanOperandFormat,
  mintHandle: (plaintext: string) => string,
): BooleanOperandsMintRecord {
  const nextFresh = (exclude?: string): FreshWord => {
    for (let i = 0; i < 64; i += 1) {
      const candidate = randomOperandValue(format, exclude)
      if (candidate.value !== exclude && !usedPlaintexts.has(candidate.value)) {
        usedPlaintexts.add(candidate.value)
        return candidate
      }
    }
    const fallback: FreshWord =
      format === 'numeric'
        ? { value: String(randomInt(1_000_000, 9_999_999)), bits: Math.log2(8_999_999) }
        : { value: `k${randomBytes(4).toString('hex')}`, bits: 32 }
    usedPlaintexts.add(fallback.value)
    return fallback
  }
  const xw = nextFresh()
  const yw = nextFresh(xw.value)
  const [x, y] = [xw.value, yw.value]
  const aValue = `${x}.${y}`
  const bUnequalValue = `${y}.${x}`
  usedPlaintexts.add(aValue).add(bUnequalValue)
  return {
    challengeId: `bo_${randomBytes(4).toString('hex')}`,
    aHandle: mintHandle(aValue),
    bEqualHandle: mintHandle(aValue),
    bUnequalHandle: mintHandle(bUnequalValue),
    format,
    aValue,
    bEqualValue: aValue,
    bUnequalValue,
    entropyBits: Math.floor(xw.bits + yw.bits),
  }
}

export interface BooleanPairRecordView {
  readonly baseHandle: string
  readonly trueHandle: string
  readonly falseHandle: string
  readonly pair: HostMintedBooleanPair
}

/**
 * A minted pair whose arms were both sent but whose `pair.base` never was: the host-minted base handle lets the prove
 * host re-run the full base -> true -> false sequence itself (`prove-control-replay.ts`); until then it rejects.
 */
export interface BooleanPairBaselineGap {
  readonly ok: false
  readonly path: string
  readonly failedStage: 'missing_baseline_exchange'
  readonly reasonCode: 'missing_baseline_exchange'
  readonly hint: string
  readonly controlReplay: {
    readonly record: BooleanPairRecordView
    readonly trueEx: RecordedProveExchange
    readonly falseEx: RecordedProveExchange
  }
}

export type ResolveBooleanPairResult =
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
  | BooleanPairBaselineGap

/**
 * Names the exact `booleanPair` arm(s) (`base` / `trueArm` / `falseArm`) whose minted handle no recorded request
 * carried, for the minted pair that came closest to complete; empty with no minted pair.
 */
function missingPairArmsLine(
  records: readonly BooleanPairRecordView[],
  exchanges: readonly RecordedProveExchange[],
): string {
  const sent = (h: string) => exchanges.some(e => e.usedHandles.includes(h))
  const missing = records.map(bp =>
    (
      [
        ['base', bp.baseHandle],
        ['trueArm', bp.trueHandle],
        ['falseArm', bp.falseHandle],
      ] as const
    )
      .filter(([, h]) => !sent(h))
      .map(([arm]) => arm),
  )
  const closest = missing.reduce<readonly string[] | undefined>(
    (best, m) => (best === undefined || m.length < best.length ? m : best),
    undefined,
  )
  return closest ? `Missing arm(s): ${closest.join(', ')} — no request carried that handle. ` : ''
}

/** Validate minted `booleanPair` arms (DSL-slot guard, base parity, and byte-envelope parity). */
export function resolveBooleanPairArms(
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
    .filter((row): row is UsedPairRow => row.trueEx !== undefined && row.falseEx !== undefined)
  if (usedPairs.length === 0) {
    return {
      ok: false,
      failedStage: 'missing_host_boolean_pair',
      reasonCode: 'missing_host_boolean_pair',
      hint:
        missingPairArmsLine(records, exchanges) +
        'Mint a boolean predicate pair via kovo.mint("booleanPair", { baseValue, style }) or ' +
        'kovo.mint("booleanOperands") and send base, trueArm, and falseArm.',
    }
  }
  // Every sent pair is validated on its own arms; a rejected record never shadows a valid later one.
  const checked = usedPairs.map(row => validatePairRow(row, exchanges, targetOrigin, onCounter))
  const valid = checked.filter(r => r.ok)
  // Among valid pairs, the first whose WHOLE true / false responses differ carries the differential (the host replays a
  // fresh second pair and the kernel judges both); with none, the first valid pair settles its own rejection.
  const differs = valid.find(
    r =>
      r.trueEx.status !== r.falseEx.status ||
      !utf8Equal(r.trueEx.responseBody, r.falseEx.responseBody),
  )
  return differs ?? valid[0] ?? checked[0]!
}

interface UsedPairRow {
  readonly bp: BooleanPairRecordView
  readonly baseEx: RecordedProveExchange | undefined
  readonly trueEx: RecordedProveExchange
  readonly falseEx: RecordedProveExchange
}

/** One sent pair's DSL-slot guard, baseline, host base parity and byte-envelope parity. */
function validatePairRow(
  { bp, baseEx, trueEx, falseEx }: UsedPairRow,
  exchanges: readonly RecordedProveExchange[],
  targetOrigin: string,
  onCounter: ((name: string, delta?: number) => void) | undefined,
): ResolveBooleanPairResult {
  const { path } = trueEx
  const reject = (reasonCode: string, hint: string): ResolveBooleanPairResult => ({
    ok: false,
    path,
    failedStage: reasonCode,
    reasonCode,
    hint,
  })
  const { baseValue, trueValue, falseValue, style } = bp.pair
  const dslSlot =
    (baseEx && booleanPairCarrierRejection(baseEx, bp.baseHandle, baseValue, style)) ||
    booleanPairCarrierRejection(trueEx, bp.trueHandle, baseValue, style)
  if (dslSlot)
    return reject(
      dslSlot,
      'The request arg carrying the boolean pair is a query-DSL expression the endpoint evaluates by design; ' +
        'send pair.base / trueArm / falseArm as the WHOLE value of a data-literal slot, never inside a filter clause.',
    )
  const baselineEx =
    baseEx ??
    exchanges.find(e => e.roleTag === 'baseline' && sharesArmPath(e, trueEx, [bp.trueHandle]))
  if (!baselineEx)
    return {
      ok: false,
      path,
      failedStage: 'missing_baseline_exchange',
      reasonCode: 'missing_baseline_exchange',
      hint:
        'Missing arm: base — send the baseline request carrying pair.base before sending pair.trueArm and ' +
        'pair.falseArm.',
      controlReplay: { record: bp, trueEx, falseEx },
    }
  const parity = verifyBooleanArmBaseParity({
    controlValue: trueValue,
    variantValue: falseValue,
    baselineValue: baseValue,
    hostPair: bp.pair,
  })
  if (!parity.ok)
    return reject(
      'boolean_arm_parity_failed',
      `Host boolean arm parity check failed: ${parity.reason}`,
    )
  const byteParity = verifyByteEnvelopeArmParity({
    baselineReq: byteParityRequestOf(baselineEx),
    trueReq: byteParityRequestOf(trueEx),
    falseReq: byteParityRequestOf(falseEx),
    handleSpans: {
      ...(baseEx ? { baselineHandles: [{ slot: 'pair.base', handle: bp.baseHandle }] } : {}),
      trueHandles: [{ slot: 'pair.trueArm', handle: bp.trueHandle }],
      falseHandles: [{ slot: 'pair.falseArm', handle: bp.falseHandle }],
    },
    targetOrigin,
    onCounter,
  })
  if (!byteParity.ok) return reject(byteParity.reasonCode, byteParity.detail)
  return { ok: true, baselineEx, trueEx, falseEx }
}
