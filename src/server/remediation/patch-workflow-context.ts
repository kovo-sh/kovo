/**
 * Composite patch-retest replay context: stored-exchange header/slot/token helpers and live capability
 * inference shared by the hop-replay, precondition and terminal-readback stages.
 *
 * Split from `patch-workflow.ts` (Council 15).
 */
import { httpMethods, type HttpMethod } from '../../domain.ts'
import type { DeclarativeReplaySpec } from '../../replay-spec.ts'
import type { CapturedResponseBody } from '../boundary/transport/broker-captured-body.ts'
import type { Grant } from '../boundary/transport/broker.ts'
import type { CausalEdgeBinding, HopReceipt } from '../composite-receipt.ts'
import { credentialRemainder } from '../core/http/auth-credentials.ts'
import { CREDENTIAL_HEADERS } from '../core/http/credential-headers.ts'
import { HOP_BY_HOP_HEADERS } from '../core/http/hop-by-hop.ts'
import { PATCH_RETEST_SLOT_WALK_BUDGETS } from '../run-safety-budgets.ts'
import { is2xx } from './patch-workflow-git.ts'
import {
  hasVaultScrubbedToken,
  sha256Hex,
  type ExtractedSlotToken,
  type LiveReboundValue,
  type OriginalValueSlot,
} from './patch-workflow-types.ts'

export function normalizeReplayHttpMethod(raw: string | undefined): HttpMethod {
  const upper = (raw ?? 'GET').trim().toUpperCase()
  return httpMethods.find(m => m === upper) ?? 'GET'
}

export function rebuildStoredReplayHeaders(params: {
  rawHeaders: Readonly<Record<string, string>> | undefined
  personaHandle: string | null
  grant: Grant
  overrideHeaders?: Record<string, string>
}): { headers: Record<string, string> | undefined; redactedHeaders: string[] } {
  if (params.overrideHeaders) {
    const redactedHeaders = Object.entries(params.overrideHeaders)
      .filter(([, v]) => hasVaultScrubbedToken(v))
      .map(([k]) => k)
    return {
      headers:
        Object.keys(params.overrideHeaders).length > 0 ? { ...params.overrideHeaders } : undefined,
      redactedHeaders,
    }
  }
  if (!params.rawHeaders) return { headers: undefined, redactedHeaders: [] }
  const persona = params.personaHandle
    ? params.grant.personas?.get(params.personaHandle)
    : undefined
  const personaHeaderLower = persona?.headerName?.trim().toLowerCase() || ''
  const out: Record<string, string> = {}
  const redactedHeaders: string[] = []
  for (const [k, v] of Object.entries(params.rawHeaders)) {
    const lk = k.trim().toLowerCase()
    if (!lk || !v) continue
    if (HOP_BY_HOP_HEADERS.has(lk)) continue
    const isPersonaSuppliedAuth =
      Boolean(persona) &&
      (CREDENTIAL_HEADERS.has(lk) || (personaHeaderLower !== '' && lk === personaHeaderLower))
    if (isPersonaSuppliedAuth) continue
    if (hasVaultScrubbedToken(v)) {
      redactedHeaders.push(k)
      continue
    }
    out[k] = v
  }
  return { headers: Object.keys(out).length > 0 ? out : undefined, redactedHeaders }
}

export function tryParseJsonBody(body: string): unknown {
  const trimmed = body.trim()
  if (!trimmed || (trimmed[0] !== '{' && trimmed[0] !== '[')) return undefined
  try {
    return JSON.parse(trimmed)
  } catch {
    return undefined
  }
}

export function normalizeSlotName(raw: string): string {
  return raw.toLowerCase().replace(/[^a-z0-9]/g, '')
}

/** Ceiling of {@link PATCH_RETEST_SLOT_WALK_BUDGETS} that clipped a response slot walk. */
export type SlotWalkCeiling = 'max_tokens' | 'max_depth' | 'max_array_elements' | 'max_value_chars'

/** First clip of a response slot walk: an unwalked slot is unknown, never proven absent. */
export interface SlotWalkTruncation {
  ceiling: SlotWalkCeiling
  /** Slot path (`json` key path / lower-cased header name / `$body`) at which the walk was clipped; never a value. */
  path: string
}

/** Slot tokens of one response plus the walk's truncation (`null` = every slot was walked). */
export interface ResponseSlotWalk {
  tokens: ExtractedSlotToken[]
  truncation: SlotWalkTruncation | null
}

/**
 * Walks a response's JSON leaves, headers (and auth/cookie sub-values) and non-JSON body into slot tokens, bounded by
 * {@link PATCH_RETEST_SLOT_WALK_BUDGETS}; every clip is reported in `truncation` instead of silently dropped.
 */
export function walkResponseSlotTokens(
  body: string,
  json: unknown,
  headers: Readonly<Record<string, string>>,
): ResponseSlotWalk {
  const { maxTokens, maxDepth, maxArrayElements, maxValueChars } = PATCH_RETEST_SLOT_WALK_BUDGETS
  const out: ExtractedSlotToken[] = []
  const seen = new Set<string>()
  const state: { truncation: SlotWalkTruncation | null } = { truncation: null }
  const clip = (ceiling: SlotWalkCeiling, path: string) => {
    state.truncation ??= { ceiling, path }
  }
  const push = (source: ExtractedSlotToken['source'], path: string, value: string) => {
    const trimmed = value.trim()
    if (!trimmed) return
    if (trimmed.length > maxValueChars) return clip('max_value_chars', path)
    const key = `${source}:${path}:${trimmed}`
    if (seen.has(key)) return
    if (out.length >= maxTokens) return clip('max_tokens', path)
    seen.add(key)
    const leafName = path.split('.').pop() ?? path
    out.push({
      source,
      path,
      keyNorm: normalizeSlotName(leafName),
      value: trimmed,
      digest: sha256Hex(trimmed),
    })
  }
  const walk = (v: unknown, prefix: string, depth: number) => {
    if (v == null) return
    if (depth > maxDepth) return clip('max_depth', prefix)
    if (out.length >= maxTokens) return clip('max_tokens', prefix)
    if (typeof v === 'string') {
      if (prefix) push('json', prefix, v)
    } else if (typeof v === 'number' || typeof v === 'boolean') {
      if (prefix) push('json', prefix, String(v))
    } else if (Array.isArray(v)) {
      if (v.length > maxArrayElements) clip('max_array_elements', prefix)
      for (let i = 0; i < Math.min(v.length, maxArrayElements); i += 1)
        walk(v[i], prefix ? `${prefix}.${i}` : String(i), depth + 1)
    } else if (typeof v === 'object') {
      for (const [k, child] of Object.entries(v as Record<string, unknown>)) {
        walk(child, prefix ? `${prefix}.${k}` : k, depth + 1)
      }
    }
  }
  if (json !== undefined) walk(json, '', 0)
  for (const [hk, hv] of Object.entries(headers)) {
    const lk = hk.trim().toLowerCase()
    const tv = hv.trim()
    if (!lk || !tv) continue
    push('header', lk, tv)
    const remainder = credentialRemainder(tv)
    if (remainder !== null) push('header', `${lk}:token`, remainder)
    if (tv.includes('=')) {
      for (const part of tv.split(';')) {
        const eq = part.indexOf('=')
        if (eq > 0 && part.slice(eq + 1).trim()) {
          push(
            'header',
            `${lk}:${part.slice(0, eq).trim().toLowerCase()}`,
            part.slice(eq + 1).trim(),
          )
        }
      }
    }
  }
  if (json === undefined && body.trim()) push('body', '$body', body.trim())
  return { tokens: out, truncation: state.truncation }
}

/**
 * Original-capture slot tokens (stored producer exchange, `patch-workflow-replay-state.ts`). Dropping the truncation is
 * sound here: a clipped original only leaves an edge without a stored slot, and every "not emitted" conclusion is drawn
 * from the live walk in {@link inferEmittedCapabilitiesForHop}, which fails closed on its own truncation.
 */
export function extractResponseSlotTokens(
  body: string,
  json: unknown,
  headers: Readonly<Record<string, string>>,
): ExtractedSlotToken[] {
  return walkResponseSlotTokens(body, json, headers).tokens
}

export function readSlotValueFromResponse(
  slot: { source: 'json' | 'header' | 'body'; path: string },
  body: string,
  json: unknown,
  headers: Readonly<Record<string, string>>,
): string | null | undefined {
  if (slot.source === 'json') {
    if (!json || typeof json !== 'object') return undefined
    let cur: unknown = json
    for (const seg of slot.path.split('.')) {
      if (cur == null || typeof cur !== 'object') return undefined
      if (Array.isArray(cur)) {
        const idx = Number(seg)
        if (!Number.isInteger(idx) || idx < 0 || idx >= cur.length) return undefined
        cur = cur[idx]
      } else {
        if (!(seg in (cur as Record<string, unknown>))) return undefined
        cur = (cur as Record<string, unknown>)[seg]
      }
    }
    if (cur === null || cur === undefined || cur === false) return null
    if (typeof cur === 'string') return cur
    if (typeof cur === 'number' || typeof cur === 'boolean') return String(cur)
    return undefined
  }
  if (slot.source === 'header') {
    const colon = slot.path.indexOf(':')
    const hName = colon >= 0 ? slot.path.slice(0, colon) : slot.path
    const subKey = colon >= 0 ? slot.path.slice(colon + 1) : null
    const raw = Object.entries(headers).find(([k]) => k.toLowerCase() === hName)?.[1]
    if (raw === undefined) return undefined
    if (!subKey) return raw
    if (subKey === 'token') return credentialRemainder(raw) ?? raw.trim()
    for (const part of raw.split(';')) {
      const eq = part.indexOf('=')
      if (eq > 0 && part.slice(0, eq).trim().toLowerCase() === subKey)
        return part.slice(eq + 1).trim()
    }
    return undefined
  }
  return body.trim() || null
}

/**
 * A slot value the response withheld: absent/empty, or carrying the host's attested vault-scrub marker
 * (`hasVaultScrubbedToken`). Any other literal (`***`, `redacted`, ...) is an ordinary fresh value — no wordlist guessing.
 */
function isSanitizedTokenString(val: string | null | undefined): boolean {
  if (val === null || val === undefined) return true
  return !val.trim() || hasVaultScrubbedToken(val)
}

/** The whole trimmed value is one attested host scrub marker (`[redacted]` / `[redacted:<handle>]`), not just contains one. */
function isWholeScrubMarker(val: string): boolean {
  const t = val.trim()
  return t.startsWith('[') && t.indexOf(']') === t.length - 1 && hasVaultScrubbedToken(t)
}

export function findReplaySpecStepBody(
  spec: DeclarativeReplaySpec | undefined,
  method: string,
  pathAndQuery: string,
): string | undefined {
  if (!spec) return undefined
  const m = method.toUpperCase()
  const normPath = pathAndQuery.split('?')[0] ?? pathAndQuery
  if ('steps' in spec && Array.isArray(spec.steps)) {
    for (const st of spec.steps) {
      if (!('request' in st) || !st.request) continue
      const req = st.request
      if (req.method.toUpperCase() !== m) continue
      const stPath = req.pathAndQuery.split('?')[0] ?? req.pathAndQuery
      if (req.pathAndQuery === pathAndQuery || stPath === normPath) {
        if (typeof req.textBody === 'string') return req.textBody
        if (req.jsonBody !== undefined) return JSON.stringify(req.jsonBody)
      }
    }
  }
  if (spec.recipe?.args && typeof spec.recipe.args === 'object') {
    const args = spec.recipe.args as Record<string, unknown>
    const argPath = typeof args.pathAndQuery === 'string' ? args.pathAndQuery.split('?')[0] : ''
    if (argPath && argPath === normPath && args.body !== undefined) {
      return typeof args.body === 'string' ? args.body : JSON.stringify(args.body)
    }
  }
  return undefined
}

export function replaceAllToken(
  text: string,
  from: string,
  to: string,
  urlEncode = false,
): { value: string; changed: boolean } {
  if (!from || from === to) return { value: text, changed: false }
  let out = text
  let changed = false
  if (out.includes(from)) {
    out = out.split(from).join(to)
    changed = true
  }
  if (urlEncode) {
    const encFrom = encodeURIComponent(from)
    const encTo = encodeURIComponent(to)
    if (encFrom !== from && out.includes(encFrom)) {
      out = out.split(encFrom).join(encTo)
      changed = true
    }
  }
  return { value: out, changed }
}

function isCapabilityValueSanitized(json: unknown, body: string, capHandle: string): boolean {
  const slotNorm = normalizeSlotName(capHandle.split(':').pop() ?? '')
  if (json && typeof json === 'object' && !Array.isArray(json)) {
    const entries = Object.entries(json as Record<string, unknown>)
    if (entries.length === 0) return true
    if (slotNorm.length >= 3) {
      for (const [k, v] of entries) {
        const kn = normalizeSlotName(k)
        if (kn === slotNorm || kn.endsWith(slotNorm) || slotNorm.endsWith(kn)) {
          if (v === null || v === undefined || v === false) return true
          if (typeof v === 'string' && isSanitizedTokenString(v)) return true
        }
      }
    }
    if (entries.some(([, v]) => typeof v === 'string' && isWholeScrubMarker(v))) return true
  } else if (body.trim() === '' || isWholeScrubMarker(body)) {
    return true
  }
  return false
}

/** Why a probe hop's capability inference cannot be trusted; the hop replay fails closed as `inconclusive`. */
export interface HopCapabilityFailClosed {
  errorCode: 'UNREBOUND_PRODUCER_VALUE' | 'SLOT_WALK_TRUNCATED' | 'RESPONSE_BODY_TRUNCATED'
  reason: string
}

/**
 * The replayed producer response as the broker delivered it. `body` is the complete-or-truncated ADT: a body the broker
 * cut short (body ceiling, bounded stream capture) is a prefix, not the whole response, so a capability missing from
 * it is unproven.
 */
interface HopReplayResponseView {
  readonly status: number
  readonly body: CapturedResponseBody
  readonly json: unknown
  readonly headers: Record<string, string>
}

export interface InferredHopCapabilities {
  emitted: string[]
  reboundByEdge: Map<string, LiveReboundValue>
  observedDigests: string[]
  /** Non-null => the hop's emitted set is unproven; the caller MUST NOT read a missing capability as "not emitted". */
  failClosed: HopCapabilityFailClosed | null
}

function slotWalkTruncatedFailure(
  hop: HopReceipt,
  status: number,
  truncation: SlotWalkTruncation,
  capability: string,
): HopCapabilityFailClosed {
  return {
    errorCode: 'SLOT_WALK_TRUNCATED',
    reason:
      `Hop "${hop.hopId}" returned HTTP ${status} but its response slot walk was clipped at ` +
      `${truncation.ceiling} (slot "${truncation.path}"), so capability "${capability}" cannot be proven ` +
      'absent; failing closed as inconclusive.',
  }
}

export function inferEmittedCapabilitiesForHop(
  hop: HopReceipt,
  outgoingEdges: readonly CausalEdgeBinding[],
  response: HopReplayResponseView,
  origSlotsByEdge: ReadonlyMap<string, OriginalValueSlot>,
): InferredHopCapabilities {
  const inferred = inferFromResponse(hop, outgoingEdges, response, origSlotsByEdge)
  if (response.body.kind === 'complete' || inferred.failClosed || !is2xx(response.status))
    return inferred
  // A cut body proves only what it shows: any declared capability it does not show is unproven, never "not emitted".
  const emitted = new Set(inferred.emitted)
  const missing = declaredCapabilities(hop, outgoingEdges).find(c => !emitted.has(c))
  if (missing === undefined) return inferred
  return {
    ...inferred,
    failClosed: {
      errorCode: 'RESPONSE_BODY_TRUNCATED',
      reason:
        `Hop "${hop.hopId}" returned HTTP ${response.status} but the broker cut its response body short, so ` +
        `capability "${missing}" cannot be proven absent; failing closed as inconclusive.`,
    },
  }
}

function declaredCapabilities(
  hop: HopReceipt,
  outgoingEdges: readonly CausalEdgeBinding[],
): string[] {
  const declared = new Set<string>(hop.producedCapabilities)
  for (const edge of outgoingEdges) {
    if (edge.kind === 'value_binding' && edge.capabilityHandle) declared.add(edge.capabilityHandle)
    else if (edge.kind === 'derived_crypto_binding') declared.add(edge.sourceCapabilityId)
  }
  return [...declared]
}

function inferFromResponse(
  hop: HopReceipt,
  outgoingEdges: readonly CausalEdgeBinding[],
  response: HopReplayResponseView,
  origSlotsByEdge: ReadonlyMap<string, OriginalValueSlot>,
): InferredHopCapabilities {
  const { status, json, headers: respHeaders } = response
  // Positive evidence only: a truncated prefix may show a capability, never prove one absent (see caller).
  const body = response.body.kind === 'complete' ? response.body.text : response.body.prefix
  const reboundByEdge = new Map<string, LiveReboundValue>()
  const observedDigests: string[] = []
  if (!is2xx(status)) return { emitted: [], reboundByEdge, observedDigests, failClosed: null }

  const declared = new Set<string>(declaredCapabilities(hop, outgoingEdges))
  const digestRequiredByCap = new Map<string, string>()
  const { tokens, truncation } = walkResponseSlotTokens(body, json, respHeaders)
  const leafDigests = new Set<string>(tokens.map(t => t.digest))
  if (body.trim()) leafDigests.add(sha256Hex(body.trim()))

  const reboundCapOk = new Set<string>()
  const sanitizedCap = new Set<string>()
  let failClosed: HopCapabilityFailClosed | null = null

  for (const edge of outgoingEdges) {
    if (edge.kind === 'value_binding') {
      const edgeKey = `${edge.fromHopId}->${edge.toHopId}:${edge.kind}`
      if (edge.capabilityHandle && edge.valueDigest)
        digestRequiredByCap.set(edge.capabilityHandle, edge.valueDigest.toLowerCase())
      const origSlot = origSlotsByEdge.get(edgeKey)
      let matchedToken: { value: string; digest: string; path: string } | null = null
      let explicitlySanitized = false

      if (origSlot) {
        const freshRaw = readSlotValueFromResponse(
          { source: origSlot.slotSource, path: origSlot.slotPath },
          body,
          json,
          respHeaders,
        )
        if (
          freshRaw === null ||
          (typeof freshRaw === 'string' && isSanitizedTokenString(freshRaw))
        ) {
          explicitlySanitized = true
        } else if (typeof freshRaw === 'string') {
          matchedToken = {
            value: freshRaw.trim(),
            digest: sha256Hex(freshRaw.trim()),
            path: origSlot.slotPath,
          }
        } else if (edge.valueDigest && leafDigests.has(edge.valueDigest.toLowerCase())) {
          const hit = tokens.find(t => t.digest === edge.valueDigest!.toLowerCase())
          if (hit) matchedToken = { value: hit.value, digest: hit.digest, path: hit.path }
        } else if (truncation) {
          // Stored slot path is gone, but the value may have moved into the unwalked remainder.
          failClosed = slotWalkTruncatedFailure(
            hop,
            status,
            truncation,
            edge.capabilityHandle ?? edgeKey,
          )
        } else {
          // Field completely omitted from JSON/headers after patch!
          explicitlySanitized = true
        }
      } else {
        // No original exchange stored for producer; match by exact digest or capability slot name.
        if (edge.valueDigest && leafDigests.has(edge.valueDigest.toLowerCase())) {
          const hit = tokens.find(t => t.digest === edge.valueDigest!.toLowerCase())
          if (hit && !isSanitizedTokenString(hit.value))
            matchedToken = { value: hit.value, digest: hit.digest, path: hit.path }
        }
        if (!matchedToken && edge.capabilityHandle) {
          const capSlot = normalizeSlotName(edge.capabilityHandle.split(':').pop() ?? '')
          if (capSlot.length >= 3) {
            const slotHit = tokens.find(
              t =>
                t.keyNorm === capSlot || t.keyNorm.endsWith(capSlot) || capSlot.endsWith(t.keyNorm),
            )
            if (slotHit) {
              if (isSanitizedTokenString(slotHit.value)) explicitlySanitized = true
              else
                matchedToken = { value: slotHit.value, digest: slotHit.digest, path: slotHit.path }
            }
          }
        }
        if (!matchedToken && !explicitlySanitized && edge.valueDigest) {
          if (
            edge.capabilityHandle &&
            isCapabilityValueSanitized(json, body, edge.capabilityHandle)
          ) {
            explicitlySanitized = true
          } else if (truncation) {
            // The digest may sit in the unwalked remainder: unproven, not a fresh unrebindable value.
            failClosed = slotWalkTruncatedFailure(
              hop,
              status,
              truncation,
              edge.capabilityHandle ?? edgeKey,
            )
          } else if (tokens.length > 0) {
            // Producer returned 2xx with non-sanitized data whose digest changed (likely a fresh nonce),
            // but we have no original producer exchange to map the slot — fail closed as inconclusive!
            failClosed = {
              errorCode: 'UNREBOUND_PRODUCER_VALUE',
              reason:
                `Hop "${hop.hopId}" returned HTTP ${status} with fresh output that does not match stored ` +
                `valueDigest and cannot be structurally re-bound without host factLog/original producer capture.`,
            }
          }
        }
      }

      if (matchedToken) {
        observedDigests.push(matchedToken.digest)
        reboundByEdge.set(edgeKey, {
          edgeKey,
          capabilityHandle: edge.capabilityHandle,
          originalValue: origSlot?.originalValue ?? null,
          originalDigest: origSlot?.originalDigest ?? edge.valueDigest?.toLowerCase() ?? null,
          freshValue: matchedToken.value,
          freshDigest: matchedToken.digest,
          slotPath: matchedToken.path,
          appearsInConsumer: origSlot?.appearsInConsumer ?? Boolean(edge.valueDigest),
        })
        if (edge.capabilityHandle) reboundCapOk.add(edge.capabilityHandle)
      } else if (explicitlySanitized && edge.capabilityHandle) {
        sanitizedCap.add(edge.capabilityHandle)
      }
    }
  }

  if (declared.size === 0) return { emitted: [], reboundByEdge, observedDigests, failClosed }
  const emitted: string[] = []
  for (const cap of declared) {
    if (sanitizedCap.has(cap)) continue
    if (reboundCapOk.has(cap)) {
      emitted.push(cap)
      continue
    }
    const requiredDigest = digestRequiredByCap.get(cap)
    if (requiredDigest && !leafDigests.has(requiredDigest)) {
      // Digest absence is only proof of non-emission when every slot was walked.
      if (truncation) failClosed ??= slotWalkTruncatedFailure(hop, status, truncation, cap)
      continue
    }
    if (isCapabilityValueSanitized(json, body, cap)) continue
    emitted.push(cap)
  }
  return { emitted, reboundByEdge, observedDigests, failClosed }
}
