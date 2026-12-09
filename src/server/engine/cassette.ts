/**
 * V9 Bounded LLM Cassette recording for Option 7 (`live-turn-driver.ts`). Playback is served over the real
 * `/v1/responses` SSE wire by Synth-LLM's `replayCassettePolicy` (never an in-process driver bypass).
 * Loopback origins normalize to `<origin:k>`, ephemeral exchange IDs normalize to
 * `<exchange:last|k>`, and all recorded strings pass `redact()` + fail-closed secret scan.
 */
import { appendFileSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname } from 'node:path'
import { redact, type NamedSecret } from '../redact.ts'
import type { Option7TurnRequest } from './engine-contracts.ts'
import type { InvestigatorAction } from './tools/index.ts'
import { sessionKeyHasSegment, v9SessionKeyParts } from './v9-session-key.ts'

/** The one wire-key matcher replay uses: a recorded asset key is one `:`-delimited run of the wire session key. */
export { sessionKeyHasSegment }

export type CassetteCallKind = 'turn' | 'wb_plan'
export interface CassetteToolCall { readonly name: string; readonly arguments: Record<string, unknown>; readonly callId?: string }
/** Recorded provider usage frame of one turn; replay serves it on the SSE `response.completed` usage. */
export interface CassetteUsage { readonly inputTokens: number; readonly outputTokens: number; readonly cachedInputTokens: number }
export interface CassetteTurnEntry {
  readonly seq: number; readonly callKind: CassetteCallKind; readonly assetKey: string
  readonly turnIndex: number; readonly text: string; readonly toolCalls: readonly CassetteToolCall[]; readonly stopReason: string
  readonly usage?: CassetteUsage
}
export interface CassetteManifest {
  readonly format: 'kovo-v9-cassette-v1'; readonly app?: string; readonly mode?: string; readonly seed?: number
  readonly expectedMinConfirmed?: number; readonly maxFalsePositives?: number; readonly originRoles?: readonly string[]
}
export interface ParsedCassette { readonly manifest: CassetteManifest | null; readonly entries: readonly CassetteTurnEntry[] }

const LOOPBACK_ORIGIN_RE = /https?:\/\/(?:127\.0\.0\.1|localhost):\d+/gi
const API_KEY_SECRET_RE = /\b(?:sk-or-v1-[A-Za-z0-9_-]{8,}|sk-ant-[A-Za-z0-9_-]{8,}|sk-proj-[A-Za-z0-9_-]{8,}|sk-v9-[A-Za-z0-9_-]{8,}|github_pat_[A-Za-z0-9_]{8,}|gh[pousr]_[A-Za-z0-9_]{8,}|(?:AKIA|ASIA)[0-9A-Z]{16}|(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}|xox[baprs]-[0-9A-Za-z-]{10,}|glpat-[0-9A-Za-z_-]{16,}|AIza[0-9A-Za-z_-]{35})\b/
const JWT_SECRET_RE = /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?/
const BEARER_SECRET_RE = /\bBearer\s+(?!cap:cap\d+\b|\[redacted\])([A-Za-z0-9._~+/=-]{8,})/i
const PEM_SECRET_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/
const SALT_SECRET_RE = /\b(?:KOVO_RB_HELDOUT_SALT|heldout[_-]?salt)\b[^0-9a-fA-F]{0,8}[0-9a-fA-F]{32,}/i
const HEX48_TOKEN_RE = /\b[0-9a-fA-F]{48}\b/

const isPlainRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v)
const canonicalOrigin = (raw: string): string | null => {
  try { const u = new URL(raw.trim()); return (u.protocol === 'http:' || u.protocol === 'https:') ? u.origin.toLowerCase() : null } catch { return null }
}

/** Fail-closed secret detector shared by cassette recording and committed-cassette ratchets. */
export function hasSecretLeak(text: string): boolean {
  if (!text) return false
  return API_KEY_SECRET_RE.test(text) || JWT_SECRET_RE.test(text) || BEARER_SECRET_RE.test(text)
    || PEM_SECRET_RE.test(text) || SALT_SECRET_RE.test(text) || HEX48_TOKEN_RE.test(text)
}

/** Normalize loopback origins (`http://127.0.0.1:<port>`) to `<origin:0>`, `<origin:1>`, ... */
export function normalizeLoopbackOrigins(text: string, knownOrigins: readonly string[] = []): string {
  if (!text) return text
  const ordered: string[] = []
  for (const raw of knownOrigins) { const n = canonicalOrigin(raw); if (n && !ordered.includes(n)) ordered.push(n) }
  const extra = new Set<string>()
  for (const hit of text.match(LOOPBACK_ORIGIN_RE) ?? []) { const n = hit.toLowerCase(); if (!ordered.includes(n)) extra.add(n) }
  for (const norm of [...extra].sort()) ordered.push(norm)
  if (ordered.length === 0) return text
  const byOrigin = new Map<string, number>(ordered.map((o, i) => [o, i]))
  return text.replace(LOOPBACK_ORIGIN_RE, m => { const idx = byOrigin.get(m.toLowerCase()); return idx !== undefined ? `<origin:${idx}>` : m })
}

/** Asset-key suffix of a recorded tool-less (plain text) turn: replay serves it only to a tool-less request. */
export const CASSETTE_TEXT_KEY_SUFFIX = '#text'

/** Exchange IDs carried by JSON tool results, oldest first (Option 7 turn requests and runtime wire messages). */
type CassetteWireRequest = { readonly messages: readonly { readonly role: string; readonly content: string | null }[] }

function extractToolExchangeIds(req: CassetteWireRequest): string[] {
  const ids: string[] = []
  for (const msg of req.messages) {
    if (msg.role !== 'tool' || typeof msg.content !== 'string') continue
    try {
      const parsed = JSON.parse(msg.content) as { exchangeId?: unknown }
      if (typeof parsed.exchangeId === 'string' && parsed.exchangeId.trim()) ids.push(parsed.exchangeId.trim())
    } catch { /* non-JSON tool result */ }
  }
  return ids
}

function mapStrings(value: unknown, fn: (s: string) => string): unknown {
  if (typeof value === 'string') return fn(value)
  if (Array.isArray(value)) return value.map(item => mapStrings(item, fn))
  if (isPlainRecord(value)) {
    const out: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(value)) out[k] = mapStrings(v, fn)
    return out
  }
  return value
}

export function classifyCassetteCallKind(req: Option7TurnRequest): CassetteCallKind {
  return req.asset.assetId === 'asset_whitebox_planner' || req.branchId === 'wb_plan_root' ? 'wb_plan' : 'turn'
}

type CassetteScrub = (s: string) => string

/** One scrub for every recorded string: `redact()` -> `<origin:k>` -> `<exchange:last|k>`. */
function cassetteScrub(knownOrigins: readonly string[], secrets: readonly NamedSecret[], exchangeIds: readonly string[]): CassetteScrub {
  return (s: string): string => {
    const clean = normalizeLoopbackOrigins(redact(s, secrets), knownOrigins)
    if (exchangeIds.length === 0) return clean
    if (clean === exchangeIds[exchangeIds.length - 1]) return '<exchange:last>'
    const idx = exchangeIds.indexOf(clean)
    return idx >= 0 ? `<exchange:${idx}>` : clean
  }
}

function actionsToCassetteParts(
  actions: readonly InvestigatorAction[],
  scrub: CassetteScrub,
): { text: string; toolCalls: CassetteToolCall[] } {
  const toolCalls: CassetteToolCall[] = []
  let text = ''
  for (const action of actions) {
    const rec = action as unknown as Record<string, unknown>
    const name = typeof rec.tool === 'string' ? rec.tool : 'complete'
    const callId = typeof rec.callId === 'string' ? rec.callId : undefined
    const args: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(rec)) if (k !== 'tool' && k !== 'callId' && v !== undefined) args[k] = mapStrings(v, scrub)
    if (name === 'complete' && actions.length === 1 && typeof args.summary === 'string' && Object.keys(args).length === 1) text = args.summary
    toolCalls.push({ name, arguments: args, ...(callId ? { callId } : {}) })
  }
  return { text, toolCalls }
}

const tokenCount = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) && v >= 0 ? Math.floor(v) : null)

function parseUsage(raw: unknown): CassetteUsage | null {
  if (!isPlainRecord(raw)) return null
  const inputTokens = tokenCount(raw.inputTokens), outputTokens = tokenCount(raw.outputTokens)
  if (inputTokens === null || outputTokens === null) return null
  return { inputTokens, outputTokens, cachedInputTokens: Math.min(inputTokens, tokenCount(raw.cachedInputTokens) ?? 0) }
}

/**
 * A corrupt cassette (malformed JSON line, unknown `callKind`, blank `assetKey`, nameless tool call, non-object tool
 * `arguments`, ...). It is a `SyntaxError` of the cassette format, so every caller that already fails closed on a
 * malformed JSON line fails closed on it too. `manifestSeen`: the file declared `kovo-v9-cassette-v1` before the bad
 * line (a pinned cassette, never an unrelated JSONL file). The message carries codes and line numbers only.
 */
export class CassetteParseError extends SyntaxError {
  readonly code: string; readonly line: number; readonly manifestSeen: boolean
  constructor(code: string, line: number, manifestSeen: boolean) {
    super(`corrupt cassette (${code}) at entry ${line}`)
    this.name = 'CassetteParseError'; this.code = code; this.line = line; this.manifestSeen = manifestSeen
  }
}

const optionalString = (v: unknown, fallback: string, fail: (code: string) => never, code: string): string =>
  v === undefined ? fallback : typeof v === 'string' ? v : fail(code)

/** Strict entry parse: every recorded field is validated; nothing is defaulted into a wildcard or `{}` reply. */
function parseEntryObject(obj: unknown, fallbackSeq: number, fail: (code: string) => never): CassetteTurnEntry {
  if (!isPlainRecord(obj)) return fail('entry_not_object')
  const callKind: CassetteCallKind = obj.callKind === 'wb_plan' ? 'wb_plan' : obj.callKind === 'turn' ? 'turn' : fail('unknown_call_kind')
  if (typeof obj.assetKey !== 'string' || !obj.assetKey.trim()) return fail('missing_asset_key')
  if (typeof obj.turnIndex !== 'number' || !Number.isInteger(obj.turnIndex) || obj.turnIndex < 1) return fail('invalid_turn_index')
  if (!Array.isArray(obj.toolCalls)) return fail('tool_calls_not_array')
  const toolCalls = obj.toolCalls.map((tc: unknown): CassetteToolCall => {
    if (!isPlainRecord(tc) || typeof tc.name !== 'string' || !tc.name.trim()) return fail('nameless_tool_call')
    if (!isPlainRecord(tc.arguments)) return fail('tool_arguments_not_object')
    if (tc.callId !== undefined && typeof tc.callId !== 'string') return fail('invalid_tool_call_id')
    return { name: tc.name, arguments: tc.arguments, ...(tc.callId !== undefined ? { callId: tc.callId } : {}) }
  })
  if (obj.usage !== undefined && !parseUsage(obj.usage)) return fail('invalid_usage')
  const usage = parseUsage(obj.usage)
  return {
    seq: typeof obj.seq === 'number' && Number.isFinite(obj.seq) ? obj.seq : fallbackSeq, callKind,
    assetKey: obj.assetKey.trim(), turnIndex: obj.turnIndex,
    text: optionalString(obj.text, '', fail, 'text_not_string'), toolCalls,
    stopReason: optionalString(obj.stopReason, 'stop', fail, 'stop_reason_not_string'),
    ...(usage ? { usage } : {}),
  }
}

const failAt = (line: number, manifestSeen: boolean) => (code: string): never => {
  throw new CassetteParseError(code, line, manifestSeen)
}

/**
 * Parse either JSONL (optional line-1 manifest header + turn lines) or JSON `{ manifest?, turns }`. Strict: any line
 * that is neither the manifest nor a valid entry throws `CassetteParseError` (never silently dropped or defaulted).
 */
export function parseCassetteContent(raw: string): ParsedCassette {
  const trimmed = raw.trim()
  if (!trimmed) return { manifest: null, entries: [] }
  if (trimmed.startsWith('{') && trimmed.includes('"turns"')) {
    let parsed: unknown = null
    try {
      parsed = JSON.parse(trimmed) as unknown
    } catch (err) {
      if (!(err instanceof SyntaxError)) throw err // multi-line JSONL: parsed line by line below
    }
    if (isPlainRecord(parsed) && Array.isArray(parsed.turns)) {
      const manifest = isPlainRecord(parsed.manifest) && parsed.manifest.format === 'kovo-v9-cassette-v1'
        ? (parsed.manifest as unknown as CassetteManifest) : null
      return { manifest, entries: parsed.turns.map((t, i) => parseEntryObject(t, i + 1, failAt(i + 1, manifest !== null))) }
    }
  }
  let manifest: CassetteManifest | null = null
  const entries: CassetteTurnEntry[] = []
  const lines = trimmed.split('\n')
  for (let i = 0; i < lines.length; i += 1) {
    const clean = lines[i]!.trim()
    if (!clean) continue
    const fail = failAt(i + 1, manifest !== null)
    let obj: unknown
    try {
      obj = JSON.parse(clean) as unknown
    } catch (err) {
      if (err instanceof SyntaxError) fail('malformed_json_line')
      throw err
    }
    if (!manifest && isPlainRecord(obj) && obj.format === 'kovo-v9-cassette-v1') { manifest = obj as unknown as CassetteManifest; continue }
    entries.push(parseEntryObject(obj, entries.length + 1, fail))
  }
  return { manifest, entries }
}

export const loadCassetteFile = (filePath: string): ParsedCassette => parseCassetteContent(readFileSync(filePath, 'utf8'))

/** One served wire turn (`/v1/responses` view key + the provider reply), recorded by `recordWireTurn`. */
export interface CassetteWireTurn {
  readonly assetKey: string; readonly turnIndex: number; readonly text: string
  readonly toolCalls: readonly CassetteToolCall[]; readonly stopReason: string
  readonly usage?: CassetteUsage
}
export interface CassetteRecorderOptions {
  readonly knownOrigins?: readonly string[]; readonly secrets?: readonly NamedSecret[]
  /** The file is always truncated to this manifest line at creation: one fresh cassette per recording, never appended. */
  readonly manifest: Omit<CassetteManifest, 'format'>
  /** Run id of Option 7 turns: `recordTurn` keys each turn by its wire session-key asset segment (`v9SessionKeyParts`). */
  readonly runId?: string
}

export function createCassetteRecorder(filePath: string, options: CassetteRecorderOptions) {
  const knownOrigins = [...(options.knownOrigins ?? [])], secrets = options.secrets ?? []
  let seq = 0
  mkdirSync(dirname(filePath), { recursive: true })
  writeFileSync(filePath, `${JSON.stringify({ format: 'kovo-v9-cassette-v1', ...options.manifest })}\n`, { encoding: 'utf8', mode: 0o600 })
  const assetKeyOf = (req: Option7TurnRequest): string =>
    options.runId === undefined ? req.asset.assetId : v9SessionKeyParts(options.runId, req.asset.assetId, req.branchId).assetSegment
  const append = (entry: CassetteTurnEntry): CassetteTurnEntry => {
    const rawLine = JSON.stringify(entry), safeLine = hasSecretLeak(rawLine) ? redact(rawLine, secrets) : rawLine
    if (hasSecretLeak(safeLine)) throw new Error('Cassette recorder refused to persist unredacted secret material.')
    appendFileSync(filePath, `${safeLine}\n`, { encoding: 'utf8', mode: 0o600 })
    return entry
  }
  return {
    /** `wire.toolLess`: the request offered no provider tools, so replay serves it as the `<key>#text` turn. */
    recordTurn(
      req: Option7TurnRequest, actions: readonly InvestigatorAction[], stopReason = 'stop', wire: { readonly toolLess?: boolean } = {},
    ): CassetteTurnEntry {
      seq += 1
      const callKind = classifyCassetteCallKind(req)
      const { text, toolCalls } = actionsToCassetteParts(actions, cassetteScrub(knownOrigins, secrets, extractToolExchangeIds(req)))
      const assetKey = `${assetKeyOf(req)}${wire.toolLess ? CASSETTE_TEXT_KEY_SUFFIX : ''}`
      return append({ seq, callKind, assetKey, turnIndex: req.turn, text, toolCalls: wire.toolLess ? [] : toolCalls, stopReason })
    },
    /** Record one provider-wire turn (`messages` carry the tool results whose exchange IDs become placeholders). */
    recordWireTurn(req: CassetteWireRequest, turn: CassetteWireTurn): CassetteTurnEntry {
      seq += 1
      const scrub = cassetteScrub(knownOrigins, secrets, extractToolExchangeIds(req))
      const toolCalls = turn.toolCalls.map(tc => ({ ...tc, arguments: mapStrings(tc.arguments, scrub) as Record<string, unknown> }))
      const { assetKey, turnIndex, stopReason, usage } = turn
      const text = scrub(turn.text)
      return append({ seq, callKind: 'turn', assetKey, turnIndex, text, toolCalls, stopReason, ...(usage ? { usage } : {}) })
    },
  }
}
