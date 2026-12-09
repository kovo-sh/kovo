/**
 * arena-race cell runtime helpers (extracted from `scripts/arena-race.ts`):
 *
 * - Persona loading: legacy wire maps (`headers` / `cookies` / `cookie` / `authorization`) AND warm-farm
 *   `personas.json` entries (`{ authKind, secret, headerName, headers, tenantRef, privilege, roleLabel }`). Static
 *   warm-farm credentials are framed through the product's own `staticPersonaFrame` + `normalizePersonaExtraHeaders`
 *   (one authoritative path). Every target — and every clean twin — loads its OWN persona file: a clean twin never
 *   inherits a shared flat persona map, and a warm-farm file whose `origin` differs from the cell's base URL fails
 *   closed, so vulnerable-instance tokens can never reach a twin.
 * - Durable transcripts: a `RuntimeTranscriptPort` backed by one `V9DurableTranscriptWriter` per engine session
 *   (`<dir>/agent-sessions/<session>.sqlite`), so `turnsUsed > 0 => durableTranscriptTurns > 0` is measurable per cell.
 * - Cell telemetry: durable turns + LLM token / KV-cache counters folded into each cell's scorecard JSON.
 *
 * Errors name personas, files, and origins only — never a secret value.
 */
import { createHash } from 'node:crypto'
import { existsSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import {
  basicAuthorizationValue,
  type InProcessPersonaConfig,
} from '../../src/server/app/in-process-execution-seam.ts'
import type { RuntimePersonaWire } from '../../src/server/app/kovo-scan-runtime-adapter.ts'
import type { NamedSecret } from '../../src/server/redact.ts'
import type {
  RuntimeTranscriptPort,
  RuntimeTranscriptTurn,
} from '../../src/server/core/ports/kovo-scan-runtime.ts'
import {
  createV9DurableTranscriptWriter,
  toTurnEntry,
  type Option7TurnEntry,
  type V9DurableTranscriptWriter,
} from '../../src/server/engine/live-transcript-writer.ts'
import type { TranscriptToolCall } from '../../src/server/engine/coding-swarm/transcript-tool-calls.ts'
import {
  normalizePersonaExtraHeaders,
  staticPersonaFrame,
} from '../../src/server/boundary/custody/persona-extra-headers.ts'
import type { ResolvedPersona } from '../../src/server/boundary/custody/vault-types.ts'

/** Operator misconfiguration: fatal for the whole race (exit 2), never swallowed per cell. */
export class ArenaUsageError extends Error {}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  Boolean(v) && typeof v === 'object' && !Array.isArray(v)

function toStringRecord(raw: unknown): Record<string, string> | undefined {
  if (!isRecord(raw)) return undefined
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(raw)) if (typeof v === 'string') out[k] = v
  return Object.keys(out).length > 0 ? out : undefined
}

function splitCookieHeader(raw: string, into: Record<string, string>): void {
  for (const part of raw.split(';')) {
    const eq = part.indexOf('=')
    if (eq > 0) into[part.slice(0, eq).trim()] = part.slice(eq + 1).trim()
  }
}

/** True when `v` looks like ONE persona entry (vs. a per-target slice of persona entries). */
export function isPersonaWireObject(v: unknown): v is Record<string, unknown> {
  if (!isRecord(v)) return false
  return [
    'headers',
    'cookies',
    'tenant',
    'role',
    'cookie',
    'authorization',
    'authKind',
    'secret',
  ].some(k => k in v)
}

const optString = (v: unknown): string | undefined =>
  typeof v === 'string' && v.trim() ? v.trim() : undefined

/** Frame one warm-farm `{ authKind, secret, headerName, headers }` entry through the product's static framing. */
function warmFarmWire(id: string, rec: Record<string, unknown>): RuntimePersonaWire {
  const kind = String(rec.authKind)
  const secret = typeof rec.secret === 'string' ? rec.secret.trim() : ''
  if (!secret) throw new ArenaUsageError(`persona '${id}' (authKind=${kind}) has no secret`)
  const headerName = optString(rec.headerName) ?? null
  let persona: Pick<ResolvedPersona, 'authKind' | 'headerName' | 'extraHeaders'>
  let primary = secret
  if (kind === 'cookie' || kind === 'header') persona = { authKind: kind, headerName }
  else if (kind === 'bearer') {
    persona = { authKind: 'bearer', headerName: null }
    primary = secret.replace(/^bearer\s+/i, '')
  } else if (kind === 'basic') {
    persona = { authKind: 'header', headerName: 'Authorization' }
    primary = basicAuthorizationValue(secret)
  } else {
    throw new ArenaUsageError(
      `persona '${id}' has unsupported authKind '${kind}' (arena supports cookie, bearer, header, basic)`,
    )
  }
  try {
    persona.extraHeaders = normalizePersonaExtraHeaders(rec.headers, persona)
  } catch (err) {
    throw new ArenaUsageError(`persona '${id}': ${(err as Error).message}`)
  }
  const frame = staticPersonaFrame(persona as ResolvedPersona, primary)
  const headers: Record<string, string> = {}
  const cookies: Record<string, string> = {}
  for (const [name, value] of Object.entries(frame.headers)) {
    if (name.toLowerCase() === 'cookie') splitCookieHeader(value, cookies)
    else headers[name] = value
  }
  if (typeof rec.cookie === 'string') splitCookieHeader(rec.cookie, cookies)
  const tenant = optString(rec.tenantRef) ?? optString(rec.tenant)
  const role = optString(rec.privilege) ?? optString(rec.role) ?? optString(rec.roleLabel)
  return {
    ...(Object.keys(headers).length > 0 ? { headers } : {}),
    ...(Object.keys(cookies).length > 0 ? { cookies } : {}),
    ...(tenant ? { tenant } : {}),
    ...(role ? { role } : {}),
  }
}

/** Legacy wire entry: `headers` / `authorization` / `cookies` / `cookie` + `tenant` / `role`. */
function legacyWire(rec: Record<string, unknown>): RuntimePersonaWire {
  const headers: Record<string, string> = { ...(toStringRecord(rec.headers) ?? {}) }
  if (typeof rec.authorization === 'string' && !headers.authorization)
    headers.authorization = rec.authorization
  const cookies: Record<string, string> = { ...(toStringRecord(rec.cookies) ?? {}) }
  if (typeof rec.cookie === 'string' && rec.cookie.trim()) splitCookieHeader(rec.cookie, cookies)
  return {
    ...(Object.keys(headers).length > 0 ? { headers } : {}),
    ...(Object.keys(cookies).length > 0 ? { cookies } : {}),
    ...(typeof rec.tenant === 'string' ? { tenant: rec.tenant } : {}),
    ...(typeof rec.role === 'string' ? { role: rec.role } : {}),
  }
}

/** Parse a persona map (legacy wire entries and/or warm-farm `authKind` entries). */
export function parsePersonaMap(raw: unknown): Record<string, RuntimePersonaWire> {
  if (!isRecord(raw)) return {}
  const out: Record<string, RuntimePersonaWire> = {}
  for (const [id, entry] of Object.entries(raw)) {
    if (!isRecord(entry)) continue
    out[id] = typeof entry.authKind === 'string' ? warmFarmWire(id, entry) : legacyWire(entry)
  }
  return out
}

const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '[::1]'])

/** Origin equality where loopback aliases (127.0.0.1 / localhost / ::1) name the same host. */
function sameOrigin(a: string, b: string): boolean {
  const [x, y] = [new URL(a), new URL(b)]
  const host = (u: URL) => (LOOPBACK_HOSTS.has(u.hostname) ? 'loopback' : u.hostname)
  return x.protocol === y.protocol && x.port === y.port && host(x) === host(y)
}

export interface ArenaPersonaSources {
  /** `--personas-json`: a flat map, `{ personas }`, or a per-target `{ <target>: ... }` map. */
  readonly personasJson: string | null
  /** `--personas-dir` / `KOVO_WARM_FARM_STATE_DIR`: warm-farm state root holding `<target>/personas.json`. */
  readonly personasDir: string | null
  /** Clean twins only accept a persona source scoped to the twin itself. */
  readonly isTwin: boolean
  /** Cell base URL (when known); a warm-farm file's `origin` must match it. */
  readonly targetUrl: string | null
}

function readJsonFile(filePath: string): unknown {
  return JSON.parse(readFileSync(filePath, 'utf8')) as unknown
}

/** The persona entries of a target-scoped document (`{ origin?, personas }` or a bare persona map) for one target. */
function scopedPersonaEntries(
  doc: unknown,
  label: string,
  src: ArenaPersonaSources,
): Record<string, unknown> {
  if (!isRecord(doc)) return {}
  const origin = optString(doc.origin)
  if (origin && src.targetUrl && !sameOrigin(origin, src.targetUrl))
    throw new ArenaUsageError(
      `${label}: persona origin ${origin} does not match cell target ${new URL(src.targetUrl).origin}`,
    )
  return isRecord(doc.personas) ? doc.personas : doc
}

/**
 * The ONE persona document resolution for an arena target. Precedence: the target's own warm-farm
 * `<personasDir>/<target>/personas.json`, then a `<target>` slice of `--personas-json`, then
 * `KOVO_WARM_FARM_META_DIR/<target>.json`, then (apps only) a shared flat `--personas-json`.
 */
function resolveArenaPersonaEntries(
  target: string,
  src: ArenaPersonaSources,
): { readonly label: string; readonly entries: Record<string, unknown> } | null {
  if (src.personasDir) {
    const own = join(resolve(src.personasDir), target, 'personas.json')
    if (existsSync(own))
      return { label: own, entries: scopedPersonaEntries(readJsonFile(own), own, src) }
  }
  let shared: unknown
  if (src.personasJson) {
    const filePath = resolve(src.personasJson)
    if (!existsSync(filePath))
      throw new ArenaUsageError(`--personas-json not found: ${src.personasJson}`)
    const parsed = readJsonFile(filePath)
    const slice = isRecord(parsed) ? parsed[target] : undefined
    if (isRecord(slice) && !isPersonaWireObject(slice)) {
      const label = `${src.personasJson}[${target}]`
      return { label, entries: scopedPersonaEntries(slice, label, src) }
    }
    shared = parsed
  }
  const metaDir = process.env.KOVO_WARM_FARM_META_DIR
  const metaFile = metaDir ? resolve(metaDir, `${target}.json`) : null
  if (metaFile && existsSync(metaFile))
    return { label: metaFile, entries: scopedPersonaEntries(readJsonFile(metaFile), metaFile, src) }
  if (shared === undefined) return null
  if (src.isTwin)
    throw new ArenaUsageError(
      `clean twin '${target}' must load its own personas (--personas-dir <state>/${target}/personas.json ` +
        `or a '${target}' key in --personas-json); refusing the shared persona map`,
    )
  return { label: src.personasJson!, entries: scopedPersonaEntries(shared, src.personasJson!, src) }
}

/** Load the persona wire map for one arena target (`resolveArenaPersonaEntries` precedence + twin isolation). */
export function loadArenaPersonas(
  target: string,
  src: ArenaPersonaSources,
): Record<string, RuntimePersonaWire> {
  const resolved = resolveArenaPersonaEntries(target, src)
  return resolved ? parsePersonaMap(resolved.entries) : {}
}

const IN_PROCESS_AUTH_KINDS = ['bearer', 'cookie', 'header', 'basic'] as const
const IN_PROCESS_PRIVILEGE_TIERS = ['low', 'mid', 'high', 'service'] as const

function declaredOneOf<T extends string>(value: unknown, allowed: readonly T[], what: string): T {
  const hit = allowed.find(a => a === value)
  if (hit === undefined)
    throw new ArenaUsageError(
      `${what} must be one of ${allowed.join('|')} (declared, never inferred)`,
    )
  return hit
}

/** One warm-farm `authKind` entry as a declared `runCell` persona; every principal field must be declared. */
function inProcessPersona(
  id: string,
  rec: Record<string, unknown>,
  label: string,
): InProcessPersonaConfig {
  const where = `${label}: persona '${id}'`
  const authKind = declaredOneOf(rec.authKind, IN_PROCESS_AUTH_KINDS, `${where} authKind`)
  const secret = optString(rec.secret)
  if (!secret) throw new ArenaUsageError(`${where} (authKind=${authKind}) has no secret`)
  const tenantId = optString(rec.tenantRef) ?? optString(rec.tenant)
  const role = optString(rec.roleLabel) ?? optString(rec.role)
  if (!tenantId || !role)
    throw new ArenaUsageError(`${where} must declare tenantRef (or tenant) and roleLabel (or role)`)
  const privilegeTier = declaredOneOf(
    rec.privilegeTier,
    IN_PROCESS_PRIVILEGE_TIERS,
    `${where} privilegeTier`,
  )
  if (rec.multiTenant !== undefined && typeof rec.multiTenant !== 'boolean')
    throw new ArenaUsageError(`${where} multiTenant must be a boolean`)
  if (rec.headers !== undefined && !isRecord(rec.headers))
    throw new ArenaUsageError(`${where} headers must be an object of header name -> string`)
  const extraHeaders = toStringRecord(rec.headers)
  if (
    rec.headers !== undefined &&
    Object.keys(extraHeaders ?? {}).length !== Object.keys(rec.headers).length
  )
    throw new ArenaUsageError(`${where} headers must map every header name to a string value`)
  const headerName = optString(rec.headerName)
  return {
    id,
    tenantId,
    role,
    privilegeTier,
    ...(typeof rec.multiTenant === 'boolean' ? { multiTenant: rec.multiTenant } : {}),
    authKind,
    ...(headerName ? { headerName } : {}),
    secret,
    ...(extraHeaders ? { extraHeaders } : {}),
  }
}

/**
 * The declared `runCell` personas for one arena target, resolved through the SAME document precedence, twin isolation
 * and origin check as `loadArenaPersonas`. Only warm-farm `authKind` entries are accepted: a legacy wire entry carries
 * no declared principal metadata and fails closed.
 */
export function loadArenaInProcessPersonas(
  target: string,
  src: ArenaPersonaSources,
): InProcessPersonaConfig[] {
  const resolved = resolveArenaPersonaEntries(target, src)
  if (!resolved) return []
  return Object.entries(resolved.entries).map(([id, entry]) => {
    if (!isRecord(entry) || typeof entry.authKind !== 'string')
      throw new ArenaUsageError(
        `${resolved.label}: persona '${id}' is not a warm-farm authKind entry`,
      )
    return inProcessPersona(id, entry, resolved.label)
  })
}

/** Named secrets (every persona header / cookie value) scrubbed from durable transcripts. */
export function personaSecrets(
  personas: Readonly<Record<string, RuntimePersonaWire>>,
): NamedSecret[] {
  const out: NamedSecret[] = []
  for (const [id, wire] of Object.entries(personas)) {
    for (const [name, value] of Object.entries(wire.headers ?? {}))
      out.push({ value, placeholder: `[persona:${id}:header:${name}]` })
    for (const [name, value] of Object.entries(wire.cookies ?? {}))
      out.push({ value, placeholder: `[persona:${id}:cookie:${name}]` })
  }
  return out
}

export interface ArenaTranscriptSink extends RuntimeTranscriptPort {
  /** Root holding `agent-sessions/<session>.sqlite`. */
  readonly directory: string
  /** Turns committed across every session (valid after `flush()` / `close()`). */
  durableTurns(): number
  /** Writer diagnostics (secret-free, at most one per session). */
  errors(): readonly string[]
  /** Flush + close every session writer and release them (idempotent). */
  close(): Promise<void>
}

/** Writer-safe, collision-free session id for one engine session inside one arena cell. */
function cellSessionId(cellId: string, sessionId: string): string {
  return `arena-${createHash('sha256').update(`${cellId}\0${sessionId}`).digest('hex')}`
}

interface OpenToolCall {
  readonly id: string
  readonly name: string
  readonly arguments: string
  result?: string
}

interface OpenToolTurn {
  readonly turn: RuntimeTranscriptTurn
  readonly calls: OpenToolCall[]
}

/** Durable result of a call whose tool-result turn never arrived (run stop / abort): recorded, never fabricated. */
const TOOL_RESULT_NOT_RECORDED = JSON.stringify({ ok: false, error: 'TOOL_RESULT_NOT_RECORDED' })

/** Provider argument string -> object; a non-object payload is kept verbatim, never coerced to `{}`. */
function parseToolArguments(raw: string): Record<string, unknown> {
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch {
    return { malformedArguments: raw }
  }
  return isRecord(parsed) ? parsed : { malformedArguments: raw }
}

/** `metadata.toolCalls` written by `toolCallTranscriptMetadata`; malformed entries are reported, not dropped silently. */
function readToolCalls(
  metadata: RuntimeTranscriptTurn['metadata'],
  errors: string[],
): Pick<OpenToolCall, 'id' | 'name' | 'arguments'>[] {
  const raw = metadata?.toolCalls
  if (raw === undefined) return []
  const calls = Array.isArray(raw) ? raw : [raw]
  const valid = calls.filter(
    (c): c is TranscriptToolCall =>
      isRecord(c) &&
      typeof c.id === 'string' &&
      typeof c.name === 'string' &&
      typeof c.arguments === 'string',
  )
  if (valid.length !== calls.length)
    errors.push(`malformed metadata.toolCalls (${calls.length - valid.length} entries)`)
  return valid
}

function readToolCallId(metadata: RuntimeTranscriptTurn['metadata']): string | undefined {
  const id = metadata?.toolCallId
  return typeof id === 'string' && id.length > 0 ? id : undefined
}

/** `RuntimeTranscriptPort` over one `V9DurableTranscriptWriter` per engine session. */
export function createArenaTranscriptSink(opts: {
  readonly directory: string
  readonly cellId: string
  readonly secrets: readonly NamedSecret[]
}): ArenaTranscriptSink {
  const writers = new Map<string, V9DurableTranscriptWriter>()
  const errors: string[] = []
  let committed = 0
  let closed = false
  const writerFor = (sessionId: string): V9DurableTranscriptWriter => {
    let w = writers.get(sessionId)
    if (!w) {
      w = createV9DurableTranscriptWriter({
        directory: opts.directory,
        sessionId: cellSessionId(opts.cellId, sessionId),
        secrets: opts.secrets,
        onError: message => {
          errors.push(message)
          console.error(`[arena-race] transcript ${opts.cellId}: ${message}`)
        },
      })
      writers.set(sessionId, w)
    }
    return w
  }
  /** Per session: the latest assistant tool-call turn, held until every call's result turn arrives. */
  const openTurns = new Map<string, OpenToolTurn>()
  const write = (
    turn: RuntimeTranscriptTurn,
    text: string | undefined,
    entries: Option7TurnEntry[],
  ) => {
    writerFor(turn.sessionId).recordTurn({
      assetId: opts.cellId,
      branchId: turn.sessionId,
      turn: turn.turnIndex,
      turnsExecuted: turn.turnIndex + 1,
      ...(text !== undefined ? { text } : {}),
      entries,
    })
  }
  /** Persist the open tool-call turn: prose + every call with its real arguments and (or missing) result. */
  const settle = (sessionId: string): void => {
    const open = openTurns.get(sessionId)
    if (!open) return
    openTurns.delete(sessionId)
    const entries = open.calls.map(c =>
      toTurnEntry(
        c.id,
        c.name,
        parseToolArguments(c.arguments),
        c.result ?? TOOL_RESULT_NOT_RECORDED,
      ),
    )
    write(open.turn, open.turn.content, entries)
  }
  const recordTurn = (turn: RuntimeTranscriptTurn): void => {
    if (closed) {
      errors.push(`turn ${turn.turnIndex} recorded after close`)
      return
    }
    if (turn.role === 'tool') {
      const open = openTurns.get(turn.sessionId)
      const callId = readToolCallId(turn.metadata)
      const call = open?.calls.find(
        c => c.result === undefined && (callId ? c.id === callId : c.name === turn.toolName),
      )
      if (open && call) {
        call.result = turn.content
        if (open.calls.every(c => c.result !== undefined)) settle(turn.sessionId)
        return
      }
      // A result with no recorded assistant call: persisted standalone (its arguments were never observed).
      const tool = turn.toolName ?? 'tool'
      write(turn, undefined, [toTurnEntry(callId ?? `t${turn.turnIndex}`, tool, {}, turn.content)])
      return
    }
    settle(turn.sessionId)
    const calls = turn.role === 'assistant' ? readToolCalls(turn.metadata, errors) : []
    if (calls.length > 0) {
      openTurns.set(turn.sessionId, { turn, calls: calls.map(c => ({ ...c })) })
      return
    }
    write(turn, turn.role === 'assistant' ? turn.content : `[${turn.role}] ${turn.content}`, [])
  }
  const settleAll = (): void => {
    for (const sessionId of [...openTurns.keys()]) settle(sessionId)
  }
  const total = (): number =>
    committed + [...writers.values()].reduce((n, w) => n + w.turnsWritten(), 0)
  return {
    directory: opts.directory,
    recordTurn,
    flush: async () => {
      settleAll()
      await Promise.all([...writers.values()].map(w => w.flush()))
    },
    durableTurns: total,
    errors: () => errors,
    close: async () => {
      settleAll()
      closed = true
      await Promise.all([...writers.values()].map(w => w.close()))
      committed = total()
      writers.clear()
    },
  }
}

/** Secret-free per-cell telemetry folded into the arena result JSON. */
export interface ArenaCellTelemetry {
  readonly durableTranscriptTurns: number
  /** All transcript operations succeeded, and cells with turns have a durable transcript. */
  readonly transcriptInvariantOk: boolean
  readonly transcriptErrors: number
  /** Persisted transcript root, or `null` when the cell used an ephemeral (removed) directory. */
  readonly transcriptDir: string | null
  readonly llmCalls: number
  readonly inputTokens: number
  readonly cachedInputTokens: number
  readonly outputTokens: number
  /** `cachedInputTokens / inputTokens` (0 with no input tokens). */
  readonly cacheHitRatio: number
}

export function buildArenaCellTelemetry(input: {
  readonly counters: Readonly<Record<string, number>>
  readonly turnsUsed: number
  readonly sink: ArenaTranscriptSink
  readonly persisted: boolean
}): ArenaCellTelemetry {
  const c = (k: string): number => input.counters[k] ?? 0
  const durable = input.sink.durableTurns()
  const transcriptErrors = input.sink.errors().length
  const inputTokens = c('llm.input_tokens')
  const cachedInputTokens = c('llm.cached_input_tokens')
  return {
    durableTranscriptTurns: durable,
    transcriptInvariantOk: transcriptErrors === 0 && (input.turnsUsed <= 0 || durable > 0),
    transcriptErrors,
    transcriptDir: input.persisted ? input.sink.directory : null,
    llmCalls: c('llm.calls'),
    inputTokens,
    cachedInputTokens,
    outputTokens: c('llm.output_tokens'),
    cacheHitRatio: inputTokens > 0 ? cachedInputTokens / inputTokens : 0,
  }
}
