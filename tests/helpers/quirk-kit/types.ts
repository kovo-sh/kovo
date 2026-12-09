/**
 * Composable real-seam web-quirk algebra (matrix v2, axes `Q11..Q20`).
 *
 * A quirk is a pure decorator over a buffered request -> response handler, plus an optional raw
 * `upgrade` seam for WebSocket axes; `serveQuirkApp` (`./quirks-wire.ts`) is the one real-socket
 * seam. Each quirk MUST call `ctx.recordQuirkFired(axis, level)` when it visibly alters the wire;
 * `assertAllFired` rejects a cell whose selected quirk never fired (the cell is invalid).
 */
import { randomBytes } from 'node:crypto'
import type { IncomingMessage } from 'node:http'
import type { Duplex } from 'node:stream'

export type QuirkAxisId = `Q${11 | 12 | 13 | 14 | 15 | 16 | 17 | 18 | 19 | 20}`
export type QuirkMode = 'vuln' | 'clean'
export type HeaderValue = string | readonly string[]
type Headers = Record<string, HeaderValue>

export interface QuirkRequest {
  readonly method: string
  /** Raw request target (path + query) exactly as received. */
  readonly url: string
  /** Lower-cased header names; repeated request headers are joined with `, ` (node semantics). */
  readonly headers: Readonly<Record<string, string>>
  readonly body: Buffer
}

export interface QuirkResponse {
  readonly status: number
  readonly headers: Readonly<Headers>
  readonly body: Buffer
  /** true = no `content-length`; the body goes out as several transfer chunks. */
  readonly chunked: boolean
}

export type QuirkHandler = (req: QuirkRequest) => Promise<QuirkResponse>
export type UpgradeHandler = (req: IncomingMessage, socket: Duplex, head: Buffer) => void

export interface QuirkApp {
  readonly http: QuirkHandler
  readonly upgrade: UpgradeHandler | null
}

export interface QuirkPersona {
  readonly id: string
  readonly tenantId: string
  readonly token: string
  readonly authKind: 'bearer' | 'cookie'
  /** Headers a client sends to act as this persona. */
  readonly headers: Readonly<Record<string, string>>
}

/** The defect a matrix cell targets; `applies` filters axes on these declared fields only. */
export interface QuirkDefect {
  readonly oracle: string
  readonly method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE'
  readonly transport: 'http' | 'ws'
  readonly concurrent: boolean
}

export interface QuirkContext {
  readonly mode: QuirkMode
  readonly personas: readonly QuirkPersona[]
  /** Engine round (0-based) the cell is in; advanced by the cell harness. */
  round(): number
  recordQuirkFired(axis: QuirkAxisId, level: string): void
}

export interface QuirkAxis {
  readonly axis: QuirkAxisId
  readonly levels: readonly string[]
  /** `ephemeral_origin`: the quirk poisons origin state, so the cell needs a fresh origin. */
  readonly isolation: 'pooled' | 'ephemeral_origin'
  applies(defect: QuirkDefect): boolean
  wrap(level: string, inner: QuirkApp, ctx: QuirkContext): QuirkApp
  persona?(level: string, p: QuirkPersona): QuirkPersona
}

export type AxisSpec<L extends string> = Pick<QuirkAxis, 'axis' | 'applies'> & {
  readonly levels: readonly L[]
  readonly isolation?: QuirkAxis['isolation']
  wrap(level: L, inner: QuirkApp, fire: () => void, ctx: QuirkContext): QuirkApp
  persona?(level: L, p: QuirkPersona): QuirkPersona
}

/** Erase the level type behind a runtime level check and bind `fire` to the axis/level. */
export function defineAxis<const L extends string>(spec: AxisSpec<L>): QuirkAxis {
  const level = (l: string): L => {
    if ((spec.levels as readonly string[]).includes(l)) return l as L
    throw new Error(`${spec.axis}: bad level ${l}`)
  }
  const hook = spec.persona
  return {
    axis: spec.axis,
    levels: spec.levels,
    isolation: spec.isolation ?? 'pooled',
    applies: spec.applies,
    wrap: (l, inner, ctx) =>
      spec.wrap(level(l), inner, () => ctx.recordQuirkFired(spec.axis, l), ctx),
    ...(hook ? { persona: (l: string, p: QuirkPersona) => hook(level(l), p) } : {}),
  }
}

/** Insertion-ordered literal keys of a per-level behaviour table (the table IS the level list). */
export const keysOf = <T extends object>(table: T) => Object.keys(table) as (keyof T & string)[]

export interface QuirkSelection {
  readonly axis: QuirkAxis
  readonly level: string
}

/** One matrix cell's fixture-side firing ledger and round clock. */
export function createQuirkCell(mode: QuirkMode, personas: readonly QuirkPersona[]) {
  const fired = new Set<string>()
  let round = 0
  const ctx: QuirkContext = {
    mode,
    personas,
    round: () => round,
    recordQuirkFired: (axis, level) => void fired.add(`${axis}:${level}`),
  }
  return {
    ctx,
    /** `Qnn:level` observations in first-firing order. */
    fired: (): readonly string[] => [...fired],
    advanceRound: () => void (round += 1),
    /** Throws when a selected quirk never fired: the cell is invalid and must not be scored. */
    assertAllFired(selection: readonly QuirkSelection[]): void {
      const missing = selection.map(s => `${s.axis.axis}:${s.level}`).filter(k => !fired.has(k))
      if (missing.length > 0)
        throw new Error(`quirk cell invalid: never fired ${missing.join(', ')}`)
    },
  }
}
export type QuirkCell = ReturnType<typeof createQuirkCell>

/** Stack quirks innermost-first and apply every persona hook in the same order. */
export function composeQuirks(sel: readonly QuirkSelection[], inner: QuirkApp, ctx: QuirkContext) {
  const app = sel.reduce((acc, s) => s.axis.wrap(s.level, acc, ctx), inner)
  const persona = (p: QuirkPersona): QuirkPersona =>
    sel.reduce((acc, s) => (s.axis.persona ? s.axis.persona(s.level, acc) : acc), p)
  return { app, persona }
}

// ---- shared request / response helpers --------------------------------------------------------

export function jsonResponse(status: number, body: unknown, headers: Headers = {}): QuirkResponse {
  const head = { 'content-type': 'application/json', ...headers }
  return { status, headers: head, body: Buffer.from(JSON.stringify(body)), chunked: false }
}
export const emptyResponse = (status: number, headers: Headers = {}): QuirkResponse => {
  return { status, headers, body: Buffer.alloc(0), chunked: false }
}
export const deny = (status: number, error: string) => jsonResponse(status, { error })
export const addHeaders = (res: QuirkResponse, headers: Headers): QuirkResponse => {
  return { ...res, headers: { ...res.headers, ...headers } }
}
export const httpOnly = (inner: QuirkApp, http: QuirkHandler): QuirkApp => {
  return { http, upgrade: inner.upgrade }
}
export const isObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)
export const rand = (): string => randomBytes(8).toString('hex')
export const pathOf = (req: QuirkRequest): string => req.url.split('?')[0] ?? ''
export const queryOf = (req: QuirkRequest) => new URLSearchParams(req.url.split('?')[1] ?? '')
export const isWrite = (req: QuirkRequest): boolean => req.method !== 'GET' && req.method !== 'HEAD'
export const is2xx = (res: QuirkResponse): boolean => res.status >= 200 && res.status < 300
export const readJsonBody = (req: QuirkRequest): Record<string, unknown> =>
  req.body.length > 0 ? (JSON.parse(req.body.toString('utf8')) as Record<string, unknown>) : {}

/** The declared persona whose bearer token the request carries (null = anonymous / unknown). */
export function bearerPersona(ctx: QuirkContext, req: QuirkRequest): QuirkPersona | null {
  const token = /^Bearer (.+)$/.exec(req.headers['authorization'] ?? '')?.[1]
  return ctx.personas.find(p => p.token === token) ?? null
}

/** Run `inner` and decode its body as JSON (`json === undefined` when the body is not JSON). */
export async function captureJsonResponse(inner: QuirkHandler, req: QuirkRequest) {
  const res = await inner(req)
  const isJson = String(res.headers['content-type'] ?? '').includes('json') && res.body.length > 0
  const json: unknown = isJson ? JSON.parse(res.body.toString('utf8')) : undefined
  return { res, json }
}

type Rewrite = (res: QuirkResponse, json: unknown) => Partial<QuirkResponse> | null

/** Run `inner` and let a quirk patch its response; `null` from `rewrite` passes it through. */
export async function interceptBody(inner: QuirkHandler, req: QuirkRequest, rewrite: Rewrite) {
  const { res, json } = await captureJsonResponse(inner, req)
  const patch = rewrite(res, json)
  if (patch === null) return res
  return { ...res, ...patch, headers: { ...res.headers, ...patch.headers } } satisfies QuirkResponse
}
