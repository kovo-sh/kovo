/** The one seed HTTP primitive + response expectations for the seed-recipe executor (split from `seed-apply.ts`). */
import { validateHeaderValue } from 'node:http'
import { seedDrift, type SeedRecipeDriftStage } from '../../../domain/seed-recipe.ts'
import { EgressDeniedError } from '../../boundary/egress/gateway-types.ts'
import { defaultEgressBoundary } from '../../boundary/egress/spi.ts'
import { isErr, ok, type Result } from '../../core/fx/result.ts'
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import { CAPTURED_WIRE_VAULT_MAX_BYTES } from '../../run-safety-budgets.ts'
import type { SeedApplyState } from './seed-apply.ts'
import { describeSentCarriers, type SeedDrift } from './seed-apply-drift.ts'
import {
  interpolate,
  interpolateJson,
  resolveSeedUrl,
  type SeedRefJar,
  tryInterpolate,
} from './seed-apply-refs.ts'

// ------------------------------------------------------------------------------------------------ HTTP primitive

export type SeedRequestIdentity =
  /** Persona (or anonymous `null`) session: jar + persona headers; `bootstrap` omits not-yet-captured headers. */
  | { kind: 'persona'; handle: string | null; headers: 'bootstrap' | 'strict' }
  /** No cookies, no persona headers, nothing recorded (anonymous differential probe). */
  | { kind: 'bare' }

export interface SeedRequest {
  readonly identity: SeedRequestIdentity
  readonly method: string
  readonly target: string
  readonly headers: Readonly<Record<string, string>>
  readonly body: { readonly json: unknown } | null
  readonly path: string
  readonly stage: SeedRecipeDriftStage
}

export interface SeedResponse {
  readonly status: number
  readonly headers: Readonly<Record<string, string>>
  readonly text: string
  /** Auth carriers the request actually sent (names only, never values): jar cookie names + request header names. */
  readonly sent: { readonly cookies: readonly string[]; readonly headers: readonly string[] }
}

export function jarOf(state: SeedApplyState, handle: string | null): Map<string, string> {
  const existing = state.jars.get(handle)
  if (existing) return existing
  const jar = new Map<string, string>()
  state.jars.set(handle, jar)
  return jar
}

export function cookieHeaderOf(jar: ReadonlyMap<string, string>): string | null {
  return jar.size === 0 ? null : [...jar].map(([k, v]) => `${k}=${v}`).join('; ')
}

function storeSetCookies(jar: Map<string, string>, setCookies: readonly string[]): void {
  for (const line of setCookies) {
    const [pair = '', ...attrs] = line.split(';')
    const eq = pair.indexOf('=')
    if (eq <= 0) continue
    const name = pair.slice(0, eq).trim()
    const value = pair.slice(eq + 1).trim()
    const expired = attrs.some(a => a.trim().toLowerCase() === 'max-age=0')
    if (expired || value === '') jar.delete(name)
    else jar.set(name, value)
  }
}

/** Sets `name` on `headers`, replacing any case-variant key (fetch would otherwise join both values with `, `). */
function setHeader(headers: Record<string, string>, name: string, value: string): void {
  const lower = name.toLowerCase()
  for (const key of Object.keys(headers)) if (key.toLowerCase() === lower) delete headers[key]
  headers[name] = value
}

/** Session headers of every request as `handle` (steps, whoami, readbacks): learned carriers, then `extraHeaders`. */
export function personaHeaders(
  state: SeedApplyState,
  handle: string,
  mode: 'bootstrap' | 'strict',
  stage: SeedRecipeDriftStage,
): Result<Record<string, string>, SeedDrift> {
  const index = state.recipe.personas.findIndex(p => p.handle === handle)
  const persona = state.recipe.personas[index]
  const out: Record<string, string> = {}
  for (const [name, value] of state.headerJars.get(handle) ?? []) setHeader(out, name, value)
  const jar: SeedRefJar = { kind: 'persona', handle }
  for (const [name, value] of Object.entries(persona?.extraHeaders ?? {})) {
    const path = `$.personas[${index}].extraHeaders.${name}`
    const resolved =
      mode === 'strict'
        ? interpolate(state, value, path, stage, jar)
        : ok(tryInterpolate(state, value, path, jar))
    if (isErr(resolved)) return resolved
    if (resolved.value !== null) setHeader(out, name, resolved.value)
  }
  return ok(out)
}

/** What Node's `fetch` says of itself when the recipe says nothing: apps may ask for it. */
const FETCH_HEADERS = { accept: '*/*', 'accept-language': '*', 'user-agent': 'node' }
/**
 * The limits of Node's `fetch`, which sent seed steps before: for the connection with its lookup, and for each silence
 * after it (before the answer's head, between two pieces of its body). An app may still compile for its first request.
 */
const NODE_FETCH_LIMITS = { connectTimeoutMs: 10_000, timeoutMs: 300_000 } as const

/** Where the value of the request header `name` comes from: the jar wins over the step, the step over its persona. */
function headerPlace(state: SeedApplyState, req: SeedRequest, name: string): string {
  const inStep = `${req.path}.headers.${name}`
  if (req.identity.kind === 'bare') return inStep
  const { handle } = req.identity
  if (name === 'cookie' && jarOf(state, handle).size > 0)
    return handle === null ? '$cookieJar' : `$cookieJar.${handle}`
  if (handle === null || Object.hasOwn(req.headers, name)) return inStep
  const index = state.recipe.personas.findIndex(p => p.handle === handle)
  return `$.personas[${index}].extraHeaders.${name}`
}

/** `headers` as they go on the wire; HTTP carries no line break inside a value, for one. */
function wireHeadersOf(
  state: SeedApplyState,
  headers: Readonly<Record<string, string>>,
  req: SeedRequest,
): Result<Headers, SeedDrift> {
  const wire = new Headers(FETCH_HEADERS)
  for (const [name, value] of Object.entries(headers))
    try {
      wire.set(name, value)
      validateHeaderValue(name, wire.get(name) ?? '')
    } catch {
      // What Node says of it quotes the value, which may be a secret.
      const detail = `HTTP cannot carry the value (sent at ${req.path})`
      return seedDrift(req.stage, 'HEADER_UNSENDABLE', headerPlace(state, req, name), detail)
    }
  return ok(wire)
}

/**
 * The one seed HTTP primitive: allowlisted origin, one lookup whose answer it connects to, manual redirects, bounded body,
 * per-persona cookie jar. A stop of the run is thrown: it is no answer of the app.
 */
export async function sendSeedRequest(
  state: SeedApplyState,
  req: SeedRequest,
): Promise<Result<SeedResponse, SeedDrift>> {
  const scope: SeedRefJar =
    req.identity.kind === 'persona'
      ? { kind: 'persona', handle: req.identity.handle }
      : { kind: 'none', reason: 'a bare (jar-less) request' }
  const target = interpolate(state, req.target, req.path, req.stage, scope)
  if (isErr(target)) return target
  const resolved = resolveSeedUrl(state, target.value, req.path, req.stage)
  if (isErr(resolved)) return resolved
  const url = resolved.value
  const headers: Record<string, string> = {}
  const jar = req.identity.kind === 'persona' ? jarOf(state, req.identity.handle) : null
  if (req.identity.kind === 'persona' && req.identity.handle !== null) {
    const own = personaHeaders(state, req.identity.handle, req.identity.headers, req.stage)
    if (isErr(own)) return own
    Object.assign(headers, own.value)
  }
  for (const [name, value] of Object.entries(req.headers)) {
    const at = `${req.path}.headers.${name}`
    const sent = interpolate(state, value, at, req.stage, scope)
    if (isErr(sent)) return sent
    setHeader(headers, name, sent.value)
  }
  const cookie = jar ? cookieHeaderOf(jar) : null
  if (cookie !== null) setHeader(headers, 'cookie', cookie)
  const sentCookies = [...(jar ?? [])].map(([name]) => name)
  let body: string | null = null
  if (req.body !== null) {
    const json = interpolateJson(state, req.body.json, `${req.path}.body`, req.stage, scope)
    if (isErr(json)) return json
    body = JSON.stringify(json.value)
    if (!Object.keys(headers).some(h => h.toLowerCase() === 'content-type'))
      headers['content-type'] = 'application/json'
  }
  const wire = wireHeadersOf(state, headers, req)
  if (isErr(wire)) return wire
  let res: Response
  try {
    res = await defaultEgressBoundary.fetch(
      url,
      { method: req.method, headers: wire.value, body, signal: state.signal },
      {
        ...{ allowLocalLab: true, allowedOrigins: [url.origin], ...NODE_FETCH_LIMITS },
        labTargetOrigin: origin => origin === url.origin,
        maxResponseBytes: CAPTURED_WIRE_VAULT_MAX_BYTES,
      },
    )
  } catch (err) {
    state.signal.throwIfAborted()
    if (err instanceof KillSwitchTrippedError) throw err
    if (err instanceof EgressDeniedError && err.code === 'response_too_large')
      return seedDrift(
        req.stage,
        'RESPONSE_BODY_OVER_CEILING',
        req.path,
        `response body exceeded CAPTURED_WIRE_VAULT_MAX_BYTES (${CAPTURED_WIRE_VAULT_MAX_BYTES})`,
      )
    const cause = err instanceof Error ? err.message : String(err)
    return seedDrift(
      req.stage,
      'TRANSPORT_FAILED',
      req.path,
      `${req.method} ${url.origin}: ${cause}`,
    )
  }
  if (jar) storeSetCookies(jar, res.headers.getSetCookie())
  const resHeaders = Object.fromEntries(res.headers)
  const sent = {
    cookies: sentCookies,
    headers: Object.keys(headers)
      .map(h => h.toLowerCase())
      .filter(h => h !== 'cookie'),
  }
  return ok({ status: res.status, headers: resHeaders, text: await res.text(), sent })
}

export function expectStatus(
  res: SeedResponse,
  expected: number,
  path: string,
  stage: SeedRecipeDriftStage,
): Result<void, SeedDrift> {
  if (res.status === expected) return ok(undefined)
  // Raw host fact: which carriers rode the request (a whoami / readback sends ONLY the persona jar + extraHeaders).
  return seedDrift(
    stage,
    'STATUS_MISMATCH',
    path,
    `expected HTTP ${expected}, got ${res.status} (${describeSentCarriers(res.sent)})`,
  )
}

export function expectContains(
  state: SeedApplyState,
  res: SeedResponse,
  needles: readonly string[],
  path: string,
  stage: SeedRecipeDriftStage,
  jar: SeedRefJar,
): Result<void, SeedDrift> {
  for (const [i, needle] of needles.entries()) {
    const at = `${path}.expectContains[${i}]`
    const text = interpolate(state, needle, at, stage, jar)
    if (isErr(text)) return text
    if (!res.text.includes(text.value))
      return seedDrift(
        stage,
        'EXPECT_CONTAINS_MISSING',
        at,
        'expected text absent from the response',
      )
  }
  return ok(undefined)
}
