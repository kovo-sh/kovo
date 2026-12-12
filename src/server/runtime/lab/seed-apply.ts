/**
 * c57 M3 deterministic `$0` seed-recipe executor (edge `E2`).
 *
 * Validates `seed-recipe.json` (strict schema + secret-free gate, clean-twin canary partition, input-only pin) BEFORE
 * any mutation, mints every `$ref(mint:…)` slot from `(applyKey, recipeSha256)`, then executes the typed `steps` in
 * order against the lab: `ext_mock` (in-process `LabExternalServicesHost` control + capture views), `http` / `assert`
 * (per-persona cookie jar, `$ref` interpolation, JSON-pointer captures), `container_exec` (structured argv inside an
 * operator-permitted service, bounded by the operator signal), and `browser` (optional deterministic hook).
 *
 * This module never writes a file and never calls a model: it returns an in-memory {@link SeedApplyState} that
 * `seed-verify.ts` checks and `lab-seed-orchestrator.ts` publishes atomically only after verification passes. It must
 * stay free of `src/server/engine/**` and LLM-provider imports (pinned by `tests/seed-apply-verify-loopback.test.ts`).
 * CSRF tokens are recipe-declared captures (`$ref(capture:…)` in step headers), never name-matched cookies.
 */
import { createHash, randomBytes } from 'node:crypto'
import {
  collectRecipeRefs,
  parseSeedRecipe,
  type SeedRecipe,
  type SeedRecipeDriftStage,
  SeedRecipeDriftError,
  type SeedRecipeStep,
} from '../../../domain/seed-recipe.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { canonicalJson } from '../../core/scope/policy-manifest.ts'
import { CAPTURED_WIRE_VAULT_MAX_BYTES } from '../../run-safety-budgets.ts'
import type { LabExternalServicesHost } from './lab-external-host.ts'
import { validateRecipeCanaryPartition } from './seed-clean-twin-guard.ts'
import { mintRecipeParams } from './seed-param-minter.ts'
import type { SeedExplorePort } from './seed-synthesizer.ts'
import type { SeedExploreObservation } from './seed-symbolic-recorder.ts'

export type SeedApplyDriftReason =
  | 'RECIPE_JSON_INVALID'
  | 'PIN_MISMATCH'
  | 'REF_UNRESOLVED'
  | 'ORIGIN_NOT_ALLOWED'
  | 'TRANSPORT_FAILED'
  | 'RESPONSE_BODY_OVER_CEILING'
  | 'STATUS_MISMATCH'
  | 'EXPECT_CONTAINS_MISSING'
  | 'CAPTURE_UNRESOLVED'
  | 'CAPTURE_REDEFINED'
  | 'EXT_MOCK_UNKNOWN'
  | 'EXEC_DENIED'
  | 'EXEC_SERVICE_NOT_PERMITTED'
  | 'EXEC_EXIT_MISMATCH'
  | 'BROWSER_UNAVAILABLE'
  | 'BROWSER_FAILED'
  | 'PRINCIPAL_COLLISION'
  | 'AUTH_INDISTINGUISHABLE'
  | 'READBACK_NOT_OWNER'
  | 'FINITE_USE_MUTATING_READBACK'
  | 'MANIFEST_MARKER_LEAK'
  | 'GENERATION_EXISTS'
  | 'GENERATION_MISMATCH'

/** Typed apply / verify / publish drift. Messages name the JSON path and status, never a secret or body. */
export class SeedApplyDriftError extends Error {
  readonly code = 'SEED_RECIPE_DRIFT' as const
  readonly stage: SeedRecipeDriftStage
  readonly reason: SeedApplyDriftReason
  readonly path: string
  constructor(
    stage: SeedRecipeDriftStage,
    reason: SeedApplyDriftReason,
    path: string,
    detail: string,
  ) {
    super(`${reason} at ${path}: ${detail}`)
    this.name = 'SeedApplyDriftError'
    this.stage = stage
    this.reason = reason
    this.path = path
  }
}

export type SeedRecipePin = SeedRecipe['pin']
type BrowserStep = Extract<SeedRecipeStep, { kind: 'browser' }>
export type SeedBrowserAction = BrowserStep['actions'][number]
export interface SeedCookie {
  readonly name: string
  readonly value: string
}

/** `container_exec` permission: `--allow-exec` grants named services; the runner is bounded by the operator signal. */
export type SeedContainerExecPort =
  | {
      readonly kind: 'allowed'
      readonly services: ReadonlySet<string>
      run(req: {
        service: string
        argv: readonly string[]
        signal: AbortSignal
      }): Promise<{ exitCode: number }>
    }
  | { readonly kind: 'denied'; readonly reason: string }

/** Optional deterministic browser hook for SPA-only onboarding; absent hooks fail browser steps closed. */
export type SeedBrowserPort =
  | {
      readonly kind: 'available'
      run(req: {
        as: string
        actions: readonly SeedBrowserAction[]
        cookies: readonly SeedCookie[]
        signal: AbortSignal
      }): Promise<
        { kind: 'completed'; cookies: readonly SeedCookie[] } | { kind: 'failed'; detail: string }
      >
    }
  | { readonly kind: 'unavailable'; readonly reason: string }

export interface SeedApplyInput {
  /** Raw `seed-recipe.json` bytes; `recipeSha256` is computed over exactly these bytes. */
  readonly recipeText: string
  /** Per-apply HMAC key (distinct per vulnerable target / clean twin). */
  readonly applyKey: string
  /** Pin the host observed for the tree / compose / registry images it is about to seed. */
  readonly observedPin: SeedRecipePin
  /** Origin relative recipe paths resolve against. */
  readonly baseOrigin: string
  /** `$ref(origin:<service>)` targets; together with `baseOrigin` the only origins a recipe may reach. */
  readonly origins: ReadonlyMap<string, string>
  readonly extHost: LabExternalServicesHost
  readonly containerExec: SeedContainerExecPort
  readonly browser: SeedBrowserPort
  /** Operator boot / run signal bounding every request, exec, and browser step. */
  readonly signal: AbortSignal
}

export type SeedApplyCounter =
  | 'seed.apply.private_canaries_minted'
  | 'seed.apply.llm_calls'
  | 'seed.apply.steps_executed'
const EMPTY_APPLY_COUNTERS: Readonly<Record<SeedApplyCounter, number>> = {
  'seed.apply.private_canaries_minted': 0,
  'seed.apply.llm_calls': 0,
  'seed.apply.steps_executed': 0,
}

/** Live apply state consumed by `seed-verify.ts` and the orchestrator; never persisted as-is. */
export interface SeedApplyState {
  readonly recipe: SeedRecipe
  readonly recipeSha256: string
  readonly minted: ReadonlyMap<string, string>
  readonly captures: Map<string, string>
  readonly extCaptures: Map<string, string>
  readonly smtpLinks: Map<string, string>
  /** Cookie jar per persona handle; `null` is the anonymous step session. */
  readonly jars: Map<string | null, Map<string, string>>
  readonly baseOrigin: string
  readonly origins: ReadonlyMap<string, string>
  readonly allowedOrigins: ReadonlySet<string>
  readonly extHost: LabExternalServicesHost
  readonly signal: AbortSignal
  readonly counters: Readonly<Record<SeedApplyCounter, number>>
}

export function seedDrift(
  stage: SeedRecipeDriftStage,
  reason: SeedApplyDriftReason,
  path: string,
  detail: string,
): SeedApplyDriftError {
  return new SeedApplyDriftError(stage, reason, path, detail)
}

// ------------------------------------------------------------------------------------------------ $ref resolution

const REF_SLOT_RE = /\$ref\([a-z_]+:[A-Za-z0-9_.:-]+\)/g

/** Live value of one `$ref(…)` slot, or `null` when the referenced capture / origin does not exist (yet). */
function resolveRef(state: SeedApplyState, raw: string, path: string): string | null {
  const [entry] = collectRecipeRefs(raw, path)
  if (!entry) return null
  const { ref } = entry
  switch (ref.kind) {
    case 'mint':
      return state.minted.get(ref.raw) ?? null
    case 'capture':
      return state.captures.get(ref.path) ?? null
    case 'ext':
      return state.extCaptures.get(ref.path) ?? null
    case 'smtp_link':
      return state.smtpLinks.get(ref.path) ?? null
    case 'origin':
      return state.origins.get(ref.path) ?? null
    default:
      return assertNever(ref, 'Unhandled seed ref kind')
  }
}

/** Single-pass interpolation (resolved values are never re-scanned); `null` when any slot is unresolved. */
export function tryInterpolate(state: SeedApplyState, value: string, path: string): string | null {
  let unresolved = false
  const out = value.replace(REF_SLOT_RE, raw => {
    const resolved = resolveRef(state, raw, path)
    if (resolved === null) unresolved = true
    return resolved ?? ''
  })
  return unresolved ? null : out
}

export function interpolate(
  state: SeedApplyState,
  value: string,
  path: string,
  stage: SeedRecipeDriftStage,
): string {
  const out = tryInterpolate(state, value, path)
  if (out === null)
    throw seedDrift(stage, 'REF_UNRESOLVED', path, 'a $ref slot has no live value at this point')
  return out
}

function interpolateJson(state: SeedApplyState, node: unknown, path: string): unknown {
  if (typeof node === 'string') return interpolate(state, node, path, 'step')
  if (Array.isArray(node))
    return node.map((item, i) => interpolateJson(state, item, `${path}[${i}]`))
  if (node === null || typeof node !== 'object') return node
  return Object.fromEntries(
    Object.entries(node).map(([k, v]) => [k, interpolateJson(state, v, `${path}.${k}`)]),
  )
}

export function resolveSeedUrl(
  state: SeedApplyState,
  target: string,
  path: string,
  stage: SeedRecipeDriftStage,
): URL {
  let url: URL
  try {
    url = new URL(target, state.baseOrigin)
  } catch {
    throw seedDrift(stage, 'ORIGIN_NOT_ALLOWED', path, 'request target is not a valid URL')
  }
  if (!state.allowedOrigins.has(url.origin))
    throw seedDrift(stage, 'ORIGIN_NOT_ALLOWED', path, `${url.origin} is not a declared lab origin`)
  return url
}

// ------------------------------------------------------------------------------------------------ JSON captures

export type JsonPointerRead = { found: true; value: unknown } | { found: false }

export function readJsonPointer(doc: unknown, pointer: string): JsonPointerRead {
  if (pointer === '') return { found: true, value: doc }
  let node: unknown = doc
  for (const token of pointer.slice(1).split('/')) {
    const key = token.replaceAll('~1', '/').replaceAll('~0', '~')
    if (node === null || typeof node !== 'object' || !Object.hasOwn(node, key))
      return { found: false }
    node = (node as Record<string, unknown>)[key]
  }
  return { found: true, value: node }
}

export function parseJsonBody(text: string, path: string, stage: SeedRecipeDriftStage): unknown {
  try {
    return JSON.parse(text) as unknown
  } catch {
    throw seedDrift(stage, 'CAPTURE_UNRESOLVED', path, 'response body is not JSON')
  }
}

/** Scalar at `pointer`, stringified; objects / arrays / missing pointers fail closed. */
export function captureScalar(
  doc: unknown,
  pointer: string,
  path: string,
  stage: SeedRecipeDriftStage,
): string {
  const read = readJsonPointer(doc, pointer)
  if (
    read.found &&
    (typeof read.value === 'string' ||
      typeof read.value === 'number' ||
      typeof read.value === 'boolean')
  )
    return String(read.value)
  throw seedDrift(stage, 'CAPTURE_UNRESOLVED', path, `no scalar at JSON pointer ${pointer}`)
}

/** Records `name -> scalar` captures; a capture name is defined exactly once per apply. */
export function recordCaptures(
  target: Map<string, string>,
  doc: unknown,
  captures: Readonly<Record<string, string>>,
  path: string,
  stage: SeedRecipeDriftStage,
): void {
  for (const [name, pointer] of Object.entries(captures)) {
    if (target.has(name))
      throw seedDrift(stage, 'CAPTURE_REDEFINED', `${path}.capture.${name}`, 'capture name reused')
    target.set(name, captureScalar(doc, pointer, `${path}.capture.${name}`, stage))
  }
}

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
}

function jarOf(state: SeedApplyState, handle: string | null): Map<string, string> {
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

export function personaHeaders(
  state: SeedApplyState,
  handle: string,
  mode: 'bootstrap' | 'strict',
  stage: SeedRecipeDriftStage,
): Record<string, string> {
  const index = state.recipe.personas.findIndex(p => p.handle === handle)
  const persona = state.recipe.personas[index]
  const out: Record<string, string> = {}
  for (const [name, value] of Object.entries(persona?.extraHeaders ?? {})) {
    const path = `$.personas[${index}].extraHeaders.${name}`
    const resolved =
      mode === 'strict'
        ? interpolate(state, value, path, stage)
        : tryInterpolate(state, value, path)
    if (resolved !== null) out[name] = resolved
  }
  return out
}

async function readBoundedText(res: Response, req: SeedRequest): Promise<string> {
  const reader = res.body?.getReader()
  if (!reader) return ''
  const chunks: Uint8Array[] = []
  let total = 0
  for (;;) {
    const { done, value } = await reader.read()
    if (done) break
    total += value.byteLength
    if (total > CAPTURED_WIRE_VAULT_MAX_BYTES) {
      await reader.cancel()
      throw seedDrift(
        req.stage,
        'RESPONSE_BODY_OVER_CEILING',
        req.path,
        `response body exceeded CAPTURED_WIRE_VAULT_MAX_BYTES (${CAPTURED_WIRE_VAULT_MAX_BYTES})`,
      )
    }
    chunks.push(value)
  }
  return Buffer.concat(chunks).toString('utf8')
}

/** The one seed HTTP primitive: allowlisted origin, manual redirects, bounded body, per-persona cookie jar. */
export async function sendSeedRequest(
  state: SeedApplyState,
  req: SeedRequest,
): Promise<SeedResponse> {
  const url = resolveSeedUrl(
    state,
    interpolate(state, req.target, req.path, req.stage),
    req.path,
    req.stage,
  )
  const headers: Record<string, string> = {}
  const jar = req.identity.kind === 'persona' ? jarOf(state, req.identity.handle) : null
  if (req.identity.kind === 'persona' && req.identity.handle !== null)
    Object.assign(
      headers,
      personaHeaders(state, req.identity.handle, req.identity.headers, req.stage),
    )
  for (const [name, value] of Object.entries(req.headers))
    headers[name] = interpolate(state, value, `${req.path}.headers.${name}`, req.stage)
  const cookie = jar ? cookieHeaderOf(jar) : null
  if (cookie !== null) headers.cookie = cookie
  let body: string | null = null
  if (req.body !== null) {
    body = JSON.stringify(interpolateJson(state, req.body.json, `${req.path}.body`))
    if (!Object.keys(headers).some(h => h.toLowerCase() === 'content-type'))
      headers['content-type'] = 'application/json'
  }
  let res: Response
  try {
    res = await fetch(url, {
      method: req.method,
      headers,
      body,
      redirect: 'manual',
      signal: state.signal,
    })
  } catch (err) {
    const cause = err instanceof Error ? err.message : String(err)
    throw seedDrift(
      req.stage,
      'TRANSPORT_FAILED',
      req.path,
      `${req.method} ${url.origin}: ${cause}`,
    )
  }
  if (jar) storeSetCookies(jar, res.headers.getSetCookie())
  const resHeaders = Object.fromEntries(res.headers)
  return { status: res.status, headers: resHeaders, text: await readBoundedText(res, req) }
}

export function expectStatus(
  res: SeedResponse,
  expected: number,
  path: string,
  stage: SeedRecipeDriftStage,
): void {
  if (res.status !== expected)
    throw seedDrift(stage, 'STATUS_MISMATCH', path, `expected HTTP ${expected}, got ${res.status}`)
}

export function expectContains(
  state: SeedApplyState,
  res: SeedResponse,
  needles: readonly string[],
  path: string,
  stage: SeedRecipeDriftStage,
): void {
  needles.forEach((needle, i) => {
    const at = `${path}.expectContains[${i}]`
    if (!res.text.includes(interpolate(state, needle, at, stage)))
      throw seedDrift(
        stage,
        'EXPECT_CONTAINS_MISSING',
        at,
        'expected text absent from the response',
      )
  })
}

// ------------------------------------------------------------------------------------------------ steps

/** Host capture view of one external mock; `ext_mock` captures are JSON pointers into it. */
function extMockView(state: SeedApplyState, mock: string, path: string): unknown {
  const host = state.extHost
  switch (mock) {
    case 'smtp': {
      const mails = host.smtp.list({}).map(m => ({
        seq: m.seq,
        from: m.mailFrom,
        to: m.rcptTo,
        subject: m.subject,
        links: host.smtp.extractLinks(m.seq),
      }))
      const latest = mails.at(-1) ?? null
      return { count: mails.length, mails, latest, links: latest?.links ?? [] }
    }
    case 'oidc': {
      const subjects: Record<string, { sub: string; email: string }> = {}
      for (const { handle } of state.recipe.personas) {
        const email = state.minted.get(`$ref(mint:email:${handle})`)
        if (email === undefined) continue
        host.oidc.upsertSubject(handle, { email, email_verified: true, preferred_username: handle })
        subjects[handle] = { sub: handle, email }
      }
      return { issuer: host.oidc.issuer, subjects }
    }
    case 'http': {
      const exchanges = host.http
        .exchanges(null)
        .map(e => ({ seq: e.seq, method: e.method, path: e.path }))
      return { count: exchanges.length, exchanges }
    }
    default:
      throw seedDrift(
        'step',
        'EXT_MOCK_UNKNOWN',
        `${path}.mock`,
        'mock must be smtp, oidc, or http',
      )
  }
}

function resolveBrowserAction(
  state: SeedApplyState,
  action: SeedBrowserAction,
  path: string,
): SeedBrowserAction {
  switch (action.op) {
    case 'goto': {
      const url = interpolate(state, action.url, `${path}.url`, 'step')
      return { op: 'goto', url: resolveSeedUrl(state, url, `${path}.url`, 'step').href }
    }
    case 'fill':
      return {
        op: 'fill',
        selector: interpolate(state, action.selector, `${path}.selector`, 'step'),
        value: interpolate(state, action.value, `${path}.value`, 'step'),
      }
    case 'click':
    case 'wait_for':
      return {
        op: action.op,
        selector: interpolate(state, action.selector, `${path}.selector`, 'step'),
      }
    default:
      return assertNever(action, 'Unhandled seed browser action')
  }
}

async function runContainerExec(
  state: SeedApplyState,
  exec: SeedContainerExecPort,
  step: Extract<SeedRecipeStep, { kind: 'container_exec' }>,
  path: string,
  tap: SeedStepTap,
): Promise<void> {
  switch (exec.kind) {
    case 'denied':
      throw seedDrift(
        'step',
        'EXEC_DENIED',
        path,
        `container_exec requires --allow-exec (${exec.reason})`,
      )
    case 'allowed': {
      if (!exec.services.has(step.service))
        throw seedDrift(
          'step',
          'EXEC_SERVICE_NOT_PERMITTED',
          `${path}.service`,
          'service not exec-permitted',
        )
      const argv = step.argv.map((arg, i) => interpolate(state, arg, `${path}.argv[${i}]`, 'step'))
      const { exitCode } = await exec.run({ service: step.service, argv, signal: state.signal })
      tap({ status: null, exitCode, headers: {}, body: '' })
      if (exitCode !== step.expectExit)
        throw seedDrift(
          'step',
          'EXEC_EXIT_MISMATCH',
          path,
          `expected exit ${step.expectExit}, got ${exitCode}`,
        )
      return
    }
    default:
      return assertNever(exec, 'Unhandled container exec permission')
  }
}

async function runBrowser(
  state: SeedApplyState,
  browser: SeedBrowserPort,
  step: BrowserStep,
  path: string,
): Promise<void> {
  switch (browser.kind) {
    case 'unavailable':
      throw seedDrift('step', 'BROWSER_UNAVAILABLE', path, browser.reason)
    case 'available': {
      const actions = step.actions.map((a, i) =>
        resolveBrowserAction(state, a, `${path}.actions[${i}]`),
      )
      const jar = jarOf(state, step.as)
      const cookies = [...jar].map(([name, value]) => ({ name, value }))
      const out = await browser.run({ as: step.as, actions, cookies, signal: state.signal })
      if (out.kind === 'failed') throw seedDrift('step', 'BROWSER_FAILED', path, out.detail)
      for (const { name, value } of out.cookies) jar.set(name, value)
      return
    }
    default:
      return assertNever(browser, 'Unhandled seed browser availability')
  }
}

/** Raw wire fact of one executed step, tapped BEFORE its expectations run (exploration shows it on drift too). */
type SeedStepFact = Omit<Extract<SeedExploreObservation, { kind: 'completed' }>, 'kind' | Secrets>
type Secrets = 'minted' | 'captured' | 'cookies'
type SeedStepTap = (fact: SeedStepFact) => void

/** The one step executor: `applySeedRecipe` runs every recipe step through it, `createSeedExploreSession` one probe. */
async function runStep(
  state: SeedApplyState,
  input: Pick<SeedApplyInput, 'containerExec' | 'browser'>,
  step: SeedRecipeStep,
  index: number,
  tap: SeedStepTap,
): Promise<void> {
  const path = `$.steps[${index}]`
  switch (step.kind) {
    case 'ext_mock': {
      const view = extMockView(state, step.mock, path)
      tap({ status: null, exitCode: null, headers: {}, body: JSON.stringify(view) })
      recordCaptures(state.extCaptures, view, step.capture, path, 'step')
      if (step.mock !== 'smtp') return
      for (const name of Object.keys(step.capture)) {
        const link = state.extCaptures.get(name)
        if (link !== undefined) state.smtpLinks.set(name, link)
      }
      return
    }
    case 'http':
    case 'assert': {
      const res = await sendSeedRequest(state, {
        identity: { kind: 'persona', handle: step.as, headers: 'bootstrap' },
        method: step.method,
        target: step.path,
        headers: step.kind === 'http' ? (step.headers ?? {}) : {},
        body: step.kind === 'http' && step.body !== undefined ? { json: step.body } : null,
        path,
        stage: 'step',
      })
      tap({ status: res.status, exitCode: null, headers: res.headers, body: res.text })
      expectStatus(res, step.expectStatus, path, 'step')
      if (step.kind === 'assert')
        return expectContains(state, res, step.expectContains, path, 'step')
      if (step.capture)
        recordCaptures(
          state.captures,
          parseJsonBody(res.text, path, 'step'),
          step.capture,
          path,
          'step',
        )
      return
    }
    case 'container_exec':
      return runContainerExec(state, input.containerExec, step, path, tap)
    case 'browser':
      return runBrowser(state, input.browser, step, path)
    default:
      return assertNever(step, 'Unhandled seed step kind')
  }
}

// ------------------------------------------------------------------------------------------------ entry

function assertPinMatches(recipePin: SeedRecipePin, observed: SeedRecipePin): void {
  const keys = new Set([...Object.keys(recipePin), ...Object.keys(observed)])
  for (const key of [...keys].sort()) {
    const a: unknown = Reflect.get(recipePin, key)
    const b: unknown = Reflect.get(observed, key)
    if (canonicalJson(a) !== canonicalJson(b))
      throw seedDrift(
        'pin',
        'PIN_MISMATCH',
        `$.pin.${key}`,
        'recipe pin differs from the observed lab input',
      )
  }
}

function originOf(value: string, path: string): string {
  try {
    return new URL(value).origin
  } catch {
    throw seedDrift('pin', 'ORIGIN_NOT_ALLOWED', path, 'declared lab origin is not a valid URL')
  }
}

function declaredOrigins(input: Pick<SeedApplyInput, 'baseOrigin' | 'origins'>): Set<string> {
  return new Set([
    originOf(input.baseOrigin, '$baseOrigin'),
    ...[...input.origins].map(([name, value]) => originOf(value, `$origins.${name}`)),
  ])
}

/**
 * Validates, mints, and executes `seed-recipe.json` against the lab. Every contract check (schema, secret-free gate,
 * canary partition, pin) runs before the first mutation; any failure throws a typed `SEED_RECIPE_DRIFT`.
 */
export async function applySeedRecipe(input: SeedApplyInput): Promise<SeedApplyState> {
  let raw: unknown
  try {
    raw = JSON.parse(input.recipeText) as unknown
  } catch {
    throw seedDrift('pin', 'RECIPE_JSON_INVALID', '$', 'seed-recipe.json is not valid JSON')
  }
  // parseSeedRecipe = strict schema + declaration closure + assertRecipeSecretFree.
  const recipe = parseSeedRecipe(raw)
  validateRecipeCanaryPartition(recipe)
  assertPinMatches(recipe.pin, input.observedPin)
  const recipeSha256 = createHash('sha256').update(input.recipeText).digest('hex')
  const minted = mintRecipeParams(recipe, { applyKey: input.applyKey, recipeSha256 })
  const canaries = new Set(
    collectRecipeRefs(recipe)
      .filter(({ ref }) => ref.kind === 'mint' && ref.mint.kind === 'canary')
      .map(({ ref }) => ref.raw),
  )
  const allowedOrigins = declaredOrigins(input)
  const counters = { ...EMPTY_APPLY_COUNTERS, 'seed.apply.private_canaries_minted': canaries.size }
  const state: SeedApplyState = {
    recipe,
    recipeSha256,
    minted,
    captures: new Map(),
    extCaptures: new Map(),
    smtpLinks: new Map(),
    jars: new Map(),
    baseOrigin: input.baseOrigin,
    origins: input.origins,
    allowedOrigins,
    extHost: input.extHost,
    signal: input.signal,
    counters,
  }
  for (const [index, step] of recipe.steps.entries()) {
    await runStep(state, input, step, index, () => undefined)
    counters['seed.apply.steps_executed'] += 1
  }
  return state
}

// ------------------------------------------------------------------------------------------------ exploration

/** Live lab handles (and their host-observed pin) a dirty-stack exploration probes: the same an apply seeds. */
export type SeedExploreLabInput = Pick<
  SeedApplyInput,
  'observedPin' | 'baseOrigin' | 'origins' | 'extHost' | 'containerExec' | 'browser'
>

/**
 * Step-by-step dirty-stack `SeedExplorePort` for `kovo seed synthesize`: jars and captures accumulate across probes, each
 * probe runs through the SAME {@link runStep} executor `applySeedRecipe` uses, and a session-scoped mint key keeps every
 * `$ref(mint:…)` slot stable. Resolved / observed secrets are returned for the recorder's needles; drift is observed.
 */
export function createSeedExploreSession(lab: SeedExploreLabInput): SeedExplorePort {
  const hex32 = (): string => randomBytes(32).toString('hex')
  const applyKey = hex32()
  const session = {
    ...lab,
    captures: new Map<string, string>(),
    extCaptures: new Map<string, string>(),
    smtpLinks: new Map<string, string>(),
    jars: new Map<string | null, Map<string, string>>(),
    minted: new Map<string, string>(),
    allowedOrigins: declaredOrigins(lab),
    recipeSha256: hex32(),
    counters: { ...EMPTY_APPLY_COUNTERS },
  }
  const { captures, extCaptures: ext, smtpLinks: smtp_link, jars, minted, recipeSha256 } = session
  const secrets = () => ({
    minted: [...minted].map(([ref, value]) => ({ ref, value })),
    captured: Object.entries({ capture: captures, ext, smtp_link }).flatMap(([kind, values]) =>
      [...values].map(([name, value]) => ({ ref: `$ref(${kind}:${name})`, value })),
    ),
    cookies: [...jars.values()].flatMap(jar => [...jar].map(([name, value]) => ({ name, value }))),
  })
  return {
    async runStep({ step, draft, signal }) {
      const recipe: SeedRecipe = { version: 1, pin: lab.observedPin, ...draft, steps: [step] }
      for (const [ref, value] of mintRecipeParams(recipe, { applyKey, recipeSha256 }))
        if (!minted.has(ref)) minted.set(ref, value)
      let fact: SeedStepFact = { status: null, exitCode: null, headers: {}, body: '' }
      try {
        await runStep({ ...session, recipe, signal }, lab, step, 0, tapped => (fact = tapped))
      } catch (err) {
        if (!(err instanceof SeedApplyDriftError || err instanceof SeedRecipeDriftError)) throw err
        const site = { stage: err.stage, reason: err.reason, path: err.path, detail: err.message }
        return { kind: 'drift', site, body: fact.body, ...secrets() }
      }
      return { kind: 'completed', ...fact, ...secrets() }
    },
  }
}
