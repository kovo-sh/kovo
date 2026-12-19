/**
 * c57 M3 deterministic `$0` seed-recipe executor (edge `E2`).
 *
 * Validates `seed-recipe.json` (strict schema + secret-free gate, clean-twin canary partition, input-only pin) BEFORE
 * any mutation, mints every `$ref(mint:…)` slot from `(applyKey, recipeSha256)`, then executes the typed `steps` in
 * order against the lab: `ext_mock` (in-process `LabExternalServicesHost` control + capture views), `http` / `assert`
 * (per-persona session jar + header carriers, `$ref` interpolation, JSON-pointer captures), `container_exec` (structured argv inside an
 * operator-permitted service, bounded by the operator signal), and `browser` (optional deterministic hook).
 *
 * This module never writes a file and never calls a model: it returns an in-memory {@link SeedApplyState} that
 * `seed-verify.ts` checks and `lab-seed-orchestrator.ts` publishes atomically only after verification passes. It must
 * stay free of `src/server/engine/**` and LLM-provider imports (pinned by `tests/seed-apply-verify-loopback.test.ts`).
 * CSRF tokens are recipe-declared slots — `$ref(capture:…)` for body-issued tokens, `$ref(cookie:[<persona>:]<name>)`
 * for double-submit cookies the recipe names explicitly — never name-matched cookies.
 */
import { createHash, randomBytes } from 'node:crypto'
import {
  collectRecipeRefs,
  parseSeedRecipe,
  type SeedRecipe,
  type SeedRecipeDriftStage,
  SeedRecipeDriftError,
  type SeedRecipeStep,
  type SeedRef,
} from '../../../domain/seed-recipe.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { canonicalJson } from '../../core/scope/policy-manifest.ts'
import { CAPTURED_WIRE_VAULT_MAX_BYTES } from '../../run-safety-budgets.ts'
import {
  describeSentCarriers,
  parseJsonBody,
  recordCaptures,
  SeedApplyDriftError,
  seedDrift,
} from './seed-apply-drift.ts'
import type { LabExternalServicesHost } from './lab-external-host.ts'
import { oidcSeedView } from './seed-oidc-view.ts'
import { validateRecipeCanaryPartition } from './seed-clean-twin-guard.ts'
import { mintRecipeParams } from './seed-param-minter.ts'
import type { SeedExplorePort } from './seed-synthesizer.ts'
import type { SeedExploreObservation } from './seed-symbolic-recorder.ts'

export {
  captureScalar,
  type JsonPointerRead,
  parseJsonBody,
  readJsonPointer,
  recordCaptures,
  SeedApplyDriftError,
  type SeedApplyDriftReason,
  seedDrift,
} from './seed-apply-drift.ts'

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
  /** Header carriers per persona, learned like cookies from its completed steps (see `bindPersonaSession`). */
  readonly headerJars: Map<string, Map<string, string>>
  readonly baseOrigin: string
  readonly origins: ReadonlyMap<string, string>
  readonly allowedOrigins: ReadonlySet<string>
  readonly extHost: LabExternalServicesHost
  readonly signal: AbortSignal
  readonly counters: Readonly<Record<SeedApplyCounter, number>>
}

// ------------------------------------------------------------------------------------------------ $ref resolution

const REF_SLOT_RE = /\$ref\([a-z_]+:[A-Za-z0-9_.:-]+\)/g

/**
 * Session jar a persona-less `$ref(cookie:<name>)` slot reads: the jar of the persona (or anonymous `null`) session the
 * slot's request / action rides, or none (bare probes, container exec) — only `$ref(cookie:<persona>:<name>)` resolves.
 */
export type SeedRefJar =
  | { readonly kind: 'persona'; readonly handle: string | null }
  | { readonly kind: 'none'; readonly reason: string }

type RefResolution = { ok: true; value: string } | { ok: false; detail: string }
const UNRESOLVED: RefResolution = {
  ok: false,
  detail: 'a $ref slot has no live value at this point',
}
const found = (value: string | undefined): RefResolution =>
  value === undefined ? UNRESOLVED : { ok: true, value }

/** Live named jar cookie; when absent, the diagnostic names the jar and the cookie NAMES it holds (never values). */
function resolveCookieRef(
  state: SeedApplyState,
  ref: Extract<SeedRef, { kind: 'cookie' }>,
  jar: SeedRefJar,
): RefResolution {
  if (ref.persona === null && jar.kind === 'none')
    return { ok: false, detail: `${ref.raw} names no persona and ${jar.reason} has no session jar` }
  const handle = ref.persona ?? (jar.kind === 'persona' ? jar.handle : null)
  const label = handle === null ? 'the anonymous session' : `persona ${handle}`
  const cookies = state.jars.get(handle)
  const value = cookies?.get(ref.name)
  if (value !== undefined) return { ok: true, value }
  const held = [...(cookies?.keys() ?? [])].sort().join(', ') || 'no cookies'
  return {
    ok: false,
    detail: `cookie ${ref.name} is absent from ${label}'s jar (holds: ${held}); a prior step must Set-Cookie it`,
  }
}

/** Live value of one `$ref(…)` slot, or the reason it has none (yet). */
function resolveRef(
  state: SeedApplyState,
  raw: string,
  path: string,
  jar: SeedRefJar,
): RefResolution {
  const [entry] = collectRecipeRefs(raw, path)
  if (!entry) return UNRESOLVED
  const { ref } = entry
  switch (ref.kind) {
    case 'mint':
      return found(state.minted.get(ref.raw))
    case 'capture':
      return found(state.captures.get(ref.path))
    case 'ext':
      return found(state.extCaptures.get(ref.path))
    case 'smtp_link':
      return found(state.smtpLinks.get(ref.path))
    case 'origin':
      return found(state.origins.get(ref.path))
    case 'cookie':
      return resolveCookieRef(state, ref, jar)
    default:
      return assertNever(ref, 'Unhandled seed ref kind')
  }
}

/** Single-pass interpolation (resolved values are never re-scanned); the first unresolved slot's reason otherwise. */
function interpolateSlots(
  state: SeedApplyState,
  value: string,
  path: string,
  jar: SeedRefJar,
): RefResolution {
  let failure: RefResolution | null = null
  const out = value.replace(REF_SLOT_RE, raw => {
    const resolved = resolveRef(state, raw, path, jar)
    if (resolved.ok) return resolved.value
    failure ??= resolved
    return ''
  })
  return failure ?? { ok: true, value: out }
}

/** Interpolated `value`, or `null` when any slot is unresolved. */
export function tryInterpolate(
  state: SeedApplyState,
  value: string,
  path: string,
  jar: SeedRefJar,
): string | null {
  const out = interpolateSlots(state, value, path, jar)
  return out.ok ? out.value : null
}

export function interpolate(
  state: SeedApplyState,
  value: string,
  path: string,
  stage: SeedRecipeDriftStage,
  jar: SeedRefJar,
): string {
  const out = interpolateSlots(state, value, path, jar)
  if (!out.ok) throw seedDrift(stage, 'REF_UNRESOLVED', path, out.detail)
  return out.value
}

function interpolateJson(
  state: SeedApplyState,
  node: unknown,
  path: string,
  stage: SeedRecipeDriftStage,
  jar: SeedRefJar,
): unknown {
  if (typeof node === 'string') return interpolate(state, node, path, stage, jar)
  if (Array.isArray(node))
    return node.map((item, i) => interpolateJson(state, item, `${path}[${i}]`, stage, jar))
  if (node === null || typeof node !== 'object') return node
  return Object.fromEntries(
    Object.entries(node).map(([k, v]) => [
      k,
      interpolateJson(state, v, `${path}.${k}`, stage, jar),
    ]),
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
): Record<string, string> {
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
        : tryInterpolate(state, value, path, jar)
    if (resolved !== null) setHeader(out, name, resolved)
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
  const scope: SeedRefJar =
    req.identity.kind === 'persona'
      ? { kind: 'persona', handle: req.identity.handle }
      : { kind: 'none', reason: 'a bare (jar-less) request' }
  const url = resolveSeedUrl(
    state,
    interpolate(state, req.target, req.path, req.stage, scope),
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
  for (const [name, value] of Object.entries(req.headers)) {
    const at = `${req.path}.headers.${name}`
    setHeader(headers, name, interpolate(state, value, at, req.stage, scope))
  }
  const cookie = jar ? cookieHeaderOf(jar) : null
  if (cookie !== null) setHeader(headers, 'cookie', cookie)
  const sentCookies = [...(jar ?? [])].map(([name]) => name)
  let body: string | null = null
  if (req.body !== null) {
    body = JSON.stringify(
      interpolateJson(state, req.body.json, `${req.path}.body`, req.stage, scope),
    )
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
  const sent = {
    cookies: sentCookies,
    headers: Object.keys(headers)
      .map(h => h.toLowerCase())
      .filter(h => h !== 'cookie'),
  }
  return { status: res.status, headers: resHeaders, text: await readBoundedText(res, req), sent }
}

export function expectStatus(
  res: SeedResponse,
  expected: number,
  path: string,
  stage: SeedRecipeDriftStage,
): void {
  if (res.status === expected) return
  // Raw host fact: which carriers rode the request (a whoami / readback sends ONLY the persona jar + extraHeaders).
  throw seedDrift(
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
): void {
  needles.forEach((needle, i) => {
    const at = `${path}.expectContains[${i}]`
    if (!res.text.includes(interpolate(state, needle, at, stage, jar)))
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
    case 'oidc':
      return oidcSeedView(host, state.recipe.personas, handle =>
        state.minted.get(`$ref(mint:email:${handle})`),
      )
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
  jar: SeedRefJar,
): SeedBrowserAction {
  const at = (field: string, value: string): string =>
    interpolate(state, value, `${path}.${field}`, 'step', jar)
  switch (action.op) {
    case 'goto':
      return {
        op: 'goto',
        url: resolveSeedUrl(state, at('url', action.url), `${path}.url`, 'step').href,
      }
    case 'fill':
      return {
        op: 'fill',
        selector: at('selector', action.selector),
        value: at('value', action.value),
      }
    case 'click':
    case 'wait_for':
      return { op: action.op, selector: at('selector', action.selector) }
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
      const jar: SeedRefJar = { kind: 'none', reason: 'container_exec' }
      const argv = step.argv.map((arg, i) =>
        interpolate(state, arg, `${path}.argv[${i}]`, 'step', jar),
      )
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
        resolveBrowserAction(state, a, `${path}.actions[${i}]`, {
          kind: 'persona',
          handle: step.as,
        }),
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

type HttpStep = Extract<SeedRecipeStep, { kind: 'http' }>

/** The one declared persona whose minted credential slots (`$ref(mint:secret|email:<handle>)`) `step` carries. */
function credentialOwnerOf(state: SeedApplyState, step: HttpStep, path: string): string | null {
  const owners = new Set<string>()
  const request = { path: step.path, headers: step.headers ?? {}, body: step.body ?? null }
  for (const { ref } of collectRecipeRefs(request, path))
    if (ref.kind === 'mint' && ref.mint.kind !== 'canary') owners.add(ref.mint.handle)
  const [owner] = owners
  if (owners.size !== 1 || owner === undefined) return null
  return state.recipe.personas.some(p => p.handle === owner) ? owner : null
}

// Persona session binding after a completed `http` step (one executor: exploration == clean replay): an anonymous
// sign-in carrying ONE persona's minted credentials moves the anonymous jar into that persona's jar; a persona step
// header echoing an app-issued `$ref(capture|ext:…)` token becomes that persona's carrier (later steps, whoami).
function bindPersonaSession(state: SeedApplyState, step: HttpStep, path: string): void {
  if (step.as === null) {
    const owner = credentialOwnerOf(state, step, path)
    const anonymous = state.jars.get(null)
    if (owner === null || anonymous === undefined || anonymous.size === 0) return
    const jar = jarOf(state, owner)
    for (const [name, value] of anonymous) jar.set(name, value)
    anonymous.clear()
    return
  }
  for (const [name, template] of Object.entries(step.headers ?? {})) {
    const at = `${path}.headers.${name}`
    const appIssued = collectRecipeRefs(template, at).some(
      ({ ref }) => ref.kind === 'capture' || ref.kind === 'ext',
    )
    if (!appIssued) continue
    let carriers = state.headerJars.get(step.as)
    if (carriers === undefined) state.headerJars.set(step.as, (carriers = new Map()))
    const value = interpolate(state, template, at, 'step', { kind: 'persona', handle: step.as })
    carriers.set(name.toLowerCase(), value)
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
      if (step.kind === 'http') bindPersonaSession(state, step, path)
      if (step.kind === 'assert')
        return expectContains(state, res, step.expectContains, path, 'step', {
          kind: 'persona',
          handle: step.as,
        })
      if (step.capture)
        recordCaptures(state.captures, parseJsonBody(res, path, 'step'), step.capture, path, 'step')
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

/**
 * The pin fields an apply compares. A work-tree pin (`baseTreeSha256`, optional patch overlay) must equal the
 * observation key for key, so an observation without a work-tree hash can never satisfy it. A `lab_inputs` pin (a
 * recipe committed inside the repo it seeds) compares only the compose bytes and registry image digests every
 * observation carries: tree drift is re-verified by the verification triad on every apply, never refused.
 */
function pinFieldsCompared(
  recipePin: SeedRecipePin,
  observed: SeedRecipePin,
): ReadonlyArray<readonly [key: string, declared: unknown, observed: unknown]> {
  if ('scope' in recipePin)
    return [
      ['composeSha256', recipePin.composeSha256, observed.composeSha256],
      [
        'registryBaseImageDigests',
        recipePin.registryBaseImageDigests,
        observed.registryBaseImageDigests,
      ],
    ]
  const keys = new Set([...Object.keys(recipePin), ...Object.keys(observed)])
  return [...keys]
    .sort()
    .map(key => [key, Reflect.get(recipePin, key), Reflect.get(observed, key)] as const)
}

function assertPinMatches(recipePin: SeedRecipePin, observed: SeedRecipePin): void {
  for (const [key, a, b] of pinFieldsCompared(recipePin, observed)) {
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
    headerJars: new Map(),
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

type ClientSession = Pick<
  SeedApplyState,
  'captures' | 'extCaptures' | 'smtpLinks' | 'jars' | 'headerJars'
>
type Jars<K> = Map<K, Map<string, string>>
const copyJars = <K>(jars: Jars<K>): Jars<K> =>
  new Map([...jars].map(([k, jar]) => [k, new Map(jar)]))
function refill<K, V>(live: Map<K, V>, saved: ReadonlyMap<K, V>): void {
  live.clear()
  for (const [k, v] of saved) live.set(k, v)
}

/**
 * A drifted probe is not recorded, so the clean-room replay never re-creates its client-side session effects: a
 * `Set-Cookie`, header carrier, or partial capture it left behind would let later probes authenticate on a session the
 * replayed recipe never establishes. Returns the restore that puts jars + captures back to their pre-probe contents.
 */
function snapshotClientSession(session: ClientSession): () => void {
  const flat = [session.captures, session.extCaptures, session.smtpLinks].map(
    m => [m, new Map(m)] as const,
  )
  const jars = copyJars(session.jars)
  const headerJars = copyJars(session.headerJars)
  return () => {
    for (const [live, saved] of flat) refill(live, saved)
    refill(session.jars, jars)
    refill(session.headerJars, headerJars)
  }
}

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
    headerJars: new Map<string, Map<string, string>>(),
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
      const rollback = snapshotClientSession(session)
      try {
        await runStep({ ...session, recipe, signal }, lab, step, 0, tapped => (fact = tapped))
      } catch (err) {
        if (!(err instanceof SeedApplyDriftError || err instanceof SeedRecipeDriftError)) throw err
        // Observed secrets (incl. the drifted step's Set-Cookie) are still registered as needles, THEN rolled back.
        const observed = secrets()
        rollback()
        const site = { stage: err.stage, reason: err.reason, path: err.path, detail: err.message }
        return { kind: 'drift', site, body: fact.body, ...observed }
      }
      return { kind: 'completed', ...fact, ...secrets() }
    },
  }
}
