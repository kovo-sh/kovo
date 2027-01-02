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
  seedDrift,
  type SeedRecipe,
  type SeedRecipeStep,
} from '../../../domain/seed-recipe.ts'
import { assertNever } from '../../../shared/run-status.ts'
import {
  flatMapResult,
  isErr,
  mapResult,
  ok,
  type Result,
  unwrapOrThrow,
} from '../../core/fx/result.ts'
import { canonicalJson } from '../../core/json/canonical-json.ts'
import {
  everyOk,
  parseJsonBody,
  recordCaptures,
  SeedApplyDriftError,
  type SeedDrift,
} from './seed-apply-drift.ts'
import type { LabExternalServicesHost } from './lab-external-host.ts'
import { expectContains, expectStatus, jarOf, sendSeedRequest } from './seed-apply-http.ts'
import { interpolate, resolveSeedUrl, type SeedRefJar } from './seed-apply-refs.ts'
import { oidcSeedView, withUnverifiedEmails } from './seed-oidc-view.ts'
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
  type SeedDrift,
} from './seed-apply-drift.ts'
export {
  cookieHeaderOf,
  expectContains,
  expectStatus,
  personaHeaders,
  type SeedRequest,
  type SeedRequestIdentity,
  type SeedResponse,
  sendSeedRequest,
} from './seed-apply-http.ts'
export { interpolate, resolveSeedUrl, type SeedRefJar, tryInterpolate } from './seed-apply-refs.ts'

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

// ------------------------------------------------------------------------------------------------ steps

/** Host capture view of one external mock; `ext_mock` captures are JSON pointers into it. */
function extMockView(
  state: SeedApplyState,
  { mock, capture }: Extract<SeedRecipeStep, { kind: 'ext_mock' }>,
  path: string,
): Result<unknown, SeedDrift> {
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
      return ok({ count: mails.length, mails, latest, links: latest?.links ?? [] })
    }
    case 'oidc': {
      const emailOf = (handle: string) => state.minted.get(`$ref(mint:email:${handle})`)
      const view = oidcSeedView(host, state.recipe, emailOf)
      return ok(withUnverifiedEmails(host, view, Object.values(capture)))
    }
    case 'http': {
      const exchanges = host.http
        .exchanges(null)
        .map(e => ({ seq: e.seq, method: e.method, path: e.path }))
      return ok({ count: exchanges.length, exchanges })
    }
    default:
      return seedDrift(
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
): Result<SeedBrowserAction, SeedDrift> {
  const at = (field: string, value: string): Result<string, SeedDrift> =>
    interpolate(state, value, `${path}.${field}`, 'step', jar)
  switch (action.op) {
    case 'goto':
      return mapResult(
        flatMapResult(at('url', action.url), url =>
          resolveSeedUrl(state, url, `${path}.url`, 'step'),
        ),
        url => ({ op: 'goto', url: url.href }),
      )
    case 'fill':
      return flatMapResult(at('selector', action.selector), selector =>
        mapResult(at('value', action.value), value => ({ op: 'fill', selector, value })),
      )
    case 'click':
    case 'wait_for':
      return mapResult(at('selector', action.selector), selector => ({ op: action.op, selector }))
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
): Promise<Result<void, SeedDrift>> {
  switch (exec.kind) {
    case 'denied':
      return seedDrift(
        'step',
        'EXEC_DENIED',
        path,
        `container_exec requires --allow-exec (${exec.reason})`,
      )
    case 'allowed': {
      if (!exec.services.has(step.service))
        return seedDrift(
          'step',
          'EXEC_SERVICE_NOT_PERMITTED',
          `${path}.service`,
          'service not exec-permitted',
        )
      const jar: SeedRefJar = { kind: 'none', reason: 'container_exec' }
      const argv = everyOk(step.argv, (arg, i) =>
        interpolate(state, arg, `${path}.argv[${i}]`, 'step', jar),
      )
      if (isErr(argv)) return argv
      const { service } = step
      const { exitCode } = await exec.run({ service, argv: argv.value, signal: state.signal })
      tap({ status: null, exitCode, headers: {}, body: '' })
      if (exitCode !== step.expectExit)
        return seedDrift(
          'step',
          'EXEC_EXIT_MISMATCH',
          path,
          `expected exit ${step.expectExit}, got ${exitCode}`,
        )
      return ok(undefined)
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
): Promise<Result<void, SeedDrift>> {
  switch (browser.kind) {
    case 'unavailable':
      return seedDrift('step', 'BROWSER_UNAVAILABLE', path, browser.reason)
    case 'available': {
      const actions = everyOk(step.actions, (a, i) =>
        resolveBrowserAction(state, a, `${path}.actions[${i}]`, {
          kind: 'persona',
          handle: step.as,
        }),
      )
      if (isErr(actions)) return actions
      const jar = jarOf(state, step.as)
      const cookies = [...jar].map(([name, value]) => ({ name, value }))
      const out = await browser.run({
        ...{ as: step.as, actions: actions.value, cookies, signal: state.signal },
      })
      if (out.kind === 'failed') return seedDrift('step', 'BROWSER_FAILED', path, out.detail)
      for (const { name, value } of out.cookies) jar.set(name, value)
      return ok(undefined)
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
function bindPersonaSession(
  state: SeedApplyState,
  step: HttpStep,
  path: string,
): Result<void, SeedDrift> {
  if (step.as === null) {
    const owner = credentialOwnerOf(state, step, path)
    const anonymous = state.jars.get(null)
    if (owner === null || anonymous === undefined || anonymous.size === 0) return ok(undefined)
    const jar = jarOf(state, owner)
    for (const [name, value] of anonymous) jar.set(name, value)
    anonymous.clear()
    return ok(undefined)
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
    if (isErr(value)) return value
    carriers.set(name.toLowerCase(), value.value)
  }
  return ok(undefined)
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
): Promise<Result<void, SeedDrift>> {
  const path = `$.steps[${index}]`
  switch (step.kind) {
    case 'ext_mock': {
      const view = extMockView(state, step, path)
      if (isErr(view)) return view
      tap({ status: null, exitCode: null, headers: {}, body: JSON.stringify(view.value) })
      const recorded = recordCaptures(state.extCaptures, view.value, step.capture, path, 'step')
      if (isErr(recorded) || step.mock !== 'smtp') return recorded
      for (const name of Object.keys(step.capture)) {
        const link = state.extCaptures.get(name)
        if (link !== undefined) state.smtpLinks.set(name, link)
      }
      return recorded
    }
    case 'http':
    case 'assert': {
      const sent = await sendSeedRequest(state, {
        identity: { kind: 'persona', handle: step.as, headers: 'bootstrap' },
        method: step.method,
        target: step.path,
        headers: step.kind === 'http' ? (step.headers ?? {}) : {},
        body: step.kind === 'http' && step.body !== undefined ? { json: step.body } : null,
        path,
        stage: 'step',
      })
      if (isErr(sent)) return sent
      const res = sent.value
      tap({ status: res.status, exitCode: null, headers: res.headers, body: res.text })
      const expected = expectStatus(res, step.expectStatus, path, 'step')
      if (isErr(expected)) return expected
      if (step.kind === 'assert')
        return expectContains(state, res, step.expectContains, path, 'step', {
          kind: 'persona',
          handle: step.as,
        })
      const bound = bindPersonaSession(state, step, path)
      const { capture } = step
      if (isErr(bound) || capture === undefined) return bound
      return flatMapResult(parseJsonBody(res, path, 'step'), doc =>
        recordCaptures(state.captures, doc, capture, path, 'step'),
      )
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

function checkPin(recipePin: SeedRecipePin, observed: SeedRecipePin): Result<void, SeedDrift> {
  for (const [key, a, b] of pinFieldsCompared(recipePin, observed)) {
    if (canonicalJson(a) !== canonicalJson(b))
      return seedDrift(
        'pin',
        'PIN_MISMATCH',
        `$.pin.${key}`,
        'recipe pin differs from the observed lab input',
      )
  }
  return ok(undefined)
}

function originOf(value: string, path: string): Result<string, SeedDrift> {
  try {
    return ok(new URL(value).origin)
  } catch {
    return seedDrift('pin', 'ORIGIN_NOT_ALLOWED', path, 'declared lab origin is not a valid URL')
  }
}

function declaredOrigins(
  input: Pick<SeedApplyInput, 'baseOrigin' | 'origins'>,
): Result<ReadonlySet<string>, SeedDrift> {
  const named = [...input.origins].map(([name, value]) => [`$origins.${name}`, value] as const)
  const declared = [['$baseOrigin', input.baseOrigin] as const, ...named]
  return mapResult(
    everyOk(declared, ([path, value]) => originOf(value, path)),
    origins => new Set(origins),
  )
}

/** Parses the bytes of a `seed-recipe.json`: strict schema, declaration closure and the secret-free gate. */
export function parseSeedRecipeText(recipeText: string): Result<SeedRecipe, SeedDrift> {
  let raw: unknown
  try {
    raw = JSON.parse(recipeText) as unknown
  } catch {
    return seedDrift('pin', 'RECIPE_JSON_INVALID', '$', 'seed-recipe.json is not valid JSON')
  }
  return parseSeedRecipe(raw)
}

/**
 * Validates, mints, and executes `seed-recipe.json` against the lab. Every contract check (schema, secret-free gate,
 * canary partition, pin) runs before the first mutation. A stop of the run is thrown.
 */
export async function applySeedRecipe(
  input: SeedApplyInput,
): Promise<Result<SeedApplyState, SeedDrift>> {
  const parsed = parseSeedRecipeText(input.recipeText)
  if (isErr(parsed)) return parsed
  const recipe = parsed.value
  const partition = validateRecipeCanaryPartition(recipe)
  if (isErr(partition)) return partition
  const pinned = checkPin(recipe.pin, input.observedPin)
  if (isErr(pinned)) return pinned
  const recipeSha256 = createHash('sha256').update(input.recipeText).digest('hex')
  const minted = mintRecipeParams(recipe, { applyKey: input.applyKey, recipeSha256 })
  if (isErr(minted)) return minted
  const canaries = new Set(
    collectRecipeRefs(recipe)
      .filter(({ ref }) => ref.kind === 'mint' && ref.mint.kind === 'canary')
      .map(({ ref }) => ref.raw),
  )
  const allowedOrigins = declaredOrigins(input)
  if (isErr(allowedOrigins)) return allowedOrigins
  const counters = { ...EMPTY_APPLY_COUNTERS, 'seed.apply.private_canaries_minted': canaries.size }
  const state: SeedApplyState = {
    recipe,
    recipeSha256,
    minted: minted.value,
    captures: new Map(),
    extCaptures: new Map(),
    smtpLinks: new Map(),
    jars: new Map(),
    headerJars: new Map(),
    baseOrigin: input.baseOrigin,
    origins: input.origins,
    allowedOrigins: allowedOrigins.value,
    extHost: input.extHost,
    signal: input.signal,
    counters,
  }
  for (const [index, step] of recipe.steps.entries()) {
    const ran = await runStep(state, input, step, index, () => undefined)
    if (isErr(ran)) return ran
    counters['seed.apply.steps_executed'] += 1
  }
  return ok(state)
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
    // The lab, not a person, names these origins.
    allowedOrigins: unwrapOrThrow(declaredOrigins(lab), drift => new SeedApplyDriftError(drift)),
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
      const mint = mintRecipeParams(recipe, { applyKey, recipeSha256 })
      for (const [ref, value] of unwrapOrThrow(mint, drift => new SeedApplyDriftError(drift)))
        if (!minted.has(ref)) minted.set(ref, value)
      let fact: SeedStepFact = { status: null, exitCode: null, headers: {}, body: '' }
      const rollback = snapshotClientSession(session)
      const state = { ...session, recipe, signal }
      const ran = await runStep(state, lab, step, 0, tapped => (fact = tapped))
      if (isErr(ran)) {
        // Observed secrets (incl. the drifted step's Set-Cookie) are still registered as needles, THEN rolled back.
        const observed = secrets()
        rollback()
        return { kind: 'drift', site: ran.error, body: fact.body, ...observed }
      }
      return { kind: 'completed', ...fact, ...secrets() }
    },
  }
}
