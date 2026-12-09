/**
 * C14 Wave 2B: broker redirect-truth access classification + paired-differential role restriction.
 *
 * The scoped browser fulfils every broker-followed redirect at the ORIGINAL URL, so `page.url()` stays on
 * `/admin` even when the server bounced the request to `/login`. Redirect truth lives only in the broker's
 * `redirectPaths` / `finalPathAndQuery`, so access is classified from those (plus the client-side landing
 * URL and the calibrated soft-200 login-shell / soft-404 signals). A broker-followed hop onto a login route
 * is ALWAYS `login_shell`, never `authorized`, whatever the final 2xx body looks like.
 *
 * `role_restricted` is emitted ONLY on a paired differential: on the exact `(origin, key)`, a non-anonymous
 * persona observed `authorized` AND a different persona observed `forbidden | login_shell` (never
 * `authorized`). A missing observation (anonymous budget exhausted, persona never crawled) is not evidence.
 * Recon-only prioritisation signal; never feeds confirmation.
 */
import { detectSessionExpiry } from '../../boundary/auth/persona-auth.ts'
import { calibrationForRequest } from '../../boundary/auth/session-liveness.ts'
import type { AuthLivenessCalibration } from '../../boundary/auth/spi.ts'
import type { BrokerExchangeResult, Grant } from '../../boundary/transport/broker.ts'
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'

export type AccessClass = 'authorized' | 'login_shell' | 'soft404' | 'forbidden' | 'blocked' | 'error'

/** The broker exchange fields classification reads (redirect truth + response). */
export type AccessExchange = Pick<BrokerExchangeResult,
  'origin' | 'method' | 'pathAndQuery' | 'status' | 'mediaType' | 'body' | 'bodyTruncated' |
  'respHeaders' | 'reqHeaders' | 'finalOrigin' | 'finalPathAndQuery' | 'redirectOrigins' | 'redirectPaths'>

export interface AccessCalibration extends AuthLivenessCalibration {
  /** Calibrated `fingerprintLoginShell` of the target's unauthenticated login document. */
  readonly loginShellFingerprint?: string | null
  /** Calibrated soft-404 / catch-all matcher for this origin (omit for SPA navigations served by a catch-all shell). */
  readonly isSoftNotFound?: (ex: Pick<BrokerExchangeResult, 'status' | 'mediaType' | 'body'>) => boolean
}

export interface AccessObservation {
  readonly origin: string
  /** Path + query the caller asked for (the navigation or call target). */
  readonly requestedPathAndQuery: string
  /** Broker exchange that served the request (redirect truth); absent when the browser reported no exchange. */
  readonly exchange?: AccessExchange | null
  /** Page-level status fallback when no exchange is available. */
  readonly status?: number | null
  /** Client-side landing URL (`page.url()` after settle) — catches router-driven login redirects. */
  readonly finalUrl?: string | null
}

const ANONYMOUS = 'anonymous'
const DENIED_STATUSES: ReadonlySet<number> = new Set([401, 403, 407, 419, 440])
const NOT_FOUND_STATUSES: ReadonlySet<number> = new Set([404, 410])

function isLoginTarget(origin: string, pathAndQuery: string, loginUrl: AccessCalibration['loginUrl']): boolean {
  return detectSessionExpiry({
    status: 302, headers: { location: pathAndQuery }, requestOrigin: origin, loginUrl,
  }).reason === 'login_redirect'
}

/** Classify one navigation / exchange into its access class from broker redirect truth + calibrated shells. */
export function classifyAccess(obs: AccessObservation, calibration: AccessCalibration = {}): AccessClass {
  const ex = obs.exchange ?? null
  const status = ex?.status ?? obs.status ?? 0
  if (status <= 0 || status >= 500) return 'error'
  const finalUrl = ex
    ? `${ex.finalOrigin}${ex.finalPathAndQuery ?? (ex.finalOrigin === obs.origin ? obs.requestedPathAndQuery : '/')}`
    : obs.finalUrl ?? undefined
  const crossOriginChain = ex?.redirectOrigins.some(origin => origin !== obs.origin)
  const signal = detectSessionExpiry({
    ...calibration,
    status,
    headers: ex?.respHeaders,
    body: ex?.body,
    bodyIncomplete: ex?.bodyTruncated,
    requestOrigin: obs.origin,
    request: {
      method: ex?.method ?? 'GET',
      pathAndQuery: obs.requestedPathAndQuery,
      ...(ex?.reqHeaders ? { headers: ex.reqHeaders } : {}),
    },
    finalUrl,
  })
  if (signal.blocked) return 'blocked'
  // Path-only history attests an origin only when every followed hop stayed on that origin.
  const hops = [...(crossOriginChain ? [] : ex?.redirectPaths ?? []), obs.finalUrl]
  if (!isLoginTarget(obs.origin, obs.requestedPathAndQuery, calibration.loginUrl) &&
      hops.some(hop => hop && hop !== obs.requestedPathAndQuery && isLoginTarget(obs.origin, hop, calibration.loginUrl))) {
    return 'login_shell'
  }
  if (signal.reason === 'spa_login_shell' || signal.reason === 'rpc_login_redirect' || signal.reason === 'login_redirect') {
    return 'login_shell'
  }
  if (crossOriginChain || (ex && ex.finalOrigin !== obs.origin)) return 'error'
  if (signal.expired || DENIED_STATUSES.has(status)) return 'forbidden'
  if (NOT_FOUND_STATUSES.has(status)) return 'soft404'
  if (signal.inconclusive || status >= 300) return 'error'
  if (obs.finalUrl && (!URL.canParse(obs.finalUrl, obs.origin) || new URL(obs.finalUrl, obs.origin).origin !== obs.origin)) {
    return 'error'
  }
  if (ex && calibration.isSoftNotFound?.(ex)) return 'soft404'
  return 'authorized'
}

/** Visibility / access key shared with the crawl's persona-union map: `METHOD /discovery/template`. */
export function accessKey(method: string, rawPath: string): string {
  const bare = rawPath.split('?')[0] || '/'
  return `${method.toUpperCase()} ${normalizeRouteTemplate(bare, { preserveColonParams: true, collapseConcreteIds: false })}`
}

/** Per-(origin, key) persona access observations; derives `role_restricted` from paired differentials only. */
export class PairedAccessLedger {
  private readonly byOrigin = new Map<string, Map<string, Map<string, Set<AccessClass>>>>()

  note(origin: string, key: string, persona: string, access: AccessClass): void {
    let keys = this.byOrigin.get(origin)
    if (!keys) { keys = new Map(); this.byOrigin.set(origin, keys) }
    let personas = keys.get(key)
    if (!personas) { personas = new Map(); keys.set(key, personas) }
    let seen = personas.get(persona)
    if (!seen) { seen = new Set(); personas.set(persona, seen) }
    seen.add(access)
  }

  /** Keys on `origin` with a paired proof: a role persona `authorized` + a different persona denied / login-shelled. */
  roleRestrictedKeys(origin: string): Set<string> {
    const out = new Set<string>()
    for (const [key, personas] of this.byOrigin.get(origin) ?? []) {
      if (personas.get(ANONYMOUS)?.has('authorized')) continue
      const granted = [...personas].some(([persona, seen]) => persona !== ANONYMOUS && seen.has('authorized'))
      const denied = [...personas.values()].some(seen => !seen.has('authorized') && (seen.has('forbidden') || seen.has('login_shell')))
      if (granted && denied) out.add(key)
    }
    return out
  }
}

/**
 * Privileged-surface reasons for one persona-union visibility entry. With a paired-proof set (`paired`), the
 * `role_restricted` reason requires a paired differential on `key`; without one (`null`, legacy path) it keeps
 * the persona-union heuristic (role personas only, at least `minPersonas` of them).
 */
export function privilegeReasons(input: {
  readonly key: string
  readonly personas: readonly string[]
  readonly privilegedPath: boolean
  readonly minPersonas: number
  readonly paired: ReadonlySet<string> | null
}): string[] {
  const reasons: string[] = []
  if (input.privilegedPath) reasons.push('privileged_path')
  const roleOnly = input.personas.some(handle => handle !== ANONYMOUS) && !input.personas.includes(ANONYMOUS)
  const restricted = input.paired ? input.paired.has(input.key) : roleOnly && input.personas.length >= input.minPersonas
  if (restricted) reasons.push('role_restricted')
  return reasons
}

/** Per-persona calibrated access classification (persona login URL / liveness fingerprints from the grant). */
function classifyPersonaObservation(
  observation: AccessObservation,
  persona: string | undefined,
  personas: Grant['personas'] | undefined,
): AccessClass {
  const { origin, requestedPathAndQuery: path } = observation
  const method = observation.exchange?.method ?? 'GET'
  const url = URL.canParse(path, origin) ? new URL(path, origin) : null
  if (!url || !personas) return classifyAccess(observation)
  if (persona) {
    const grantPersona = personas.get(persona)
    if (!grantPersona?.originAllowlist.includes(origin)) return classifyAccess(observation)
    return classifyAccess(observation, {
      loginUrl: grantPersona.loginConfig?.loginUrl,
      ...calibrationForRequest(grantPersona.livenessCalibration, method, url),
    })
  }
  const access = classifyAccess(observation)
  if (access === 'login_shell' || access === 'blocked') return access
  // Anonymous observations can use admitted login URLs and route-paired shells from any persona.
  // The authenticated status of another persona makes no assertion about anonymous access.
  let requiresWireCalibration = false
  for (const candidate of personas.values()) {
    if (!candidate.originAllowlist.includes(origin)) continue
    const evidence = calibrationForRequest(candidate.livenessCalibration, method, url)
    const { loginShellFp, authenticatedBodyFp, spaCatchallFp } = evidence
    requiresWireCalibration ||= evidence.requiresWireCalibration === true
    const loginUrl = candidate.loginConfig?.loginUrl
    if (!loginUrl && !loginShellFp) continue
    const calibrated = { loginUrl, loginShellFp, authenticatedBodyFp, spaCatchallFp }
    if (classifyAccess(observation, calibrated) === 'login_shell') return 'login_shell'
  }
  return access === 'authorized' && requiresWireCalibration ? 'error' : access
}

/** The visit fields persona access noting reads (structural subset of `BrowserVisitResult`). */
export interface AccessVisit {
  readonly finalUrl?: string
  readonly status?: number | null
  readonly exchanges: readonly AccessExchange[]
}

/**
 * Note one persona page visit into the paired ledger: the navigation itself (broker redirect truth, falling back
 * to the page status / landing URL) plus every exchange the page issued, each classified with that persona's
 * calibration (`persona: undefined` = anonymous).
 */
export function notePersonaVisitAccess(
  ledger: PairedAccessLedger,
  input: {
    readonly origin: string
    readonly persona: string | undefined
    readonly personas?: Grant['personas']
    readonly pathAndQuery: string
    readonly visit: AccessVisit
  },
): void {
  const { origin, persona, personas, pathAndQuery, visit } = input
  const who = persona ?? ANONYMOUS
  const nav = visit.exchanges.find(
    ex => ex.origin === origin && ex.method.toUpperCase() === 'GET' && ex.pathAndQuery === pathAndQuery,
  )
  if (nav || (visit.status ?? 0) > 0) {
    const observation: AccessObservation = {
      origin,
      requestedPathAndQuery: pathAndQuery,
      exchange: nav ?? null,
      status: visit.status ?? null,
      finalUrl: visit.finalUrl ?? null,
    }
    const access = classifyPersonaObservation(observation, persona, personas)
    ledger.note(origin, accessKey('GET', normalizeRouteTemplate(pathAndQuery)), who, access)
  }
  for (const ex of visit.exchanges) {
    if (ex === nav) continue
    const observation: AccessObservation = { origin: ex.origin, requestedPathAndQuery: ex.pathAndQuery, exchange: ex }
    const access = classifyPersonaObservation(observation, persona, personas)
    ledger.note(ex.origin, accessKey(ex.method, normalizeRouteTemplate(ex.pathAndQuery)), who, access)
  }
}
