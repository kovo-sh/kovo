/**
 * Live persona auth liveness gate (ARENA-FAIRNESS-GATE a, `PERSONA_AUTH_DEAD`): before an in-process arena cell binds
 * its runtime, every credentialed persona sends one GET to the bound target origin carrying exactly the static
 * credentials the runtime broker injects (persona headers, plus a `Cookie` header built from its cookie map when the
 * headers carry none), next to one anonymous GET of the same URL. The probe URL is `--auth-check-path` (an
 * authenticated "me"/session endpoint of the target) resolved against the cell origin, else the origin itself.
 *
 * Verdicts are structural (no path or body wordlists). With an explicit authenticated check path:
 *   - `dead / auth_status`        — the credentialed request answered 401 or 403;
 *   - `dead / anonymous_redirect` — it answered a 3xx whose resolved `Location` equals the anonymous request's
 *                                    (the credentials changed nothing: e.g. bounced to the sign-in page);
 *   - `alive`                     — any other answer that differs from the anonymous one (status or `Location`);
 *   - `unverified`                — the answer is identical to anonymous (a public URL) or a 5xx: logged only;
 *   - `unreachable`               — a transport error (target liveness is `runLivenessGuarded`'s verdict): logged.
 * Without one the probe falls back to the bare origin, whose HTML root routinely redirects every browser caller to
 * the sign-in page whatever API credential (`Authorization` / API-key header) rides along — so there only an
 * explicit 401 is `dead / auth_status`; a 403 or an anonymous-identical 3xx is `unverified /
 * liveness_probe_skipped_no_auth_path` (a non-fatal diagnostic, never a cell abort).
 * Any dead persona fails the cell fast (`stopReason: persona_auth_dead`, `cellFailed`) before any engine or LLM
 * call; with `--persona-refresh-hook` configured the hook runs once per cell (`KOVO_ARENA_DEAD_PERSONAS` = dead
 * handles), personas are reloaded, and the probe is repeated. Reports carry persona handles + HTTP status only.
 */
import type { RuntimePersonaWire } from '../../src/server/app/kovo-scan-runtime-adapter.ts'
import {
  formatPersonaAuthDead,
  LIVENESS_PROBE_TIMEOUT_MS,
  PERSONA_AUTH_DEAD_STOP_REASON,
  runArenaHook,
  type PersonaAuthDeadReason,
} from './arena-fairness.ts'
import { failedCellResult, type ArenaCellOutcome } from './arena-scoring.ts'

/** Operator configuration of the gate (`--auth-check-path`, `--persona-refresh-hook`). */
export interface PersonaAuthGateConfig {
  /** Authenticated check path resolved against the cell origin; null = probe the origin itself. */
  checkPath: string | null
  /** Shell command refreshing dead persona sessions (one attempt per cell); null = fail fast. */
  refreshHook: string | null
}

/** One HTTP answer to a probe (status + resolved redirect target), or a transport failure. */
type ProbeAnswer =
  | { readonly kind: 'http'; readonly status: number; readonly location: string | null }
  | { readonly kind: 'transport_error'; readonly error: string }

type PersonaAuthVerdict =
  | { readonly kind: 'alive'; readonly persona: string; readonly status: number }
  | {
      readonly kind: 'dead'
      readonly persona: string
      readonly status: number
      readonly reason: PersonaAuthDeadReason
    }
  | {
      readonly kind: 'unverified'
      readonly persona: string
      readonly status: number
      readonly reason: 'matches_anonymous' | 'server_error' | typeof NO_AUTH_PATH_DIAGNOSTIC
    }
  | { readonly kind: 'unreachable'; readonly persona: string; readonly error: string }

/** Diagnostic of a bare-origin probe whose answer cannot attest a dead session (no explicit check path). */
const NO_AUTH_PATH_DIAGNOSTIC = 'liveness_probe_skipped_no_auth_path'

/** Where the probe went: an operator-declared authenticated check path, or the bare origin fallback. */
type ProbeTarget =
  | { readonly kind: 'auth_check_path'; readonly url: string }
  | { readonly kind: 'origin_fallback'; readonly url: string }

type DeadVerdict = Extract<PersonaAuthVerdict, { readonly kind: 'dead' }>

type PersonaAuthGateResult =
  | { readonly kind: 'pass'; readonly log: readonly string[] }
  | {
      readonly kind: 'dead'
      readonly log: readonly string[]
      /** Secret-free `PERSONA_AUTH_DEAD {...}` lines for the race error log, one per dead persona. */
      readonly violations: readonly string[]
    }

/** A persona the broker authenticates (any static header or cookie); anonymous personas are never probed. */
const isCredentialed = (wire: RuntimePersonaWire): boolean =>
  Object.keys(wire.headers ?? {}).length > 0 || Object.keys(wire.cookies ?? {}).length > 0

/** The static credential headers the runtime broker sends on a GET hop for `wire` (broker framing parity). */
function brokerCredentialHeaders(wire: RuntimePersonaWire): Record<string, string> {
  const headers: Record<string, string> = { ...wire.headers }
  const cookies = Object.entries(wire.cookies ?? {})
  if (cookies.length > 0 && headers.cookie === undefined)
    headers.cookie = cookies.map(([k, v]) => `${k}=${v}`).join('; ')
  return headers
}

async function probe(url: string, headers: Record<string, string>): Promise<ProbeAnswer> {
  try {
    const res = await fetch(url, {
      method: 'GET',
      headers,
      redirect: 'manual',
      signal: AbortSignal.timeout(LIVENESS_PROBE_TIMEOUT_MS),
    })
    await res.body?.cancel()
    const raw = res.headers.get('location')
    return {
      kind: 'http',
      status: res.status,
      location: raw === null ? null : new URL(raw, url).href,
    }
  } catch (err) {
    // Transport loss is `runLivenessGuarded`'s verdict; here it is logged as `unreachable`, never a pass claim.
    return { kind: 'transport_error', error: err instanceof Error ? err.name : 'Error' }
  }
}

/** Classify one credentialed answer against the anonymous answer to the same URL (see module doc). */
function classifyPersonaAuth(
  persona: string,
  target: ProbeTarget['kind'],
  authed: ProbeAnswer,
  anonymous: ProbeAnswer,
): PersonaAuthVerdict {
  if (authed.kind === 'transport_error')
    return { kind: 'unreachable', persona, error: authed.error }
  const { status } = authed
  const declared = target === 'auth_check_path'
  if (status === 401 || (declared && status === 403))
    return { kind: 'dead', persona, status, reason: 'auth_status' }
  if (status >= 500) return { kind: 'unverified', persona, status, reason: 'server_error' }
  const sameAsAnonymous =
    anonymous.kind === 'http' &&
    anonymous.status === status &&
    anonymous.location === authed.location
  if (!declared && (status === 403 || (sameAsAnonymous && status >= 300 && status < 400)))
    return { kind: 'unverified', persona, status, reason: NO_AUTH_PATH_DIAGNOSTIC }
  if (!sameAsAnonymous) return { kind: 'alive', persona, status }
  return status >= 300 && status < 400
    ? { kind: 'dead', persona, status, reason: 'anonymous_redirect' }
    : { kind: 'unverified', persona, status, reason: 'matches_anonymous' }
}

/** Probe every credentialed persona of `personas` against `baseUrl` (+ `checkPath`) next to one anonymous probe. */
async function probePersonaAuthLiveness(o: {
  readonly baseUrl: string
  readonly checkPath: string | null
  readonly personas: Readonly<Record<string, RuntimePersonaWire>>
}): Promise<readonly PersonaAuthVerdict[]> {
  const target: ProbeTarget =
    o.checkPath === null
      ? { kind: 'origin_fallback', url: o.baseUrl }
      : { kind: 'auth_check_path', url: new URL(o.checkPath, o.baseUrl).href }
  const credentialed = Object.entries(o.personas).filter(([, wire]) => isCredentialed(wire))
  if (credentialed.length === 0) return []
  const anonymous = await probe(target.url, {})
  const answers = await Promise.all(
    credentialed.map(
      async ([id, wire]) => [id, await probe(target.url, brokerCredentialHeaders(wire))] as const,
    ),
  )
  return answers.map(([id, authed]) => classifyPersonaAuth(id, target.kind, authed, anonymous))
}

/** Secret-free log line of one verdict (persona handle, HTTP status, reason / transport error name). */
function verdictLine(target: string, v: PersonaAuthVerdict): string {
  const head = `persona-auth ${target} ${v.persona}: ${v.kind}`
  switch (v.kind) {
    case 'alive':
      return `${head}(${v.status})`
    case 'dead':
    case 'unverified':
      return `${head}(${v.status}, ${v.reason})`
    case 'unreachable':
      return `${head}(${v.error})`
    default:
      return assertNever(v)
  }
}

function assertNever(v: never): never {
  throw new Error(`unhandled persona auth verdict: ${JSON.stringify(v)}`)
}

/**
 * Gate one cell: probe, optionally refresh once via the operator hook and re-probe reloaded personas, and return
 * `dead` (with secret-free violations) when any credentialed persona is still dead. A cell without a probe-able
 * origin or without credentialed personas passes vacuously (nothing to verify, nothing burned).
 */
async function runPersonaAuthGate(o: {
  readonly target: string
  readonly baseUrl: string | null
  readonly config: PersonaAuthGateConfig
  /** Loads the exact persona map the cell's runtime broker will bind (re-read after a refresh). */
  readonly loadPersonas: () => Readonly<Record<string, RuntimePersonaWire>>
}): Promise<PersonaAuthGateResult> {
  if (o.baseUrl === null) return { kind: 'pass', log: [] }
  const baseUrl = o.baseUrl
  const log: string[] = []
  const round = async (): Promise<DeadVerdict[]> => {
    const verdicts = await probePersonaAuthLiveness({
      baseUrl,
      checkPath: o.config.checkPath,
      personas: o.loadPersonas(),
    })
    for (const v of verdicts) log.push(verdictLine(o.target, v))
    return verdicts.filter((v): v is DeadVerdict => v.kind === 'dead')
  }
  let dead = await round()
  if (dead.length > 0 && o.config.refreshHook !== null) {
    const err = runArenaHook({
      label: 'persona refresh hook',
      cmd: o.config.refreshHook,
      target: o.target,
      targetUrl: baseUrl,
      extraEnv: { KOVO_ARENA_DEAD_PERSONAS: dead.map(v => v.persona).join(',') },
    })
    log.push(err ?? `persona-auth ${o.target}: refreshed via persona refresh hook; re-probing`)
    if (err === null) dead = await round()
  }
  if (dead.length === 0) return { kind: 'pass', log }
  const violations = dead.map(({ persona, status, reason }) =>
    formatPersonaAuthDead({ target: o.target, persona, status, reason }),
  )
  return { kind: 'dead', log, violations }
}

/** Scored placeholder of a gate-failed cell: zero spend (no engine ran), `cellFailed`, attested `persona_auth_dead`. */
function personaAuthDeadCell(
  step: { readonly engineId: string; readonly target: string; readonly budgetUsd: number },
  elapsedSec: number,
): ArenaCellOutcome {
  return { ...failedCellResult(step, elapsedSec, 0), stopReason: PERSONA_AUTH_DEAD_STOP_REASON }
}

/**
 * Arena-race wiring: run the gate for one cell, print its secret-free log, and on a dead persona record each
 * `PERSONA_AUTH_DEAD` violation via `note` and return the scored failed cell (null = the cell may start).
 * `baseUrl: null` (a cell whose runtime this host does not bind, e.g. an out-of-process bench cell) passes.
 */
export async function gatePersonaAuthCell(o: {
  readonly step: { readonly engineId: string; readonly target: string; readonly budgetUsd: number }
  readonly baseUrl: string | null
  readonly config: PersonaAuthGateConfig
  readonly loadPersonas: () => Readonly<Record<string, RuntimePersonaWire>>
  readonly startedMs: number
  readonly note: (error: string) => void
}): Promise<ArenaCellOutcome | null> {
  const cellId = `${o.step.engineId}@${o.step.target}`
  const gate = await runPersonaAuthGate({ ...o, target: o.step.target })
  for (const line of gate.log) console.error(`[arena-race] ${cellId}: ${line}`)
  if (gate.kind === 'pass') return null
  for (const v of gate.violations) {
    console.error(`[arena-race] ${cellId}: ${v}`)
    o.note(v)
  }
  return personaAuthDeadCell(o.step, (Date.now() - o.startedMs) / 1000)
}
