/**
 * Gate-6 safe baseline-caller candidates (split from `patch-workflow.ts`): read-only / idempotent
 * (`GET` / `HEAD`) request synthesis from verification recipes and declarative replay-spec control steps,
 * with credential-header stripping, structural path grammar, probe-arm custody exclusion, and grant
 * read-scope enforcement. The facade routes the explicit caller through the same envelope and owns
 * the final fallback order.
 */
import type { DeclarativeReplaySpec, ReplayStep } from '../../replay-spec.ts'
import type { BrokerHttpRequest, Grant } from '../boundary/transport/broker.ts'
import { CREDENTIAL_HEADERS } from '../core/http/credential-headers.ts'
import { HOP_BY_HOP_HEADERS } from '../core/http/hop-by-hop.ts'
import { isBodilessReadMethod } from '../core/http/method-semantics.ts'

/** RFC 3986 path/query characters minus quote/sub-delimiters that cannot appear in a benign control request. */
const BASELINE_PATH_CHARSET_RE = /^[A-Za-z0-9\-._~!$&()*+,;=:@/?%]*$/

function decodeBaselinePath(p: string): string | null {
  try {
    return decodeURIComponent(p)
  } catch {
    return null
  }
}

function sanitizeBaselineHeaders(
  headers: Record<string, string> | undefined,
): Record<string, string> | undefined {
  if (!headers) return undefined
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(headers)) {
    const lower = k.trim().toLowerCase()
    // Credentials never ride a baseline control; transport framing is recomputed by the broker per send.
    if (
      !CREDENTIAL_HEADERS.has(lower) &&
      !HOP_BY_HOP_HEADERS.has(lower) &&
      typeof v === 'string' &&
      !/[\r\n\0]/.test(v)
    )
      out[k] = v
  }
  return Object.keys(out).length > 0 ? out : undefined
}

/**
 * Structural grammar check (no payload wordlists): the raw and percent-decoded path stay inside the RFC 3986
 * unreserved/sub-delimiter alphabet (no quotes, whitespace, angle brackets, template braces, controls) and the
 * decoded path carries no dot-segments.
 */
const isSafeBaselinePath = (p: unknown): p is string => {
  if (typeof p !== 'string' || !p.startsWith('/') || p.startsWith('//') || p.length > 2048)
    return false
  if (!BASELINE_PATH_CHARSET_RE.test(p)) return false
  const decoded = decodeBaselinePath(p)
  if (decoded === null || !BASELINE_PATH_CHARSET_RE.test(decoded)) return false
  const path = decoded.split('?', 1)[0] ?? ''
  return !path.split('/').some(seg => seg === '..' || seg === '.')
}

const requestKey = (r: { method: string; pathAndQuery: string; persona?: string }): string =>
  JSON.stringify([r.method.toUpperCase(), r.pathAndQuery, r.persona?.trim() ?? ''])

/**
 * Control-arm custody: a baseline candidate must never replay a request (method, path, persona) the spec
 * authored as a probe arm or as an `authMutation` (session/credential-mutating) step.
 */
function probeArmRequestKeys(spec: DeclarativeReplaySpec): Set<string> {
  const keys = new Set<string>()
  const add = (step: ReplayStep | undefined) => {
    if (step) keys.add(requestKey(step.request))
  }
  if ('steps' in spec && Array.isArray(spec.steps))
    for (const st of spec.steps as readonly unknown[]) {
      const step = st as Partial<ReplayStep>
      if (step.request && (step.role === 'probe' || step.request.authMutation))
        add(step as ReplayStep)
    }
  if ('probeStep' in spec) add(spec.probeStep as ReplayStep | undefined)
  return keys
}

/** Drops a baseline candidate that replays a probe arm or an `authMutation` step of `spec` (fail closed to `null`). */
export function controlArmOnly<
  T extends { method: string; pathAndQuery: string; persona?: string },
>(spec: DeclarativeReplaySpec, caller: T | null): T | null {
  if (!caller) return null
  return probeArmRequestKeys(spec).has(requestKey(caller)) ? null : caller
}

export function buildSafeBaselineCandidate(input: {
  origin?: unknown
  method?: unknown
  pathAndQuery?: unknown
  persona?: unknown
  headers?: Record<string, string>
  grant?: Grant
}): BrokerHttpRequest | null {
  const origin = typeof input.origin === 'string' ? input.origin.trim() : ''
  const method = typeof input.method === 'string' ? input.method.trim().toUpperCase() : 'GET'
  if (!origin || !isBodilessReadMethod(method) || !isSafeBaselinePath(input.pathAndQuery))
    return null
  if (input.grant && !input.grant.canRead(origin)) return null
  const persona =
    typeof input.persona === 'string' && input.persona.trim() ? input.persona.trim() : undefined
  const headers = sanitizeBaselineHeaders(input.headers)
  return {
    origin,
    method: method as BrokerHttpRequest['method'],
    pathAndQuery: input.pathAndQuery,
    hopCustody: 'host_choreography',
    egress: { plane: 'retest_replay', roundId: null },
    ...(persona ? { persona } : {}),
    ...(headers ? { headers } : {}),
  }
}

export function synthesizeFromRecipe(
  spec: DeclarativeReplaySpec,
  grant?: Grant,
): { caller: BrokerHttpRequest; expectStatus: number[] } | null {
  if (!spec.recipe) return null
  const args = spec.recipe.args as Record<string, unknown>
  const origin = (typeof args.origin === 'string' && args.origin) || spec.origin
  const actorOf = (o: unknown) =>
    o && typeof o === 'object' && typeof (o as { handle?: unknown }).handle === 'string'
      ? (o as { handle: string }).handle
      : undefined
  const baseH =
    args.headers && typeof args.headers === 'object' && !Array.isArray(args.headers)
      ? (args.headers as Record<string, string>)
      : undefined
  const tryReq = (
    method: unknown,
    pathAndQuery: unknown,
    persona?: string,
    headers?: Record<string, string>,
    expectStatus = [200, 201, 202, 204],
  ) => {
    const caller = controlArmOnly(
      spec,
      buildSafeBaselineCandidate({ origin, method, pathAndQuery, persona, headers, grant }),
    )
    return caller ? { caller, expectStatus } : null
  }
  switch (spec.recipe.recipeId) {
    case 'access_boundary':
    case 'disclosure':
      return (
        tryReq(
          args.method ?? 'GET',
          args.baselinePathAndQuery ?? args.pathAndQuery,
          actorOf(args.owner),
          baseH,
        ) ??
        (typeof args.baselinePathAndQuery === 'string'
          ? tryReq('GET', args.baselinePathAndQuery, actorOf(args.owner), baseH)
          : null)
      )
    case 'persisted_mutation':
      return tryReq(
        args.readbackMethod ?? args.baselineMethod ?? 'GET',
        args.readbackPathAndQuery ?? args.baselinePathAndQuery,
        actorOf(args.readbackActor) ?? actorOf(args.actor),
        baseH,
      )
    case 'boolean_or_timing': {
      const ctrl = args.controlRequest as
        | { pathAndQuery?: unknown; headers?: Record<string, string> }
        | undefined
      return (
        tryReq(
          args.method ?? 'GET',
          ctrl?.pathAndQuery ?? args.controlPathAndQuery ?? args.pathAndQuery,
          actorOf(args.actor),
          ctrl?.headers ?? baseH,
        ) ??
        (typeof args.primePath === 'string'
          ? tryReq('GET', args.primePath, actorOf(args.actor))
          : null)
      )
    }
    case 'conserved_balance': {
      const rb = args.readback as
        | {
            method?: unknown
            pathAndQuery?: unknown
            actor?: unknown
            headers?: Record<string, string>
          }
        | undefined
      return rb
        ? tryReq(
            rb.method ?? 'GET',
            rb.pathAndQuery,
            actorOf(rb.actor) ?? actorOf(args.actor),
            rb.headers,
          )
        : null
    }
    case 'redirect':
      return tryReq(
        args.method ?? 'GET',
        args.controlPathAndQuery ?? args.pathAndQuery,
        actorOf(args.actor),
        baseH,
        [200, 201, 202, 204, 301, 302, 303, 307, 308],
      )
    case 'browser_sink': {
      const ctrl = Array.isArray(args.steps)
        ? (args.steps as Array<{ role?: string; pathAndQuery?: string; persona?: string }>).find(
            s => s.role === 'control' && typeof s.pathAndQuery === 'string',
          )
        : undefined
      return tryReq(
        'GET',
        ctrl?.pathAndQuery ?? args.pathAndQuery,
        ctrl?.persona ?? actorOf(args.actor),
      )
    }
    case 'injection_fingerprint':
    case 'oob_callback':
      return tryReq(args.method ?? 'GET', args.pathAndQuery, actorOf(args.actor), baseH)
    case 'race_burst': {
      for (const st of Array.isArray(args.setupSteps)
        ? (args.setupSteps as Array<{
            method?: string
            pathAndQuery?: string
            actor?: unknown
            headers?: Record<string, string>
          }>)
        : []) {
        const hit = tryReq(
          st.method,
          st.pathAndQuery,
          actorOf(st.actor) ?? actorOf(args.actor),
          st.headers,
        )
        if (hit) return hit
      }
      return tryReq(args.method, args.pathAndQuery, actorOf(args.actor), baseH)
    }
    default:
      return null
  }
}

function synthesizeFromStep(step: ReplayStep | undefined, grant?: Grant): BrokerHttpRequest | null {
  if (!step || step.request.authMutation) return null
  return buildSafeBaselineCandidate({
    origin: step.request.origin,
    method: step.request.method,
    pathAndQuery: step.request.pathAndQuery,
    persona: step.request.persona,
    headers: step.request.headers,
    grant,
  })
}

export function synthesizeFromDeclarativeSpec(
  spec: DeclarativeReplaySpec,
  grant?: Grant,
): BrokerHttpRequest | null {
  return controlArmOnly(spec, synthesizeSpecControlCandidate(spec, grant))
}

function synthesizeSpecControlCandidate(
  spec: DeclarativeReplaySpec,
  grant?: Grant,
): BrokerHttpRequest | null {
  switch (spec.kind) {
    case 'http_chain':
    case 'auth_protocol_proof':
      return synthesizeFromStep(
        spec.steps.find(s => s.role === 'control' && !s.request.authMutation),
        grant,
      )
    case 'sql_boolean_diff':
    case 'sql_time_diff':
      return (
        synthesizeFromStep(spec.controlStep, grant) ??
        buildSafeBaselineCandidate({
          origin: spec.targetOrigin,
          method: spec.method,
          pathAndQuery: spec.pathAndQuery,
          persona: spec.persona,
          headers: spec.headers,
          grant,
        })
      )
    case 'race_burst':
    case 'rce_proof':
    case 'upload_probe':
      return synthesizeFromStep(spec.controlStep, grant)
    case 'browser_dom':
      return buildSafeBaselineCandidate({
        origin: spec.targetOrigin,
        method: 'GET',
        pathAndQuery: spec.controlPath,
        persona: spec.persona,
        grant,
      })
    case 'browser_chain': {
      const c = spec.steps.find(s => s.role === 'control' && typeof s.pathAndQuery === 'string')
      return c
        ? buildSafeBaselineCandidate({
            origin: c.origin,
            method: 'GET',
            pathAndQuery: c.pathAndQuery,
            persona: c.persona,
            grant,
          })
        : null
    }
    case 'cache_differential':
      return buildSafeBaselineCandidate({
        origin: spec.targetOrigin,
        method: spec.method,
        pathAndQuery: spec.controlPath,
        persona: spec.controlPersona,
        grant,
      })
    default:
      return null
  }
}
