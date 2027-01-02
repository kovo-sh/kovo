/**
 * Gate-6 safe baseline-caller candidates (split from `patch-workflow.ts`): read-only / idempotent
 * (`GET` / `HEAD`) request synthesis from declarative replay-spec control steps, with credential-header stripping,
 * structural path grammar, probe-arm custody exclusion, and grant read-scope enforcement. The facade routes the explicit
 * caller through the same envelope and owns the final fallback order.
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
  headers: Readonly<Record<string, string>> | undefined,
): Record<string, string> | undefined {
  if (!headers) return undefined
  const out = new Map<string, string>()
  for (const [k, v] of Object.entries(headers)) {
    const lower = k.trim().toLowerCase()
    // Credentials never ride a baseline control; transport framing is recomputed by the broker per send.
    if (
      !CREDENTIAL_HEADERS.has(lower) &&
      !HOP_BY_HOP_HEADERS.has(lower) &&
      typeof v === 'string' &&
      !/[\r\n\0]/.test(v)
    )
      out.set(k, v)
  }
  return out.size > 0 ? Object.fromEntries(out) : undefined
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

const requestKey = (
  r: Pick<ReplayStep['request'], 'method' | 'pathAndQuery' | 'persona'>,
): string => JSON.stringify([r.method.toUpperCase(), r.pathAndQuery, r.persona?.trim() ?? ''])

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
export function controlArmOnly(
  spec: DeclarativeReplaySpec,
  caller: BrokerHttpRequest | null,
): BrokerHttpRequest | null {
  if (!caller) return null
  return probeArmRequestKeys(spec).has(requestKey(caller)) ? null : caller
}

export function buildSafeBaselineCandidate(input: {
  origin?: unknown
  method?: unknown
  pathAndQuery?: unknown
  persona?: unknown
  headers?: Readonly<Record<string, string>>
  grant: Grant
}): BrokerHttpRequest | null {
  const origin = typeof input.origin === 'string' ? input.origin.trim() : ''
  const method = typeof input.method === 'string' ? input.method.trim().toUpperCase() : 'GET'
  if (!origin || !isBodilessReadMethod(method) || !isSafeBaselinePath(input.pathAndQuery))
    return null
  if (!input.grant.canRead(origin)) return null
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

function synthesizeFromStep(step: ReplayStep | undefined, grant: Grant): BrokerHttpRequest | null {
  if (!step || step.request.authMutation) return null
  return buildSafeBaselineCandidate({
    origin: step.request.origin,
    method: step.request.method,
    pathAndQuery: step.request.pathAndQuery,
    persona: step.request.persona,
    ...(step.request.headers !== undefined ? { headers: step.request.headers } : {}),
    grant,
  })
}

export function synthesizeFromDeclarativeSpec(
  spec: DeclarativeReplaySpec,
  grant: Grant,
): BrokerHttpRequest | null {
  return controlArmOnly(spec, synthesizeSpecControlCandidate(spec, grant))
}

function synthesizeSpecControlCandidate(
  spec: DeclarativeReplaySpec,
  grant: Grant,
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
          ...(spec.headers !== undefined ? { headers: spec.headers } : {}),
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
