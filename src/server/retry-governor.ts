/**
 * R3-14: Typed oracle non-confirmation / remediation failure codes (confirmation kernel).
 *
 * Typed oracle non-confirmation codes (`OracleFailureCode`) let `retest-health.ts` switch on
 * typed codes instead of regexes over English `verification.reason` strings, failing closed to
 * inconclusive on unknown/unclassified codes. Pure: pure kernel predicate imports only,
 * no module-level mutable state, no clock reads.
 *
 * W1-C (D5=B): the non-kernel LLM provider failure handoff, transport retry/backoff, and run
 * `RetryGovernor` half now lives in `src/server/runtime/llm/retry-backoff.ts`. This kernel file
 * must never import from `src/server/runtime/**`.
 */
import { isHttp2xx, isHttpAuthDenied } from './kernel/fact-graph/predicates.ts'
import { CRUD_MUTATION_METHODS } from './core/http/crud-methods.ts'
import { hasMediaType } from './core/http/header-read.ts'
import { parseDecodedFormUrlEncodedPlane } from './core/http/decoded-param-plane.ts'
import {
  normalizedReadTarget,
  sameImpactPrincipal,
  sameReadTarget,
} from './kernel/invariants/impact-step-binding.ts'
import { recordById } from './kernel/invariants/readback-record-binding.ts'
import { stepBodyJson, UNREAD_BODY } from './kernel/invariants/impact-step-custody.ts'
import { leafVisitor, walkJsonBounded } from './kernel/support/bounded-json-walk.ts'
import type { ImpactStep } from './kernel/ir/oracle-invariants-types.ts'
import type { OracleFailureCode } from './core/receipts/receipt-records.ts'
export type { OracleFailureCode } from './core/receipts/receipt-records.ts'

/**
 * Derive host-owned `OracleFailureCode` from structured `assessBooleanDifferential` evidence.
 * Returns `'remediation_boolean_no_delta'` ONLY when baseline/control/probe stability and
 * true===baseline equivalence all passed, the result was NOT echoed-only reflection, and
 * `changedPaths` is empty. Echoed-only / unstable / incomplete evidence fails closed to
 * `'oracle_disagreement'`.
 */
export function deriveBooleanRemediationCode(
  evidence: Record<string, unknown> | undefined,
): OracleFailureCode {
  if (!evidence) return 'oracle_disagreement'
  if (evidence.echoedOnly === true) return 'oracle_disagreement'
  if (Array.isArray(evidence.echoPaths) && evidence.echoPaths.length > 0)
    return 'oracle_disagreement'
  const stableTriangle =
    evidence.baselineStable === true &&
    evidence.controlStable === true &&
    evidence.probeStable === true &&
    evidence.trueMatchesBaseline === true
  if (!stableTriangle) return 'oracle_disagreement'
  const noDelta = Array.isArray(evidence.changedPaths) && evidence.changedPaths.length === 0
  return noDelta ? 'remediation_boolean_no_delta' : 'oracle_disagreement'
}

function isJobStubBody(json: unknown): boolean {
  if (!json || typeof json !== 'object' || Array.isArray(json)) return false
  const rec = json as Record<string, unknown>
  const hasJobKey =
    typeof rec.jobId === 'string' ||
    typeof rec.job_id === 'string' ||
    typeof rec.taskId === 'string' ||
    typeof rec.task_id === 'string'
  const statusStr = typeof rec.status === 'string' ? rec.status.toLowerCase() : ''
  return hasJobKey || statusStr === 'queued' || statusStr === 'pending' || statusStr === 'accepted'
}

function normalizedStepRoute(step: {
  route?: string | null
  pathAndQuery?: string | null
}): string {
  const raw = (step.route ?? step.pathAndQuery ?? '').trim()
  return raw.split(/[?#]/, 1)[0] ?? ''
}

/** One `field = value` fact: the innermost field name (case and `_` / `-` folded) with its scalar value as text. */
const fieldFact = (key: string, value: unknown): string => {
  const segments = key.replaceAll('[', '.').replaceAll(']', '.').split('.')
  const name = segments.findLast(segment => segment !== '') ?? ''
  return JSON.stringify([name.toLowerCase().replaceAll('_', '').replaceAll('-', ''), String(value)])
}

/** Every `field = value` fact of a JSON value, explicit nulls included; `null` when the walk could not see all of it. */
function jsonFieldFacts(json: unknown): ReadonlySet<string> | null {
  const facts = new Set<string>()
  const walk = walkJsonBounded(
    json,
    leafVisitor((value, key) => void facts.add(fieldFact(key, value)), {
      onEntry: (key, value) => {
        if (value === null) facts.add(fieldFact(key, value))
        return 'descend'
      },
    }),
  )
  return walk.kind === 'complete' ? facts : null
}

/** The `field = value` facts a JSON or urlencoded write sent; `null` when its body is absent or has no single reading. */
function writtenFieldFacts(probe: ImpactStep): ReadonlySet<string> | null {
  const body = stepBodyJson(probe)
  if (body === undefined || body === UNREAD_BODY) return null
  if (typeof body !== 'string') return jsonFieldFacts(body)
  if (!hasMediaType(probe.requestHeaders ?? {}, 'application/x-www-form-urlencoded')) return null
  const form = parseDecodedFormUrlEncodedPlane(body)
  if (form.kind === 'malformed_percent_encoding') return null
  return new Set(form.entries.map(([key, value]) => fieldFact(key, value)))
}

/**
 * True only when the whole baseline was read and holds none of the values the write sent, at any depth. A baseline that
 * already holds one (an earlier exploit, or a re-sent field) cannot tell an ignored write from one that landed again.
 */
function baselineLacksWrittenValues(probe: ImpactStep, baseline: unknown): boolean {
  const written = writtenFieldFacts(probe)
  const held = jsonFieldFacts(baseline)
  if (written === null || written.size === 0 || held === null) return false
  return ![...written].some(fact => held.has(fact))
}

/** The one record whose own id is the last path segment, at the body root or directly under one envelope key. */
function servesRecordNamedByPath(json: unknown, probe: ImpactStep): boolean {
  const named = normalizedReadTarget(probe).split('?')[0]!.split('/').at(-1) ?? ''
  return named !== '' && recordById([json, ...Object.values(Object(json))], named) !== null
}

/**
 * A 2xx JSON read of the exact target the probe wrote. Another reader (the record's owner) counts only when the read
 * serves the record the path names: a path such as `/api/me` serves each caller their own record.
 */
const readsProbeObject = (read: ImpactStep, probe: ImpactStep): boolean =>
  (read.method.toUpperCase() === 'GET' || read.method.toUpperCase() === 'HEAD') &&
  isHttp2xx(read.status) &&
  read.json !== undefined &&
  sameReadTarget(read, probe) &&
  (sameImpactPrincipal(read, probe) || servesRecordNamedByPath(read.json, probe))

/** The nearest reads of the written object on each side of the write at `at` are equal, and the first holds no sent value. */
function readsShowWriteIgnored(steps: readonly ImpactStep[], at: number): boolean {
  const probe = steps[at]!
  const before = steps.slice(0, at).findLast(s => readsProbeObject(s, probe))
  const after = steps.slice(at + 1).find(s => readsProbeObject(s, probe))
  return (
    before !== undefined &&
    after !== undefined &&
    baselineLacksWrittenValues(probe, before.json) &&
    JSON.stringify(before.json) === JSON.stringify(after.json)
  )
}

/**
 * Derive host-owned `OracleFailureCode` from structured impact verification steps when
 * `assessImpactEvidence` did not confirm. Fails closed to `'oracle_disagreement'` unless:
 *   - Access/disclosure: a healthy 2xx control arm exists on the same route (authenticated
 *     when probes are authenticated) AND every probe was strictly denied with 403 (or 401
 *     for unauthenticated probes). HTTP 404, 5xx, 202, and anonymous-only controls NEVER
 *     emit a positive remediation code.
 *   - Persisted mutation (`mass_assignment`/`business_logic`/`csrf`): no stub/decoy/echoed/
 *     anon-control rejection flag in `evidence`, AND either all probes were strictly denied
 *     alongside a healthy 2xx control OR every acknowledged non-202, non-stub 2xx mutation is
 *     chronologically bracketed by 2xx readbacks of its own target with identical JSON state, and its
 *     baseline readback holds none of the values it sent.
 */
export function deriveImpactRemediationCode(
  impactClass: string,
  steps: readonly ImpactStep[],
  evidence?: Record<string, unknown>,
): OracleFailureCode {
  if (
    evidence &&
    (evidence.stub === true ||
      evidence.decoy === true ||
      evidence.echoed === true ||
      evidence.echoedOnly === true ||
      evidence.anonControlOnly === true)
  ) {
    return 'oracle_disagreement'
  }
  const controls = steps.filter(s => s.arm === 'control')
  const probes = steps.filter(s => s.arm === 'probe')
  if (controls.length === 0 || probes.length === 0) return 'oracle_disagreement'
  const isStrictDenial = (s: {
    status: number | null
    actor: { handle?: string | null }
  }): boolean => isHttpAuthDenied(s.status) && (s.status === 403 || !s.actor.handle)
  const anyAuthProbe = probes.some(p => Boolean(p.actor.handle && p.actor.handle.trim()))
  const healthyControls = controls.filter(
    c => isHttp2xx(c.status) && (!anyAuthProbe || Boolean(c.actor.handle && c.actor.handle.trim())),
  )
  const sharesControlRoute = (targetRoute: string): boolean =>
    !targetRoute ||
    healthyControls.some(c => {
      const cr = normalizedStepRoute(c)
      return !cr || cr === targetRoute
    })

  if (impactClass === 'authorization' || impactClass === 'bfla' || impactClass === 'disclosure') {
    if (healthyControls.length === 0) return 'oracle_disagreement'
    const allStrictlyDenied = probes.every(
      p => isStrictDenial(p) && sharesControlRoute(normalizedStepRoute(p)),
    )
    return allStrictlyDenied ? 'remediation_access_denied' : 'oracle_disagreement'
  }
  if (
    impactClass === 'mass_assignment' ||
    impactClass === 'business_logic' ||
    impactClass === 'csrf'
  ) {
    if (
      healthyControls.length > 0 &&
      probes.every(p => isStrictDenial(p) && sharesControlRoute(normalizedStepRoute(p)))
    ) {
      return 'remediation_mutation_idempotent'
    }
    const isBlockedProbe = (p: { status: number | null; json?: unknown }): boolean =>
      p.status === null ||
      p.status === 202 ||
      p.status === 404 ||
      p.status >= 500 ||
      p.status === 429 ||
      p.status === 408 ||
      isJobStubBody(p.json)
    if (probes.some(isBlockedProbe)) return 'oracle_disagreement'
    const isAcknowledgedWrite = (s: ImpactStep): boolean =>
      s.arm === 'probe' &&
      CRUD_MUTATION_METHODS.has(s.method.toUpperCase()) &&
      isHttp2xx(s.status) &&
      s.status !== 202 &&
      !isJobStubBody(s.json)
    const writes = steps.flatMap((s, i) => (isAcknowledgedWrite(s) ? [i] : []))
    if (writes.length > 0 && writes.every(i => readsShowWriteIgnored(steps, i))) {
      return 'remediation_mutation_idempotent'
    }
  }
  return 'oracle_disagreement'
}
