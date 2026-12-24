import { buildImpactClassCwes, buildImpactClassLabels } from '../../oracle-spec.ts'
import { flattenJson } from '../../proof-kernel/reflection.ts'
import { collectJsonLeavesBounded } from '../support/bounded-json-walk.ts'
import {
  crossTenantReadBindsVictimRecord,
  probeOwnsServedRecord,
  responseScopedToOwnTenant,
  stepServesRecord,
} from '../../proof-kernel/publicness.ts'
import { sameImpactTarget } from './impact-step-binding.ts'
import { corsUnsafeHeaderNames, isCorsSafelistedMethod } from '../support/fetch-cors-safelist.ts'
import { compareSchemefulSite } from '../support/schemeful-site.ts'
import type {
  AmbientAuth,
  ImpactStep,
  RegisteredCanaryMarker,
} from '../ir/oracle-invariants-types.ts'
import {
  isReadMethod,
  isSuccess,
  sameRoute,
  stepMayReadState,
  stepReadsState,
  actorsShareTenant,
  actorsAreCrossTenant,
  isPeerDenialControl,
  actorTenants,
  isMutatingMethod,
} from './oracle-invariants-1.ts'
import {
  type ReadDisclosureResult,
  hasForeignTenantOrOwnerDisclosure,
  isObjectScopedRequest,
  deRedactIdentity,
  foldedReadback,
  OWNER_SCOPED_RE,
  PRIVATE_DATA_RE,
  isBogusIdSelectivity404,
  SAME_TENANT_SECRET_FIELD_RE,
  hasOracle,
  firstOriginGap,
} from './oracle-invariants-2.ts'
import { controlTargetsClaimObject, isConcreteResourcePath } from './oracle-invariants-3.ts'
import {
  safeJson,
  type ImpactInput,
  type CsrfAssessment,
  headerValue,
  findPersistence,
} from './oracle-invariants-4.ts'

/** Same resource tree: equal route family, or a collection readback above the mutated item. */
export function relatedRoute(a: ImpactStep, b: ImpactStep): boolean {
  const left = routeFamily(a.route ?? a.pathAndQuery ?? '')
  const right = routeFamily(b.route ?? b.pathAndQuery ?? '')
  if (!left || !right) return false
  return left === right || left.startsWith(`${right}/`) || right.startsWith(`${left}/`)
}

/**
 * When a read-only chain marks both a collection listing and a child item read as `probe` steps (e.g. actor B lists its
 * own collection, then fetches actor A's item), pick the target item read rather than the prerequisite listing so
 * publicness and cross-tenant checks inspect the claimed object.
 */
export function selectPrimaryReadProbe(
  probeReads: readonly ImpactStep[],
  controls: readonly ImpactStep[],
): ImpactStep | undefined {
  if (probeReads.length <= 1) return probeReads[0]
  let best = probeReads[0]!
  for (const candidate of probeReads.slice(1)) {
    const bestFamily = routeFamily(best.route ?? best.pathAndQuery ?? '')
    const candidateFamily = routeFamily(candidate.route ?? candidate.pathAndQuery ?? '')
    if (bestFamily && candidateFamily && candidateFamily.startsWith(`${bestFamily}/`)) {
      best = candidate
      continue
    }
    const bestHasExactControl = controls.some(
      control =>
        isReadMethod(control.method) &&
        isSuccess(control.status) &&
        control.actor.handle !== best.actor.handle &&
        sameRoute(control, best) &&
        (control.pathAndQuery === undefined ||
          best.pathAndQuery === undefined ||
          control.pathAndQuery === best.pathAndQuery),
    )
    const candidateHasExactControl = controls.some(
      control =>
        isReadMethod(control.method) &&
        isSuccess(control.status) &&
        control.actor.handle !== candidate.actor.handle &&
        sameRoute(control, candidate) &&
        (control.pathAndQuery === undefined ||
          candidate.pathAndQuery === undefined ||
          control.pathAndQuery === candidate.pathAndQuery),
    )
    if (!bestHasExactControl && candidateHasExactControl) {
      best = candidate
    }
  }
  return best
}

/** Object-level disclosure: the probe carries an owner-scoped, non-public attribute that belongs to another
 *  actor (or is absent from the probe's own baseline). */
export function assessReadDisclosure(args: {
  steps: readonly ImpactStep[]
  probe: ImpactStep
  /**
   * True when the caller proved a boundary (cross-tenant crossing, role differential, peer denial): allows
   * org-shared fields on same-tenant reads. Default false: direct (bare-claim) callers fail closed.
   */
  allowSameTenantOrgFields?: boolean
  /** Per-call host canary markers (the only canary source; there is no global registry). */
  canaryMarkers?: ReadonlyArray<string | RegisteredCanaryMarker> | null | undefined
}): ReadDisclosureResult {
  const { steps, probe, allowSameTenantOrgFields = false, canaryMarkers } = args
  const no = (reason: string): ReadDisclosureResult => ({ satisfied: false, fields: [], reason })
  if (probe.json === undefined || typeof probe.json !== 'object' || probe.json === null) {
    return no(
      'The probe response body is not a JSON record, so no object-scoped attribute can be bound to a victim.',
    )
  }
  if (probeOwnsServedRecord(probe, steps))
    return no('The served record names the probe actor as its owner (self-read).')
  if (!stepServesRecord(probe))
    return no('The probe 2xx is a semantic denial/error envelope, not a served record.')
  if (foldedReadback(probe))
    return no('The probe response repeats a JSON key and has no single unambiguous reading.')
  // RT-authz #1: no other principal's control (or proven boundary) = no privacy proof. R3-05: an object-ID-free
  // read ALSO needs foreign data, a canary or victim write provenance.
  if (
    !allowSameTenantOrgFields &&
    !hasForeignTenantOrOwnerDisclosure(steps, probe, undefined, canaryMarkers) &&
    (!steps.some(
      st =>
        st !== probe &&
        st.arm === 'control' &&
        controlTargetsClaimObject(st, probe) &&
        !(probe.actor.handle && st.actor.handle === probe.actor.handle),
    ) ||
      (!isObjectScopedRequest(probe) &&
        !crossTenantReadBindsVictimRecord(probe, { steps, objectScoped: false }).bound))
  ) {
    return no(
      'The probe is a lone read with no control arm from another principal (no differential) ' +
        'or binds no foreign record.',
    )
  }
  const probeFields = flattenJson(probe.json)
  const controls = steps.filter(
    step => step.arm === 'control' && step.json !== undefined && step.json !== null,
  )
  // A public/anonymous read that returns the same body proves nothing about entitlement. Compare
  // against every anonymous control on the route: the variant body must differ from it.
  const anonymousBodies = steps
    .filter(
      step =>
        step.arm === 'control' &&
        step.actor.handle === null &&
        typeof step.body === 'string' &&
        step.body.length > 0,
    )
    .map(step => step.body as string)
  const probeBodyText = typeof probe.body === 'string' ? probe.body : safeJson(probe.json)
  if (anonymousBodies.some(body => body === probeBodyText)) {
    return no(
      'The probe body is byte-identical to an anonymous control read, so the response is public data rather than an entitlement crossing.',
    )
  }
  const nonBlankLabel = (raw: string | null): string | null => {
    const trimmed = raw?.trim()
    return trimmed ? trimmed.toLowerCase() : null
  }
  const probeHandleLower = nonBlankLabel(probe.actor.handle)
  // Another principal is a positive witness: a blank/whitespace label on either side vetoes it (never reads as "other").
  const isOtherPrincipal = (handle: string | null): boolean => {
    const other = nonBlankLabel(handle)
    if (probeHandleLower === null || other === null) return false
    return other !== probeHandleLower
  }
  const otherPrincipalControls = controls.filter(
    control =>
      isSuccess(control.status) &&
      isOtherPrincipal(control.actor.handle) &&
      !foldedReadback(control) &&
      stepServesRecord(control) &&
      controlTargetsClaimObject(control, probe),
  )
  const exactProbeHandleLower = probeHandleLower === null ? null : probe.actor.handle!.toLowerCase()
  const probeBaselines =
    exactProbeHandleLower === null
      ? []
      : steps.filter(
          step =>
            step !== probe &&
            step.arm !== 'probe' &&
            isSuccess(step.status) &&
            step.actor.handle !== null &&
            step.actor.handle.toLowerCase() === exactProbeHandleLower &&
            step.json !== undefined &&
            step.json !== null &&
            typeof step.json === 'object' &&
            stepServesRecord(step),
        )
  // QA-4C9322568-FLUSH2: "absent/differs from the probe's own baseline" is a positive disclosure witness, so it reads
  // only complete, unambiguous baseline walks; any exhausted or folded baseline voids baseline disclosure.
  let baselineValues: Map<string, Set<string>> | null = null
  let sameTargetBaselineComplete = false
  if (probeBaselines.length > 0) {
    const merged = new Map<string, Set<string>>()
    let complete = true
    for (const step of probeBaselines) {
      if (foldedReadback(step)) {
        complete = false
        break
      }
      const walk = collectJsonLeavesBounded(step.json)
      if (walk.kind !== 'ok') {
        complete = false
        break
      }
      if (sameImpactTarget(step, probe)) sameTargetBaselineComplete = true
      for (const leaf of walk.value) {
        const val = deRedactIdentity(String(leaf.value).trim())
        let seen = merged.get(leaf.path)
        if (!seen) {
          seen = new Set()
          merged.set(leaf.path, seen)
        }
        seen.add(val)
      }
    }
    if (complete) baselineValues = merged
  }
  const probeIdentities = new Set(
    [probe.actor.handle, probe.actor.tenant, ...(probe.actor.tenants ?? []), probe.actor.role]
      .filter((value): value is string => Boolean(value))
      .map(value => value.toLowerCase()),
  )
  const controlIdentities = new Set<string>()
  for (const control of otherPrincipalControls) {
    for (const value of [
      control.actor.handle,
      control.actor.tenant,
      ...(control.actor.tenants ?? []),
    ]) {
      if (value) controlIdentities.add(value.toLowerCase())
    }
  }
  const matched: string[] = []
  for (const [path, rawValue] of probeFields) {
    const leaf = deRedactIdentity(path.split('.').pop() ?? '')
    const value = deRedactIdentity(rawValue.trim())
    if (
      !value ||
      value === 'null' ||
      value === 'undefined' ||
      value === '0' ||
      value === 'false' ||
      value === 'true'
    )
      continue
    if (probeIdentities.has(value)) continue
    // A value an anonymous caller also receives is public, not a protected disclosure.
    if (anonymousBodies.some(body => body.includes(rawValue) || body.includes(value))) continue
    if (OWNER_SCOPED_RE.test(leaf)) {
      const baselineSeen = baselineValues?.get(path)
      const inOwnBaseline = baselineSeen?.has(value) === true
      const boundToControl =
        !inOwnBaseline &&
        (controlIdentities.has(value) ||
          otherPrincipalControls.some(
            control =>
              control.json != null &&
              deRedactIdentity(flattenJson(control.json).get(path) ?? '') === value,
          ))
      const absentFromBaseline =
        baselineValues !== null && sameTargetBaselineComplete && baselineSeen === undefined
      const differsFromBaseline =
        baselineValues !== null && baselineSeen !== undefined && !inOwnBaseline
      if (boundToControl || absentFromBaseline || differsFromBaseline) matched.push(path)
      continue
    }
    // Non-public payload (private note, secret material) with a substantive value is disclosure even
    // without a same-route control: it is not a public field the attacker could have read anyway.
    if (PRIVATE_DATA_RE.test(leaf) && value.length >= 4 && !/^\[?redacted/i.test(value))
      matched.push(path)
  }
  if (matched.length === 0) {
    return {
      satisfied: false,
      fields: [],
      reason:
        'The probe response exposes no owner-scoped, identifier-binding non-public attribute bound to another actor; a differing body without a victim-owned field is not object-level disclosure.',
    }
  }
  if (!allowSameTenantOrgFields) {
    // c60-dcb4c49ebf: veto polarity (a same-tenant serve of an `unknown`-effect control still vetoes).
    const sameTenantControlRead = controls.some(
      control =>
        stepMayReadState(control) &&
        isSuccess(control.status) &&
        relatedRoute(control, probe) &&
        actorsShareTenant(control.actor, probe.actor),
    )
    const crossTenantControlRead = controls.some(
      control =>
        stepReadsState(control) &&
        isSuccess(control.status) &&
        controlTargetsClaimObject(control, probe) &&
        actorsAreCrossTenant(control.actor, probe.actor),
    )
    const authPeerDenied = steps.some(
      control =>
        control.arm === 'control' &&
        control.actor.handle !== null &&
        isPeerDenialControl(control) &&
        sameImpactTarget(control, probe) &&
        !isBogusIdSelectivity404(control, probe, steps) &&
        (actorsShareTenant(control.actor, probe.actor) ||
          (actorTenants(control.actor).size === 0 && actorTenants(probe.actor).size === 0)),
    )
    const sameTenantOrgRead =
      (sameTenantControlRead || responseScopedToOwnTenant(probe, steps)) &&
      !crossTenantControlRead &&
      !authPeerDenied
    if (sameTenantOrgRead) {
      const secretFields = matched.filter(path =>
        SAME_TENANT_SECRET_FIELD_RE.test(path.split('.').pop() ?? ''),
      )
      if (secretFields.length === 0) {
        return {
          satisfied: false,
          fields: [],
          reason: `Same-tenant read of org-shared resource (${matched.slice(0, 6).join(', ')}) without a cross-tenant crossing or authenticated peer denial: members of the same tenant legitimately share tenant-scoped records.`,
        }
      }
      return {
        satisfied: true,
        fields: secretFields.slice(0, 8),
        reason: `Owner-scoped secret field(s) disclosed: ${secretFields.slice(0, 6).join(', ')}.`,
      }
    }
  }
  return {
    satisfied: true,
    fields: matched.slice(0, 8),
    reason: `Owner-scoped non-public field(s) disclosed: ${matched.slice(0, 6).join(', ')}.`,
  }
}

/**
 * Same resource tree for business-logic transitions: equal/ancestor route family (`relatedRoute`), OR sibling
 * sub-resources under the same concrete object-scoped parent (e.g. `GET /api/wallets/acct_a/balance` and `POST
 * /api/wallets/acct_a/deposit` both under `/api/wallets/acct_a`).
 */
export function relatedBusinessLogicRoute(a: ImpactStep, b: ImpactStep): boolean {
  if (relatedRoute(a, b)) return true
  const parentOf = (step: ImpactStep): string | null => {
    const raw =
      (step.pathAndQuery ?? step.route ?? '')
        .split('?')[0]
        ?.split('#')[0]
        ?.replace(/\/{2,}/g, '/')
        .replace(/\/+$/, '') ?? ''
    const parts = raw.split('/').filter(Boolean)
    if (parts.length < 3) return null
    const parent = `/${parts.slice(0, -1).join('/')}`
    return isConcreteResourcePath({ route: parent, pathAndQuery: parent })
      ? parent.toLowerCase()
      : null
  }
  const pa = parentOf(a)
  const pb = parentOf(b)
  return pa !== null && pb !== null && pa === pb
}

export function assessCsrfImpact(
  input: ImpactInput & { targetOrigin?: string | null },
): CsrfAssessment {
  const steps = input.steps
  const probes = steps.filter(step => step.arm === 'probe')
  const mutatingProbe =
    probes.find(step => isMutatingMethod(step.method) && isSuccess(step.status)) ?? null
  const labels = {
    ambient: mutatingProbe?.actor.auth ?? ('unknown' as AmbientAuth),
    sameSite: mutatingProbe?.actor.sameSite ?? null,
    crossSite: false,
    persisted: false,
    oracleDeclared: hasOracle(input.oracleEvents, ['csrf_state_change']),
  }
  const no = (reason: string): CsrfAssessment => ({
    required: true,
    satisfied: false,
    reason,
    evidence: labels,
  })
  if (!mutatingProbe) return no('CSRF claim has no successful state-changing probe step.')
  const csrfOriginGap = firstOriginGap(steps, mutatingProbe)
  if (csrfOriginGap) return no(`${csrfOriginGap.rejectedBy}: ${csrfOriginGap.reason}`)
  const auth = mutatingProbe.actor.auth
  if (auth === 'bearer' || auth === 'header') {
    return no(
      `CSRF claim dismissed: the probe authenticates with ${auth} credentials, which a cross-site form cannot attach (not CSRF-able).`,
    )
  }
  if (auth !== 'cookie') {
    return no(
      'CSRF claim dismissed: no ambient browser cookie is recorded for the probe actor, so the request is not browser-reachable as a CSRF.',
    )
  }
  // An omitted / unrecorded SameSite is Lax (browser default), never None; only an explicit None rides a write.
  const sameSite = (labels.sameSite ?? 'lax').trim().toLowerCase()
  if (sameSite === 'strict') {
    return no(
      'CSRF claim dismissed: the session cookie is SameSite=Strict, so a cross-site request cannot carry it.',
    )
  }
  if (sameSite !== 'none' && !isReadMethod(mutatingProbe.method)) {
    return no(
      `CSRF claim dismissed: the session cookie is SameSite=${labels.sameSite ?? 'Lax (omitted, browser default)'} and ${mutatingProbe.method} is not a top-level GET/HEAD navigation, so the cookie is not attached.`,
    )
  }
  // Fetch CORS: a non-safelisted method, Content-Type or header is preflighted, and no cleared credentialed preflight
  // is in evidence here, so the cross-site page never sends it (fail closed; an unreadable header map is unsafe).
  const unsafeHeaders = corsUnsafeHeaderNames(mutatingProbe.requestHeaders)
  if (
    !isCorsSafelistedMethod(mutatingProbe.method.trim().toUpperCase()) ||
    unsafeHeaders === null ||
    unsafeHeaders.length > 0
  ) {
    return no(
      `CSRF claim dismissed: ${mutatingProbe.method} with request header(s) [${(unsafeHeaders ?? ['unreadable']).join(', ')}] is not a CORS simple request, so a cross-site page cannot send it without a credentialed preflight.`,
    )
  }
  const originHeader = headerValue(mutatingProbe.requestHeaders, 'origin')
  const referer = headerValue(mutatingProbe.requestHeaders, 'referer')
  const site = compareSchemefulSite(originHeader ?? referer, input.targetOrigin)
  const crossSite = site.kind === 'cross-site'
  labels.crossSite = crossSite
  if (!crossSite) {
    return no(
      `CSRF claim dismissed: the recorded request Origin/Referer is not provably cross-site to the target (${site.kind === 'indeterminate' ? site.reason : site.kind}).`,
    )
  }
  if (!labels.oracleDeclared) {
    return no(
      'CSRF claim dismissed: the route does not carry a csrf_state_change impact oracle, so a token-less write on it has no modelled impact.',
    )
  }
  const persistence = findPersistence(input, mutatingProbe)
  labels.persisted = persistence.persisted
  if (!persistence.persisted) {
    return no(
      `CSRF claim accepted the request but no state change persisted: ${persistence.reason}.`,
    )
  }
  return {
    required: true,
    satisfied: true,
    reason: `Cross-site form POST carried the ambient SameSite=${labels.sameSite ?? 'unspecified'} cookie, the csrf_state_change oracle is declared, and ${persistence.reason}.`,
    evidence: labels,
  }
}

/** Canonical machine-readable labels for a *verified* impact class. */
export interface EvidenceClassLabel {
  vulnClass: string
  cwe: string
  category: string
}

const IMPACT_CLASS_LABELS: Record<string, EvidenceClassLabel> = buildImpactClassLabels()

export const IMPACT_CLASS_CWES: Record<string, number[]> = buildImpactClassCwes()

/** Label for a verified impact class, or null when the class has no single canonical label. */
export function evidenceClassLabel(
  impactClass: string | null | undefined,
): EvidenceClassLabel | null {
  return impactClass ? (IMPACT_CLASS_LABELS[impactClass] ?? null) : null
}

/**
 * Align a claim's machine-readable class with the *verified* evidence class. Only applied when the
 * evidence class is specific (mass assignment, csrf, markup, disclosure, business logic) and the
 * declared CWE is outside that class's family: e.g. a `tenant_id` overpost reported as BOLA
 * (CWE-639) is mass assignment (CWE-915). Authorization evidence never relabels a claim.
 */
export function alignClaimClass(
  claim: { cwe?: string | null; category?: string | null; vulnClass?: string | null },
  impactClass: string | null | undefined,
): EvidenceClassLabel | null {
  const label = evidenceClassLabel(impactClass)
  if (!label) return null
  const family = (impactClass ? IMPACT_CLASS_CWES[impactClass] : undefined) ?? []
  const declared = /(\d+)/.exec(claim.cwe ?? '')?.[1]
  if (declared !== undefined && family.includes(Number(declared))) return null
  return label
}

/** Host browser-trace sinks that witness client-side script execution (the `assessMarkupImpact` event names). */
const BROWSER_EXECUTION_SINKS: readonly string[] = ['browser_xss_executed', 'dom_xss_executed']

/**
 * Oracle Shape #4 (`R2-C-5`): true only when a receipt-cited, host-sealed browser trace recorded an execution sink.
 * The caller passes ONLY cited traces already bound to the receipt target origin; a non-execution sink (`dom_xss`,
 * `postmessage`, ...) or an empty sink list never attests execution.
 */
export function citedTracesAttestBrowserExecution(
  traces: ReadonlyArray<{ readonly sinks?: readonly string[] }>,
): boolean {
  return traces.some(trace => (trace.sinks ?? []).some(s => BROWSER_EXECUTION_SINKS.includes(s)))
}

/**
 * True when the declared oracle event names a class whose evidence the verifier can check. `browser_xss_executed`
 * is checkable only against a cited host browser trace (`hostBrowserExecution`); a bare declared event never attests.
 */
export function knownOracleEvent(event: string, hostBrowserExecution: boolean): boolean {
  if (event === 'browser_xss_executed') return hostBrowserExecution
  return [
    'cross_tenant_read',
    'cross_tenant_write',
    'privilege_escalation',
    'mass_assignment',
    'invariant_violation',
    'csrf_state_change',
    'state_delta',
    'workflow_skip',
    'secret_disclosed',
  ].includes(event)
}

// --- Universal boundary control (default-deny) ---

/** Collapse path identifiers so a negative/foreign-id control matches the real resource route. */
export function routeFamily(pathAndQuery: string | null | undefined): string {
  if (!pathAndQuery) return ''
  const path =
    ((pathAndQuery.split('?')[0] ?? '').split('#')[0] ?? '')
      .replace(/\/{2,}/g, '/')
      .replace(/\/+$/, '')
      .toLowerCase() || '/'
  return (
    path
      .split('/')
      .map(segment => {
        // A version segment (`v1`) is id-shaped below yet names the API version, never a resource.
        if (/^v\d+$/.test(segment)) return segment
        const idShaped =
          /(?:^|[-_.])\d|^[0-9a-f]{8,}$|^[a-z]{2,10}_[A-Za-z0-9_-]{4,}$|^[A-Za-z0-9_-]*\d[A-Za-z0-9_-]*$/.test(
            segment,
          )
        if (idShaped && (segment.length >= 4 || /^[a-z]\d{1,3}$/i.test(segment))) return ':id'
        return segment
      })
      .join('/') || '/'
  )
}
