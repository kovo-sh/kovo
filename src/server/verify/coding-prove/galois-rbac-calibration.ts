/**
 * Active Galois RBAC calibration (`layer: verify`, pure: no I/O, no clock). The Object-ACL Separation Axiom: a probe
 * persona's authz denial (wire `403` or a typed `400` / `422` / envelope denial, {@link readOutcomeOf}) on a read
 * calibrates ROLE dominance only when that refusal cannot be a per-object ownership refusal.
 *
 * A refused read's operation (its canonical lead operation key, `canonicalLeadOperationKey`) is calibrated when
 *   - `object_unscoped`: the canonical template binds no object (`:id`) segment, so no per-object ACL can answer it; or
 *   - `uniform_multi_owner`: the template is object-scoped, the probe persona was refused on instances attested as
 *     owned (served `2xx` on that exact path) by >= 2 DISTINCT non-probe personas, and was never served `2xx` on any
 *     instance of it: the refusal is uniform across owners, so it is the operation's role gate, not one object's ACL.
 * Every other object-scoped template is `object_acl_confounded`: replaying it as an outranking peer could mint a
 * "role dominance" witness out of a mere ownership refusal, so the dominance broker never replays it. Calibration only
 * ever removes dominance candidates (it never mints, pairs or confirms): the untouched kernel still judges every pair.
 */
import { assertNever } from '../../run-status.ts'
import type { RecordedRequestExchange } from '../../core/ports/recorded-exchange.ts'
import {
  canonicalLeadOperationKey,
  splitLeadOperationKey,
} from '../../core/url/lead-operation-key.ts'
import { isRecordedAuthzDenial } from '../inline/live-dynamic-role-premises.ts'

/** How a recorded read was answered: `refused` (an authz denial), `served` (any other `2xx`), else `inconclusive`. */
export type ReadOutcome = 'served' | 'refused' | 'inconclusive'

/**
 * The ONE read classification of RBAC calibration, dominance pairing and collection-gate replay: the live ledger's own
 * authz denial leg, so a `2xx` typed envelope denial is refused (never served) and a plain validation `400` / `422` is
 * neither.
 */
export function readOutcomeOf(ex: RecordedRequestExchange): ReadOutcome {
  if (isRecordedAuthzDenial(ex)) return 'refused'
  return ex.status >= 200 && ex.status <= 299 ? 'served' : 'inconclusive'
}

/** One recorded safe read on the probe origin as calibration reads it (persona + outcome over an exact path). */
export interface CalibrationRead {
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string
  readonly outcome: ReadOutcome
}

/** Why an object-scoped template cannot calibrate role dominance (closed). */
export type ObjectAclConfound =
  /** Fewer than 2 distinct non-probe owners attested on the refused instances. */
  | { readonly kind: 'owners_below_two'; readonly owners: readonly string[] }
  /** The probe persona was served on some instance: the refusal is per-object, not uniform. */
  | { readonly kind: 'probe_served_instance'; readonly path: string }

/** The calibration of one refused operation template (closed). */
export type RoleDominanceCalibration =
  | { readonly kind: 'calibrated'; readonly basis: 'object_unscoped' }
  | {
      readonly kind: 'calibrated'
      readonly basis: 'uniform_multi_owner'
      readonly owners: readonly string[]
    }
  | { readonly kind: 'object_acl_confounded'; readonly confound: ObjectAclConfound }

/** Distinct owners a uniform object-scoped refusal must span (the axiom's own floor, not a budget). */
const UNIFORM_OWNER_FLOOR = 2

const pathOnly = (pathAndQuery: string): string => {
  const cut = [pathAndQuery.indexOf('?'), pathAndQuery.indexOf('#')].filter(i => i >= 0)
  return cut.length === 0 ? pathAndQuery : pathAndQuery.slice(0, Math.min(...cut))
}
const isSafeRead = (method: string): boolean => {
  const m = method.trim().toUpperCase()
  return m === 'GET' || m === 'HEAD'
}

/** The canonical `GET` template a read's exact path folds to (the one key the dominance broker groups on). */
export const readTemplateOf = (pathAndQuery: string): string =>
  canonicalLeadOperationKey('GET', pathOnly(pathAndQuery))

const objectScoped = (template: string): boolean =>
  splitLeadOperationKey(template)
    .path.split('/')
    .some(seg => seg === ':id')

/**
 * Calibrate every template the probe persona was refused a safe read on, keyed by {@link readTemplateOf}.
 * `persona` comparison is on the caller's normalized ids (the broker passes `norm`-ed ones).
 */
export function calibrateRoleDominance(input: {
  readonly reads: readonly CalibrationRead[]
  readonly probePersona: string
}): ReadonlyMap<string, RoleDominanceCalibration> {
  const safe = input.reads.filter(r => isSafeRead(r.method))
  const refused = new Map<string, Set<string>>()
  for (const r of safe) {
    if (r.persona !== input.probePersona || r.outcome !== 'refused') continue
    const t = readTemplateOf(r.pathAndQuery)
    const paths = refused.get(t) ?? new Set<string>()
    paths.add(pathOnly(r.pathAndQuery))
    refused.set(t, paths)
  }
  const out = new Map<string, RoleDominanceCalibration>()
  for (const [template, paths] of refused) {
    if (!objectScoped(template)) {
      out.set(template, { kind: 'calibrated', basis: 'object_unscoped' })
      continue
    }
    const served = safe.find(
      r =>
        r.persona === input.probePersona &&
        r.outcome === 'served' &&
        readTemplateOf(r.pathAndQuery) === template,
    )
    if (served !== undefined) {
      const confound = {
        kind: 'probe_served_instance',
        path: pathOnly(served.pathAndQuery),
      } as const
      out.set(template, { kind: 'object_acl_confounded', confound })
      continue
    }
    const owners = [
      ...new Set(
        safe
          .filter(
            r =>
              r.persona !== input.probePersona &&
              r.persona !== '' &&
              r.outcome === 'served' &&
              paths.has(pathOnly(r.pathAndQuery)),
          )
          .map(r => r.persona),
      ),
    ].sort()
    out.set(
      template,
      owners.length >= UNIFORM_OWNER_FLOOR
        ? { kind: 'calibrated', basis: 'uniform_multi_owner', owners }
        : { kind: 'object_acl_confounded', confound: { kind: 'owners_below_two', owners } },
    )
  }
  return out
}

/** The counter tag of a calibration (`calibrated.<basis>` / `confounded.<confound>`). */
export function calibrationTag(c: RoleDominanceCalibration): string {
  switch (c.kind) {
    case 'calibrated':
      return `calibrated.${c.basis}`
    case 'object_acl_confounded':
      return `confounded.${c.confound.kind}`
    default:
      return assertNever(c, 'RoleDominanceCalibration')
  }
}
