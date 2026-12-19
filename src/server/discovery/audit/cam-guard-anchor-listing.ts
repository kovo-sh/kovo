/**
 * The argument-less `kovo-run --premise` guard-anchor listing (`layer: discovery`): every canonical operation key of
 * the run's whole-repo policy model (`model.rolePremises`, OpenAPI / SDL `schema_role_annotation` premises excluded:
 * they are advisory targeting only) taken through the guard port's OWN `resolve` path (direct, attested-sibling and
 * OpenAPI-dispatch resolution, then the same `file:line` AST verification), one record per operation that binds a
 * verified route guard. Unresolved operations are dropped, never guessed. Zero heuristics, zero outbound I/O: the
 * listing only reads the mounted repo through the port's cached policy context.
 */
import type { RbacGuardAnchorListing } from '../../core/ports/kovo-scan-runtime.ts'
import type { ExtractedRolePremise } from './policy-model-types.ts'
import { canonicalRoleOperationKey } from './policy-schema-premises.ts'

/** The port `resolve` outcome the listing reads (`CamGuardAnchorResolution`, structurally). */
type ListedResolution =
  | {
      readonly kind: 'resolved'
      readonly anchor: string
      readonly verdict: { readonly requiredRole: string }
    }
  | { readonly kind: 'unresolved'; readonly reason: string }

const byKeyThenAnchor = (a: RbacGuardAnchorListing, b: RbacGuardAnchorListing): number =>
  a.operationKey < b.operationKey
    ? -1
    : a.operationKey > b.operationKey
      ? 1
      : a.anchor < b.anchor
        ? -1
        : a.anchor > b.anchor
          ? 1
          : 0

/** Each distinct non-schema premise operation `resolve` binds, as `{ operationKey, requiredRole, anchor }` (sorted). */
export function listCamGuardAnchors(
  rolePremises: readonly Pick<ExtractedRolePremise, 'kind' | 'operationHint'>[],
  resolve: (operationKey: string) => ListedResolution,
): readonly RbacGuardAnchorListing[] {
  const keys = new Set<string>()
  for (const p of rolePremises)
    if (p.kind !== 'schema_role_annotation') keys.add(canonicalRoleOperationKey(p.operationHint))
  const out: RbacGuardAnchorListing[] = []
  for (const operationKey of keys) {
    const r = resolve(operationKey)
    if (r.kind === 'resolved')
      out.push({ operationKey, requiredRole: r.verdict.requiredRole, anchor: r.anchor })
  }
  return out.sort(byKeyThenAnchor)
}
