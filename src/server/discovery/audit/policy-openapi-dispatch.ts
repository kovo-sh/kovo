/**
 * C62-W3 M6 wire-observed OpenAPI dispatch (`layer: discovery`, advisory targeting only, never a verdict input).
 *
 * Residual Heuristic (Debt): delete this module once C61 route-IR carries the declared OpenAPI `operationId` on every
 * wire-recorded `CanonicalOperationKey` (C61 `operationId` carriage in route-IR), so the CAM guard resolver keys policy
 * premises off route-IR alone.
 *
 * {@link indexWireObservedOpenApiOps} reads the repo's standalone spec files (`readOpenApiSpecFiles`, bounded by the
 * policy walk budget, `truncated` surfaced) and indexes `operationId -> CanonicalOperationKey` ONLY for operation keys
 * observed on the wire (the caller's host-recorded set): a spec operation no run exchange hit is never indexed, so a
 * stale or aspirational spec can neither name a route nor widen the guard search. Grammar only: zero role / privilege
 * reading (role semantics stay with `policy-schema-premises.ts`); the guard the alias resolves to is still AST-verified
 * against the WIRE operation by `cam-guard-anchor-verifier.ts`.
 */
import { mintOperationKey, type CanonicalOperationKey } from '../../protocol/operation-key.ts'
import { parseJsonOrYaml } from '../providers/phase0/surface-parsers.ts'
import { isRec, readOpenApiSpecFiles, type SchemaFile } from './openapi-yaml-reader.ts'
import { routeSlotSpecificity } from './sibling-premise-eligibility.ts'
import type { DataAccessObligationScanBudgets } from '../../run-safety-budgets.ts'

/** Narrow contract: one declared spec operation a wire-observed operation key dispatches to. */
export interface PolicyRoleTableFact {
  /** The wire-observed key the fact was indexed for. */
  readonly wireOperationKey: string
  /** The spec's declared template key (`METHOD /teams/{id}`). */
  readonly declaredOperationKey: CanonicalOperationKey
  readonly operationId: string
  readonly specFile: string
}

export interface WireObservedOpenApiIndex {
  /** wire operation key -> its most specific declared spec operation (a specificity tie is dropped, never guessed). */
  readonly byWireKey: ReadonlyMap<string, PolicyRoleTableFact>
  /** The spec walk hit the policy walk budget (truncation telemetry; the index is then partial). */
  readonly truncated: boolean
}

const HTTP_METHODS: ReadonlySet<string> = new Set([
  'get',
  'put',
  'post',
  'delete',
  'patch',
  'head',
  'options',
])

interface SpecOp {
  readonly method: string
  readonly template: string
  readonly operationId: string
  readonly specFile: string
}

function specOpsOf(files: readonly SchemaFile[]): SpecOp[] {
  const out: SpecOp[] = []
  for (const f of files) {
    const doc = parseJsonOrYaml(f.text)
    if (!isRec(doc) || !isRec(doc.paths)) continue
    for (const [template, item] of Object.entries(doc.paths)) {
      if (!template.startsWith('/') || !isRec(item)) continue
      for (const [verb, op] of Object.entries(item)) {
        if (!HTTP_METHODS.has(verb) || !isRec(op) || typeof op.operationId !== 'string') continue
        const operationId = op.operationId.trim()
        if (operationId)
          out.push({ method: verb.toUpperCase(), template, operationId, specFile: f.rel })
      }
    }
  }
  return out
}

/** Index the repo's declared spec operations for the wire-observed REST operation keys only. */
export function indexWireObservedOpenApiOps(
  repoRoot: string,
  walk: DataAccessObligationScanBudgets,
  wireObserved: ReadonlySet<string>,
): WireObservedOpenApiIndex {
  const byWireKey = new Map<string, PolicyRoleTableFact>()
  if (wireObserved.size === 0) return { byWireKey, truncated: false }
  const specs = readOpenApiSpecFiles(repoRoot, walk)
  const ops = specOpsOf(specs.files)
  for (const wireKey of wireObserved) {
    // Slot-exact REST match (shared with the sibling-premise route binder); multiplexed `#opId` keys never match.
    let best = -1
    let hits: SpecOp[] = []
    for (const o of ops) {
      const rank = routeSlotSpecificity(`${o.method} ${o.template}`, wireKey)
      if (rank > best) [best, hits] = [rank, [o]]
      else if (rank === best && rank >= 0) hits.push(o)
    }
    if (hits.length !== 1) continue
    const hit = hits[0]!
    byWireKey.set(wireKey, {
      wireOperationKey: wireKey,
      declaredOperationKey: mintOperationKey({ method: hit.method, endpoint: hit.template }),
      operationId: hit.operationId,
      specFile: hit.specFile,
    })
  }
  return { byWireKey, truncated: specs.truncated }
}
