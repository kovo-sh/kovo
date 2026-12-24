/**
 * FL-ANCHOR-ID: the server-minted created-object id of a NON-echoing GraphQL create, e.g. `mutation { createRecord(body:
 * <canary>) { id } }` -> `{"data":{"createRecord":{"id":"r1"}}}`: GraphQL names the created record one level below the
 * response root (`data.<rootField>`), never at the root a REST create uses. Empty on any doubt:
 *   - a single (non-batch) 2xx GraphQL exchange whose response object is exactly `{data}` (any `errors` / `extensions`
 *     sibling, a partial result, fails closed) and whose `data` names exactly ONE root field holding one plain record;
 *   - the response nowhere carries the canary (a canary-echoing create binds through `echoedCreateBinding` instead);
 *   - that record owns exactly ONE plain `id|uid|uuid|pk` scalar (several, or a non-scalar, is ambiguous);
 *   - the id is server-minted on first sight ({@link serverMintedOnFirstSight}): never sent by the create (a parent /
 *     context id it echoes back, e.g. `createRecord(workspaceId: $w) { id: $w }`), never seen before it.
 * The callers keep every other gate: the create sent the canary, and the probe selects this exact id with owner-wire-mint
 * custody (`selectorCreatedId` -> `wireSelectorCustody`) plus the exact-object credit.
 */
import { isHttp2xx } from '../fact-graph/predicates.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { subtreeContainsCanary } from '../support/tenancy-context-helpers.ts'
import { isIdScalar, isRec } from '../support/tenancy-response-leaf-primitives.ts'
import { responseLeaf, serverMintedOnFirstSight } from './tenancy-context-swap.ts'

const PLAIN_ID_KEYS: ReadonlySet<string> = new Set(['id', 'uid', 'uuid', 'pk'])
const plainIdKey = (k: string): boolean => PLAIN_ID_KEYS.has(k.toLowerCase().replace(/[_-]/g, ''))

/** The ONE server-minted `data.<rootField>` id of a non-echoing GraphQL create `anchorFact` (else `[]`). */
export function graphqlCreatedIdCandidates(
  anchorFact: FactExchange,
  victimCanary: string,
  priorExchanges: readonly FactExchange[],
): string[] {
  if (anchorFact.transport !== 'graphql' || anchorFact.isBatch || !isHttp2xx(anchorFact.status))
    return []
  const root = responseLeaf(anchorFact)
  if (!isRec(root) || Object.keys(root).length !== 1 || !isRec(root.data)) return []
  if (subtreeContainsCanary(root, victimCanary)) return []
  const fields = Object.values(root.data)
  const rec = fields.length === 1 ? fields[0] : undefined
  if (!isRec(rec)) return []
  const ids = Object.entries(rec).filter(([k]) => plainIdKey(k))
  const v = ids.length === 1 ? ids[0]![1] : undefined
  if (!isIdScalar(v)) return []
  const id = String(v)
  return id.trim() === id && id !== '' && serverMintedOnFirstSight(anchorFact, id, plainIdKey, priorExchanges)
    ? [id]
    : []
}
