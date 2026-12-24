/**
 * Gen10-W2 (R3-05): the ONE `2xx` typed-denial reading shared by the RBAC read premise (`intra-tenant-rbac-read-premise`),
 * resource-scoped RBAC (`resource-scoped-rbac`) and the wire role-order sealer: a single GraphQL operation / tRPC
 * procedure / JSON-RPC call whose RAW response text is a clean typed `forbidden` envelope.
 *
 * Holds only when ALL of: the request decodes to one non-batch `graphql` / `trpc` / `jsonrpc` operation; the raw body decodes as JSON
 * with no repeated key (a last-wins fold could hide surviving data); {@link classifyTypedDenialEnvelope} reads a clean
 * `forbidden` denial (every error a structured denial code, `data` strictly `null` / absent, no partial surviving data);
 * and the ONE typed fold ({@link foldTranscriptEntryOutcome}, as the sealed fold reads it) agrees it is a `forbidden` envelope. Callers hand in sealed readings
 * only (raw text and decoded operation from the EvidenceView / custody view); pre-parsed `responseJson` is never read.
 * Pure, synchronous, zero I/O.
 */
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { classifyTypedDenialEnvelope } from '../../protocol/typed-denial-envelope.ts'
import type { DecodedRequest } from '../../protocol/operation-ir.ts'
import { typedOutcomeIsForbidden } from '../fact-graph/predicates.ts'
import { foldTranscriptEntryOutcome } from './typed-outcome.ts'

/**
 * `rawBody`: the complete sealed raw response text (`null` when unobserved, cut or kept only pre-parsed); `req`: the
 * sealed decoded request (`null` when undecoded). Either missing fails closed.
 */
export function isTypedEnvelopeForbidden(
  status: number | null,
  rawBody: string | null,
  req: DecodedRequest | null,
): boolean {
  if (!req || req.isBatch === true || rawBody === null) return false
  if (req.transport !== 'graphql' && req.transport !== 'trpc' && req.transport !== 'jsonrpc')
    return false
  const wire = parseWireJsonText(rawBody)
  if (wire.kind !== 'unique') return false
  const env = classifyTypedDenialEnvelope(req.transport, wire.value)
  if (env.kind !== 'clean_denial' || env.denial !== 'forbidden') return false
  const fold = foldTranscriptEntryOutcome(
    { step: { status, method: req.key.method, body: rawBody, json: wire.value } },
    req,
  )
  return typedOutcomeIsForbidden(fold) && fold.source === 'envelope'
}
