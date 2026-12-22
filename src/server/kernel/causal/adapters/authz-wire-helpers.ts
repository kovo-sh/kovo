/**
 * P-2b-1: the pure sealed-wire reading helpers shared by the authz causal bridge and the grant-window hop adapter
 * (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM, zero-regex). Moved verbatim from
 * `authz-causal-bridge-helpers.ts` (which re-exports them) so `grant-window-hops.ts` imports no evaluator-bound module
 * and the `tenancy_canary` effect can run `evaluateGrantWindow` without an import cycle.
 */
import { isCleanWireRefusal } from '../../support/clean-wire-refusal.ts'
import type { CustodyArm, FactEvidenceProjection } from '../../support/typed-outcome.ts'
import { sealedBodyText } from '../../wire-leaves.ts'
import { readCodecPath, type CodecLeaf, type CodecPath } from '../entity-binding.ts'
import { codecDocumentOf } from '../sealed-owner-read.ts'

/** An arm's response JSON plane: a repeated key never folds last-wins; `none` is a partial or non-JSON body. */
type SealedJson =
  | { readonly kind: 'json'; readonly root: unknown }
  | { readonly kind: 'repeated_key' }
  | { readonly kind: 'none' }
export function sealedResponseJson(p: FactEvidenceProjection, arm: CustodyArm): SealedJson {
  const walked = p.view.walkPayload(arm.ref, 'response', '')
  if (walked.kind === 'unwalked' && walked.fact.kind === 'contradicted')
    return { kind: 'repeated_key' }
  if (p.view.envelope(arm.ref).kind !== 'complete') return { kind: 'none' }
  const json = p.view.responseJson(arm.ref)
  return 'kind' in json ? { kind: 'none' } : { kind: 'json', root: p.view.read(json) }
}

/**
 * The scalar at exactly `path` of the arm's complete raw-wire response codec document (`codecDocumentOf`: its JSON
 * tree, or Gap 2A W1 a decidable HTML page's form controls at `[form key, name]`); `null`: a repeated JSON key, a
 * partial envelope, an undecidable body, an ambiguous control or a missing / non-scalar position; never a default.
 */
export function sealedLeafAt(
  p: FactEvidenceProjection,
  arm: CustodyArm,
  path: CodecPath,
): CodecLeaf | null {
  const read = readCodecPath(codecDocumentOf(p, arm), path)
  return read.ok ? read.leaf : null
}

/** The request path's segments (the query is not part of the path; no decoding: an encoded handle never binds). */
export function pathSegments(pathAndQuery: string): readonly string[] {
  const q = pathAndQuery.indexOf('?')
  return (q === -1 ? pathAndQuery : pathAndQuery.slice(0, q)).split('/')
}

/** The raw body text of one plane (`''`: no body; `null`: lossy, truncated or unobserved, never a false reading). */
export function bodyText(
  p: FactEvidenceProjection,
  arm: CustodyArm,
  plane: 'request' | 'response',
): string | null {
  return sealedBodyText(p.view, arm.ref, plane)
}

/**
 * R3-05 / EP-W0: whether `arm` is a clean client rejection without `Set-Cookie` (a refused prior-round write that mutated
 * nothing and minted no cookie): the shared {@link isCleanWireRefusal} over the sealed envelope (complete REST 4xx, no
 * override, partial RPC result, redirect or `Authorization`), plus no sealed `Set-Cookie` (cookie names never excuse one).
 */
export function isCleanClientRejection(p: FactEvidenceProjection, arm: CustodyArm): boolean {
  if (!isCleanWireRefusal(arm.fact, 'client_rejection', p.view.envelope(arm.ref).kind)) return false
  const cookies = p.view.wireHeaders(arm.ref, 'response', 'set-cookie')
  return !('kind' in cookies) && cookies.length === 0
}
