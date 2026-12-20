/**
 * C95-S1C: positional `CodecPath` derivation for the causal typed-state-delta settlement (`layer: verify`; pure, sync,
 * zero-I/O, zero-regex, zero-wordlist).
 *
 * The kernel (`kernel/causal/entity-binding.ts`, `kernel/causal/delta-witness.ts`) judges values only at a declared
 * codec path. This leaf projects host-sealed documents (`toCodecDocument`) and derives the entity path by structure and
 * typed value alone: `entityPath` is the UNIQUE position of the created entity's handle in the create response
 * (optionally narrowed to the positions where every readback holds the same typed handle). The write's changed-field
 * targets (the mint field and K6's JSON small-domain target) walk the same `positionedLeaves` in
 * `prove-transition-target-derivation.ts`.
 * A `text/html` page is positional only through its named W3C form controls (the kernel's own
 * `decodeHtmlFormDocument`, `[form key, control name]` paths), so entity / mint derivations serve JSON and HTML alike.
 * Key names never select a path: zero, two or more matching positions fail closed. The chosen path is re-judged by the
 * kernel's own `bindCreatedEntity` / `entityBoundAt`, so the derivation cannot drift from the kernel.
 * Walks use an explicit stack over a document already bounded by the registered broker body ceiling (no cap of their
 * own); a tree that shares or cycles an object reference is not a codec-decoded tree and fails closed.
 */
import { isBodilessReadMethod } from '../../core/http/method-semantics.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { headerCI, type HeaderBag } from '../../core/http/header-read.ts'
import { decodeHtmlFormDocument } from '../../kernel/causal/html-form-document.ts'
import {
  exchangeNamesCreatedLocation,
  type OutcomeExchange,
} from '../../kernel/support/typed-outcome.ts'
import {
  bindCreatedEntity,
  entityBoundAt,
  type CodecDocument,
  type CodecLeaf,
  type CodecPath,
  type CodecPathSegment,
  type EntityHandle,
} from '../../kernel/causal/entity-binding.ts'

/** Host custody of a sealed response body: only a complete capture can be decoded positionally. */
export type SealedResponseBody =
  | { readonly kind: 'complete'; readonly text: string }
  | { readonly kind: 'truncated' }
  | { readonly kind: 'unobserved' }

/** One host-sealed wire response, as recorded by the broker. */
export interface SealedCodecResponse {
  readonly status: number
  readonly headers: HeaderBag
  readonly body: SealedResponseBody
}

function assertNeverBody(body: never): never {
  throw new TypeError(`unknown sealed response body ${JSON.stringify(body)}`)
}

/** `content-type` essence (type/subtype, lower-cased, parameters dropped). */
function mediaEssence(headers: HeaderBag): string {
  return (headerCI(headers, 'content-type').split(';')[0] ?? '').trim().toLowerCase()
}

const isJsonEssence = (e: string): boolean => e === 'application/json' || e.endsWith('+json')

/**
 * Projects a sealed response onto a kernel `CodecDocument`, fail closed. A complete, unambiguous, lossless 2xx JSON
 * decode is `json`; a complete 2xx `text/html` body is the kernel's `decodeHtmlFormDocument` reading (`html_form`, or
 * `html_document` when its form plane is undecidable). Everything else is `unobserved`: any non-2xx, an uncaptured or
 * truncated body, any other media type, or a JSON text that is malformed, truncated, carries a repeated key or a
 * numeral the double reading loses (`exactNumerals`). c111 W1-A: the producer emits no `redirect` arm (every consumer
 * read it as non-positional, so one fail-closed arm suffices). Gap 2A W2 (M5b): a `302` / `303` PRG create carries no
 * document of its own; its entity document is the owner's served read of exactly its `Location` target
 * (`prgCreateLocationRead`, the kernel's `exchangeNamesCreatedLocation`), never the redirect response.
 */
export function toCodecDocument(response: SealedCodecResponse): CodecDocument {
  const { status } = response
  if (status < 200 || status >= 300) return { kind: 'unobserved' }
  const { body } = response
  switch (body.kind) {
    case 'complete':
      break
    case 'truncated':
    case 'unobserved':
      return { kind: 'unobserved' }
    default:
      return assertNeverBody(body)
  }
  const essence = mediaEssence(response.headers)
  if (essence === 'text/html') return decodeHtmlFormDocument(body.text)
  if (!isJsonEssence(essence)) return { kind: 'unobserved' }
  const wire = parseWireJsonText(body.text)
  if (wire.kind !== 'unique' || wire.exactNumerals.size > 0) return { kind: 'unobserved' }
  return { kind: 'json', root: wire.value }
}

/** The recorded exchange fields a PRG create / owner read pair is judged on (`RecordedProveExchange` structurally). */
export interface PrgCreateExchange extends OutcomeExchange {
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly actorPersona: string
  readonly seq: number
}

/**
 * Gap 2A W2 (M5b): `read` stands for the entity a `302` / `303` PRG `create` made: the create names exactly one
 * same-origin `Location` (the kernel's `exchangeNamesCreatedLocation`, never an auth sink), and `read` is the create
 * principal's later bodiless read of exactly that target on its origin. The kernel re-binds it
 * (`assessCreatedLocationCustody`); a `201` create keeps its own document.
 */
export function prgCreateLocationRead(create: PrgCreateExchange, read: PrgCreateExchange): boolean {
  if (create.status !== 302 && create.status !== 303) return false
  const created = exchangeNamesCreatedLocation(create)
  return (
    created !== null &&
    read.seq > create.seq &&
    read.actorPersona === create.actorPersona &&
    read.origin === create.origin &&
    isBodilessReadMethod(read.method.toUpperCase()) &&
    read.pathAndQuery === `${created.target.pathname}${created.target.search}`
  )
}

/** One scalar leaf of a positional document at its exact codec path. */
export interface PositionedLeaf {
  readonly path: CodecPath
  readonly leaf: CodecLeaf
}

export type LeafWalk =
  | { readonly ok: true; readonly leaves: readonly PositionedLeaf[] }
  | { readonly ok: false; readonly reason: 'non_positional' }

const isObjectNode = (v: unknown): v is object => typeof v === 'object' && v !== null

/** The kernel's scalar projection (`entity-binding.ts` `leafOf`): finite numbers only. */
function scalarLeafOf(v: unknown): CodecLeaf | null {
  if (typeof v === 'string') return { kind: 'string', value: v }
  if (typeof v === 'number') return Number.isFinite(v) ? { kind: 'number', value: v } : null
  if (typeof v === 'boolean') return { kind: 'boolean', value: v }
  if (v === null) return { kind: 'null' }
  return null
}

/** A positional document: a JSON tree or the named controls of an HTML page. */
export const isPositional = (doc: CodecDocument): boolean =>
  doc.kind === 'json' || doc.kind === 'html_form'

/**
 * Every non-root scalar leaf of a `json` document with its exact codec path (own keys, array indexes), or every
 * single-valued control of an `html_form` page (a string leaf). Other documents and trees that revisit an object
 * reference (shared or cyclic) are `non_positional`.
 */
export function positionedLeaves(doc: CodecDocument): LeafWalk {
  if (doc.kind === 'html_form')
    return {
      ok: true,
      leaves: doc.controls.flatMap(({ path, reading }) =>
        reading.kind === 'value' ? [{ path, leaf: { kind: 'string', value: reading.value } }] : [],
      ),
    }
  if (doc.kind !== 'json') return { ok: false, reason: 'non_positional' }
  const leaves: PositionedLeaf[] = []
  const seen = new Set<object>()
  const stack: { readonly node: unknown; readonly path: CodecPath }[] = [
    { node: doc.root, path: [] },
  ]
  while (stack.length > 0) {
    const { node, path } = stack.pop()!
    if (!isObjectNode(node)) {
      const leaf = scalarLeafOf(node)
      if (leaf !== null && path.length > 0) leaves.push({ path, leaf })
      continue
    }
    if (seen.has(node)) return { ok: false, reason: 'non_positional' }
    seen.add(node)
    const children: { readonly segment: CodecPathSegment; readonly child: unknown }[] =
      Array.isArray(node)
        ? node.map((child: unknown, index) => ({ segment: { kind: 'index', index }, child }))
        : Object.entries(node).map(([key, child]) => ({ segment: { kind: 'key', key }, child }))
    for (let i = children.length - 1; i >= 0; i--) {
      const { segment, child } = children[i]!
      stack.push({ node: child, path: Object.freeze([...path, Object.freeze(segment)]) })
    }
  }
  return { ok: true, leaves }
}

const leafIsHandle = (leaf: CodecLeaf, handle: EntityHandle): boolean =>
  (leaf.kind === 'string' && handle.kind === 'string' && leaf.value === handle.value) ||
  (leaf.kind === 'number' && handle.kind === 'number' && leaf.value === handle.value)

export type EntityPathReason =
  | 'non_positional'
  | 'handle_not_identifier'
  | 'not_found'
  | 'ambiguous_entity_path'

export type EntityPathResult =
  | { readonly ok: true; readonly entityPath: CodecPath }
  | { readonly ok: false; readonly reason: EntityPathReason }

/** DJ-3 S4: a sibling entity read: the same read addressed at another handle, with its own sealed document. */
export interface SiblingEntityDoc {
  readonly handle: EntityHandle
  readonly doc: CodecDocument
}

/**
 * The UNIQUE codec path at which `createDoc` holds exactly the typed `candidateHandle` (`'5'` never equals `5`; the
 * root is never a position). Each readback in `readbackDocs` (empty = none) narrows the candidates to the positions
 * where it holds the same typed handle; a non-positional readback fails closed. DJ-3 S4: each positional sibling read
 * (`siblings`) of a DISTINCT same-kind handle narrows every candidate to the positions where that sibling holds its own
 * handle (a small-ID key collides with foreign keys / enums at the target, rarely at both); a same-handle sibling
 * proves nothing and never narrows. Zero positions is `not_found`, more than one is `ambiguous_entity_path`.
 */
export function deriveEntityPath(
  createDoc: CodecDocument,
  candidateHandle: EntityHandle,
  readbackDocs: readonly CodecDocument[],
  siblings: readonly SiblingEntityDoc[] = [],
): EntityPathResult {
  const identifier =
    candidateHandle.kind === 'string'
      ? candidateHandle.value.length > 0
      : Number.isSafeInteger(candidateHandle.value)
  if (!identifier) return { ok: false, reason: 'handle_not_identifier' }
  if (!readbackDocs.every(isPositional)) return { ok: false, reason: 'non_positional' }
  const walk = positionedLeaves(createDoc)
  if (!walk.ok) return walk
  const distinct = siblings.filter(
    s =>
      s.handle.kind === candidateHandle.kind &&
      s.handle.value !== candidateHandle.value &&
      isPositional(s.doc),
  )
  const candidates = walk.leaves
    .filter(({ leaf }) => leafIsHandle(leaf, candidateHandle))
    .map(({ path }) => path)
    .filter(path =>
      readbackDocs.every(doc => entityBoundAt({ path, handle: candidateHandle }, doc).ok),
    )
    .filter(path => distinct.every(s => entityBoundAt({ path, handle: s.handle }, s.doc).ok))
  const [entityPath] = candidates
  if (entityPath === undefined) return { ok: false, reason: 'not_found' }
  if (candidates.length > 1) return { ok: false, reason: 'ambiguous_entity_path' }
  // The kernel re-binds the derived position: the derivation can never admit what the kernel would refuse.
  const bound = bindCreatedEntity(createDoc, entityPath)
  if (!bound.ok || !leafIsHandle(bound.binding.handle, candidateHandle))
    return { ok: false, reason: 'not_found' }
  return { ok: true, entityPath }
}
