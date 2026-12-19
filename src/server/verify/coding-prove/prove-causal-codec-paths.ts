/**
 * C95-S1C: positional `CodecPath` derivation for the causal typed-state-delta settlement (`layer: verify`; pure, sync,
 * zero-I/O, zero-regex, zero-wordlist).
 *
 * The kernel (`kernel/causal/entity-binding.ts`, `kernel/causal/delta-witness.ts`) judges values only at a declared
 * codec path. This leaf derives those paths from host-sealed documents by structure and typed value alone:
 *  - `entityPath`: the UNIQUE position of the created entity's handle in the create response (optionally narrowed to
 *    the positions where every readback holds the same typed handle);
 *  - `fieldPath`: the UNIQUE position of a host `HostDeltaMint` value in the owner readback, whose baseline scalar at
 *    the same position does not already carry the mint;
 *  - K6 JSON `SmallDomainTarget`: the UNIQUE position whose boolean / safe-integer leaf a JSON readback changed (a
 *    position the owner's two pre-probe reads already disagree on is volatile, e.g. a per-render nonce, never a
 *    target). An HTML page's K6 target is the kernel's own multi-leaf form delta (`small-domain-diff.ts`), never here.
 * A `text/html` page is positional only through its named W3C form controls (the kernel's own
 * `decodeHtmlFormDocument`, `[form key, control name]` paths), so entity / mint derivations serve JSON and HTML alike.
 * Key names never select a path: zero, two or more matching positions fail closed. The chosen path is re-judged by the
 * kernel's own `bindCreatedEntity` / `entityBoundAt` / `readCodecPath`, so the derivation cannot drift from the kernel.
 * Walks use an explicit stack over a document already bounded by the registered broker body ceiling (no cap of their
 * own); a tree that shares or cycles an object reference is not a codec-decoded tree and fails closed.
 */
import { isBodilessReadMethod } from '../../core/http/method-semantics.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { headerCI, type HeaderBag } from '../../core/http/header-read.ts'
import type { HostDeltaMint, SmallDomainTarget } from '../../kernel/causal/delta-witness.ts'
import { decodeHtmlFormDocument } from '../../kernel/causal/html-form-document.ts'
import {
  exchangeNamesCreatedLocation,
  type OutcomeExchange,
} from '../../kernel/support/typed-outcome.ts'
import {
  bindCreatedEntity,
  entityBoundAt,
  readCodecPath,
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

interface PositionedLeaf {
  readonly path: CodecPath
  readonly leaf: CodecLeaf
}

type LeafWalk =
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
const isPositional = (doc: CodecDocument): boolean =>
  doc.kind === 'json' || doc.kind === 'html_form'

/**
 * Every non-root scalar leaf of a `json` document with its exact codec path (own keys, array indexes), or every
 * single-valued control of an `html_form` page (a string leaf). Other documents and trees that revisit an object
 * reference (shared or cyclic) are `non_positional`.
 */
function positionedLeaves(doc: CodecDocument): LeafWalk {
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

/**
 * The UNIQUE codec path at which `createDoc` holds exactly the typed `candidateHandle` (`'5'` never equals `5`; the
 * root is never a position). Each readback in `readbackDocs` (empty = none) narrows the candidates to the positions
 * where it holds the same typed handle; a non-positional readback fails closed. Zero positions is `not_found`, more
 * than one is `ambiguous_entity_path`.
 */
export function deriveEntityPath(
  createDoc: CodecDocument,
  candidateHandle: EntityHandle,
  readbackDocs: readonly CodecDocument[],
): EntityPathResult {
  const identifier =
    candidateHandle.kind === 'string'
      ? candidateHandle.value.length > 0
      : Number.isSafeInteger(candidateHandle.value)
  if (!identifier) return { ok: false, reason: 'handle_not_identifier' }
  if (!readbackDocs.every(isPositional)) return { ok: false, reason: 'non_positional' }
  const walk = positionedLeaves(createDoc)
  if (!walk.ok) return walk
  const candidates = walk.leaves
    .filter(({ leaf }) => leafIsHandle(leaf, candidateHandle))
    .map(({ path }) => path)
    .filter(path =>
      readbackDocs.every(doc => entityBoundAt({ path, handle: candidateHandle }, doc).ok),
    )
  const [entityPath] = candidates
  if (entityPath === undefined) return { ok: false, reason: 'not_found' }
  if (candidates.length > 1) return { ok: false, reason: 'ambiguous_entity_path' }
  // The kernel re-binds the derived position: the derivation can never admit what the kernel would refuse.
  const bound = bindCreatedEntity(createDoc, entityPath)
  if (!bound.ok || !leafIsHandle(bound.binding.handle, candidateHandle))
    return { ok: false, reason: 'not_found' }
  return { ok: true, entityPath }
}

/** First and last day (days since 1970-01-01) with a four-digit ISO-8601 year (the kernel's date-mint domain). */
const FIRST_ISO_DAY = -719_162
const LAST_ISO_DAY = 2_932_896
const DAY_MS = 86_400_000

type MintCarrier =
  | { readonly ok: true; readonly carries: (leaf: CodecLeaf) => boolean }
  | { readonly ok: false; readonly reason: 'small_domain_deferred' | 'mint_outside_domain' }

function assertNeverMint(mint: never): never {
  throw new TypeError(`unknown host delta mint ${JSON.stringify(mint)}`)
}

/**
 * The typed leaves that carry `mint.value` on the wire, mirroring the kernel's `delta-witness.ts` readback predicate
 * (integer: the canonical decimal string or the equal safe-integer number; date: `YYYY-MM-DD` or `YYYY-MM-DDT...`;
 * string: the exact string). Boolean and enum mints are refused as the kernel refuses them.
 */
function mintCarrierOf(mint: HostDeltaMint): MintCarrier {
  switch (mint.kind) {
    case 'boolean':
    case 'enum':
      return { ok: false, reason: 'small_domain_deferred' }
    case 'integer': {
      const wire = mint.value
      return {
        ok: true,
        carries: leaf =>
          (leaf.kind === 'string' && leaf.value === wire) ||
          (leaf.kind === 'number' &&
            Number.isSafeInteger(leaf.value) &&
            String(leaf.value) === wire),
      }
    }
    case 'date': {
      if (
        !Number.isSafeInteger(mint.value) ||
        mint.value < FIRST_ISO_DAY ||
        mint.value > LAST_ISO_DAY
      )
        return { ok: false, reason: 'mint_outside_domain' }
      const day = new Date(mint.value * DAY_MS).toISOString().split('T')[0]!
      return {
        ok: true,
        carries: leaf =>
          leaf.kind === 'string' && (leaf.value === day || leaf.value.startsWith(`${day}T`)),
      }
    }
    case 'string': {
      const wire = mint.value
      return { ok: true, carries: leaf => leaf.kind === 'string' && leaf.value === wire }
    }
    default:
      return assertNeverMint(mint)
  }
}

export type DeltaFieldPathReason =
  | 'non_positional'
  | 'small_domain_deferred'
  | 'mint_outside_domain'
  | 'mint_not_found'
  | 'ambiguous_field_path'
  | 'baseline_field_unread'
  | 'unchanged_from_baseline'

export type DeltaFieldPathResult =
  | { readonly ok: true; readonly fieldPath: CodecPath }
  | { readonly ok: false; readonly reason: DeltaFieldPathReason }

/**
 * The UNIQUE codec path at which `readbackDoc` carries the host mint's value. As the kernel requires, the baseline must
 * hold a readable scalar at that same path (`baseline_field_unread` otherwise) that does not already carry the mint
 * (`unchanged_from_baseline`). Zero readback positions is `mint_not_found`; more than one is `ambiguous_field_path`.
 */
export function deriveDeltaFieldPath(
  baselineDoc: CodecDocument,
  readbackDoc: CodecDocument,
  mint: HostDeltaMint,
): DeltaFieldPathResult {
  if (!isPositional(baselineDoc)) return { ok: false, reason: 'non_positional' }
  const carrier = mintCarrierOf(mint)
  if (!carrier.ok) return carrier
  const walk = positionedLeaves(readbackDoc)
  if (!walk.ok) return walk
  const candidates = walk.leaves.filter(({ leaf }) => carrier.carries(leaf)).map(({ path }) => path)
  const [fieldPath] = candidates
  if (fieldPath === undefined) return { ok: false, reason: 'mint_not_found' }
  if (candidates.length > 1) return { ok: false, reason: 'ambiguous_field_path' }
  // Kernel reads at the derived position (same `readCodecPath` the delta witness judges with).
  const after = readCodecPath(readbackDoc, fieldPath)
  if (!after.ok || !carrier.carries(after.leaf)) return { ok: false, reason: 'mint_not_found' }
  const before = readCodecPath(baselineDoc, fieldPath)
  if (!before.ok) return { ok: false, reason: 'baseline_field_unread' }
  if (carrier.carries(before.leaf)) return { ok: false, reason: 'unchanged_from_baseline' }
  return { ok: true, fieldPath }
}

/** K6: the one small-domain field the owner's reads show the probe changed (`SmallDomainTarget` field arm). */
export type SmallDomainFieldTarget = Extract<SmallDomainTarget, { readonly kind: 'field' }>

export type SmallDomainTargetReason =
  | 'non_positional'
  | 'no_field_changed'
  | 'ambiguous_field_path'
  | 'ambiguous_form_control'
  | 'not_small_domain'

export type SmallDomainTargetResult =
  | { readonly ok: true; readonly target: SmallDomainFieldTarget }
  | { readonly ok: false; readonly reason: SmallDomainTargetReason }

/** Every scalar leaf of a `json` document keyed by its exact path (`null`: not a JSON tree, or not positional). */
function jsonLeavesOf(doc: CodecDocument): ReadonlyMap<string, PositionedLeaf> | null {
  if (doc.kind !== 'json') return null
  const walk = positionedLeaves(doc)
  return walk.ok ? new Map(walk.leaves.map(l => [JSON.stringify(l.path), l])) : null
}

const sameLeaf = (a: CodecLeaf | undefined, b: CodecLeaf | undefined): boolean =>
  a === undefined || b === undefined
    ? a === b
    : a.kind === b.kind && (a.kind === 'null' || (b.kind !== 'null' && a.value === b.value))

/** Every position two JSON readings disagree on (held by one side only, or held differently). */
function changedLeafKeys(
  a: ReadonlyMap<string, PositionedLeaf>,
  b: ReadonlyMap<string, PositionedLeaf>,
): readonly string[] {
  return [...new Set([...a.keys(), ...b.keys()])].filter(
    k => !sameLeaf(a.get(k)?.leaf, b.get(k)?.leaf),
  )
}

/**
 * K6 JSON target (HTML owner pages take the kernel's own multi-leaf delta, `prove-causal-small-domain-producer.ts`):
 * the kernel judges a JSON read only at the target leaf (it has no JSON multi-leaf delta bar), so the host names a JSON
 * target only when it is the UNIQUE position the readback changed from the baseline. Positions the baseline and its
 * pre-probe re-read (`reRead`) already disagree on are volatile (no write separates those reads) and never count; a
 * second changed, added or dropped position is `ambiguous_field_path` (fail closed, never a guessed field). The pair
 * must be a same-kind boolean or safe-integer flip: two observed strings span no declared domain (`not_small_domain`).
 */
export function deriveJsonSmallDomainTarget(
  baselineDoc: CodecDocument,
  readbackDoc: CodecDocument,
  reReadDoc: CodecDocument,
): SmallDomainTargetResult {
  const base = jsonLeavesOf(baselineDoc)
  const after = jsonLeavesOf(readbackDoc)
  const again = jsonLeavesOf(reReadDoc)
  if (base === null || after === null || again === null)
    return { ok: false, reason: 'non_positional' }
  const volatile = new Set(changedLeafKeys(base, again))
  const changed = changedLeafKeys(base, after).filter(k => !volatile.has(k))
  const [only] = changed
  if (only === undefined) return { ok: false, reason: 'no_field_changed' }
  const before = base.get(only)
  const now = after.get(only)
  if (changed.length > 1 || now === undefined) return { ok: false, reason: 'ambiguous_field_path' }
  if (before === undefined) return { ok: false, reason: 'not_small_domain' }
  const [b, a] = [before.leaf, now.leaf]
  if (b.kind === 'boolean' && a.kind === 'boolean')
    return { ok: true, target: { kind: 'field', fieldPath: now.path, domain: { kind: 'boolean' } } }
  if (
    b.kind !== 'number' ||
    a.kind !== 'number' ||
    !Number.isSafeInteger(b.value) ||
    !Number.isSafeInteger(a.value)
  )
    return { ok: false, reason: 'not_small_domain' }
  const domain = {
    kind: 'small_integer',
    min: Math.min(b.value, a.value),
    max: Math.max(b.value, a.value),
  } as const
  return { ok: true, target: { kind: 'field', fieldPath: now.path, domain } }
}
