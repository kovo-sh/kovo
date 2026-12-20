/**
 * C95 K2-W0-C (M2): positional codec-path `EntityBinding` (`layer: kernel` k2; pure, sync, zero-I/O, zero-regex,
 * zero-wordlist).
 *
 * An entity handle is the scalar a host-observed create response carries at one declared codec path of its decoded
 * JSON tree. Another document references that entity only when the SAME codec path holds the SAME typed scalar
 * (`number` vs `string` never coerce). There is deliberately no value-occurrence search: a handle that merely appears
 * somewhere else (a count, a page size, an unrelated nested id, any HTML text) never binds.
 * CT6 (sequential-id HTML collision): the principal_b id is `5` and principal_a's page says `"5 results"`. HTML text, a
 * redirect or an unobserved document has no codec paths (`non_positional_document`), and a JSON `{"total": 5}` holds
 * the value at a different path (`path_missing` / `handle_mismatch` at the handle's position), so neither binds.
 * An `html_form` document (`./html-form-document.ts`) is positional only through its named W3C form controls: a
 * control's path is its form's WHATWG submission-target key (`HtmlForm.key`: method plus declared `action`) plus its
 * exact `name`, and its value is the one entry the form submits under that name; page text never has a path. A form
 * whose submission target is undecidable (`method=dialog`, a submitter override, a colliding key) reads nothing.
 * CC-R3: page text reads only through an explicitly opted-in `HtmlDomTextTarget` (one unique element `id`).
 * Ordering, principal and exchange custody stay with the obligation core; this module only judges values by position.
 */

/** One step of a codec path: an own JSON object key or array index (an HTML form key, then a control name). */
export type CodecPathSegment =
  | { readonly kind: 'key'; readonly key: string }
  | { readonly kind: 'index'; readonly index: number }
export type CodecPath = readonly CodecPathSegment[]

/**
 * Gap 2A W1 (Move 2): the markup-declared domain of one named control. `<select>` and radio groups are closed over the
 * option values THIS read declares; a checkbox is closed over `{unchecked, on}` (an unchecked box is an explicit `off`
 * reading, never a dropped key); every other control (text, hidden, textarea) is `unbounded_text`.
 */
export type ControlDomain =
  | { readonly kind: 'select_options'; readonly options: readonly string[] }
  | { readonly kind: 'radio_options'; readonly options: readonly string[] }
  | { readonly kind: 'checkbox_boolean'; readonly on: string; readonly checked: boolean }
  | { readonly kind: 'unbounded_text' }

/**
 * One named HTML form control entry: its single submitted value (`''` for an unchecked checkbox, whose state is its
 * `checkbox_boolean` domain) and domain, or `ambiguous` (a name the form submits more than once, a spelling the decoder
 * cannot read exactly, or a form whose submission target is undecidable). `spelling` is the raw entry list, compared
 * only for equality across two documents (never read as a value).
 */
export type HtmlControlReading =
  | { readonly kind: 'value'; readonly value: string; readonly domain: ControlDomain }
  | { readonly kind: 'ambiguous'; readonly spelling: string }

/** A named control at its unique codec path (`[form key, name]`). */
export interface HtmlFormControl {
  readonly path: CodecPath
  readonly reading: HtmlControlReading
}

/**
 * A form's WHATWG submission target as the markup declares it (`action: null` = the document's own URL), resolved
 * against the read's URL and `<base href>` only by `./small-domain-diff.ts`. `ambiguous`: `method=dialog` or an
 * unknown method, an inexact `action`, a submitter `formaction` / `formmethod` override, or a key another form shares.
 */
export type HtmlFormTarget =
  | { readonly kind: 'declared'; readonly method: 'GET' | 'POST'; readonly action: string | null }
  | { readonly kind: 'ambiguous' }

/**
 * Gap 2A W2 (Move 6): one enabled submit button a form declares (`<button>` of type `submit`, or an `<input
 * type=submit>` with an explicit `value`) with an exact `name`: the one `(name, value)` entry it adds when activated.
 */
export interface HtmlSubmitter {
  readonly name: string
  readonly value: string
}

/**
 * One `<form>`: the codec path segment its controls sit under, its declared submission target, and its declared
 * submitters (no `formaction` / `formmethod` override: an override makes `target` ambiguous).
 */
export interface HtmlForm {
  readonly key: string
  readonly target: HtmlFormTarget
  readonly submitters: readonly HtmlSubmitter[]
}

/**
 * A sealed response document. `json` (the codec-decoded tree) and `html_form` (the named form controls of a whole,
 * decidable HTML page) are positional; every other projection (`html_document`: HTML whose form plane is undecidable)
 * fails closed.
 */
export type CodecDocument =
  | { readonly kind: 'json'; readonly root: unknown }
  | {
      readonly kind: 'html_form'
      /** The page's one exact `<base href>` (`null`: none). */
      readonly base: string | null
      readonly forms: readonly HtmlForm[]
      readonly controls: readonly HtmlFormControl[]
    }
  | { readonly kind: 'html_document' }
  | { readonly kind: 'redirect' }
  | { readonly kind: 'unobserved' }

/**
 * CC-R3 opt-in `html_dom_text` small-domain target: the one position page text may hold, and only when a target names
 * it. The text of the owner page's ONE live element whose `id` is `id` (`core/http/html-wire-codec.ts`
 * `htmlDomTextById`: a duplicate, non-leaf or undecodable element reads nothing), over closed `members`; judged on
 * sealed arms by `./state-transition-stage.ts`. It never carries a dependent link (`link?: never`).
 */
export interface HtmlDomTextTarget {
  readonly kind: 'html_dom_text'
  readonly id: string
  readonly members: readonly string[]
  readonly link?: never
}

/** A scalar leaf read at an exact codec path. */
export type CodecLeaf =
  | { readonly kind: 'string'; readonly value: string }
  | { readonly kind: 'number'; readonly value: number }
  | { readonly kind: 'boolean'; readonly value: boolean }
  | { readonly kind: 'null' }

export type CodecRead =
  | { readonly ok: true; readonly leaf: CodecLeaf }
  | {
      readonly ok: false
      readonly reason:
        | 'non_positional_document'
        | 'ambiguous_form_control'
        | 'path_missing'
        | 'not_scalar'
        | 'invalid_path_segment'
    }

/** The entity handle: a non-empty string or a safe-integer number (lossy doubles never name an entity). */
export type EntityHandle =
  | { readonly kind: 'string'; readonly value: string }
  | { readonly kind: 'number'; readonly value: number }

/** The entity a create response produced, addressed by the codec path its handle sits at. */
export interface EntityBinding {
  readonly path: CodecPath
  readonly handle: EntityHandle
}

export type EntityBindReason =
  | Exclude<CodecRead, { ok: true }>['reason']
  | 'root_scalar_handle'
  | 'handle_not_identifier'
export type EntityBindResult =
  | { readonly ok: true; readonly binding: EntityBinding }
  | { readonly ok: false; readonly reason: EntityBindReason }

export type EntityMatchResult =
  | { readonly ok: true }
  | {
      readonly ok: false
      readonly reason: Exclude<CodecRead, { ok: true }>['reason'] | 'handle_mismatch'
    }

function isPlainObject(v: unknown): v is Readonly<Record<string, unknown>> {
  return typeof v === 'object' && v !== null && !Array.isArray(v)
}

function assertNeverSegment(segment: never): never {
  throw new TypeError(`unknown codec path segment ${JSON.stringify(segment)}`)
}

function assertNeverDocument(doc: never): never {
  throw new TypeError(`unknown codec document ${JSON.stringify(doc)}`)
}

function leafOf(v: unknown): CodecRead {
  if (typeof v === 'string') return { ok: true, leaf: { kind: 'string', value: v } }
  if (typeof v === 'number')
    return Number.isFinite(v)
      ? { ok: true, leaf: { kind: 'number', value: v } }
      : { ok: false, reason: 'not_scalar' }
  if (typeof v === 'boolean') return { ok: true, leaf: { kind: 'boolean', value: v } }
  if (v === null) return { ok: true, leaf: { kind: 'null' } }
  return { ok: false, reason: 'not_scalar' }
}

/**
 * Reads the scalar at exactly `path` (own keys only, in-range integer indexes only). Walks `path.length` steps; a
 * container at the end is `not_scalar`, never searched.
 */
export function readCodecPath(doc: CodecDocument, path: CodecPath): CodecRead {
  switch (doc.kind) {
    case 'json':
      break
    case 'html_form':
      return readFormControl(doc, path)
    case 'html_document':
    case 'redirect':
    case 'unobserved':
      return { ok: false, reason: 'non_positional_document' }
    default:
      return assertNeverDocument(doc)
  }
  let node: unknown = doc.root
  for (const segment of path) {
    switch (segment.kind) {
      case 'key': {
        if (!isPlainObject(node)) return { ok: false, reason: 'path_missing' }
        if (!Object.prototype.hasOwnProperty.call(node, segment.key))
          return { ok: false, reason: 'path_missing' }
        node = node[segment.key]
        break
      }
      case 'index': {
        if (!Number.isSafeInteger(segment.index) || segment.index < 0)
          return { ok: false, reason: 'invalid_path_segment' }
        if (!Array.isArray(node) || segment.index >= node.length)
          return { ok: false, reason: 'path_missing' }
        node = node[segment.index]
        break
      }
      default:
        return assertNeverSegment(segment)
    }
  }
  return leafOf(node)
}

type HtmlFormDocument = Extract<CodecDocument, { readonly kind: 'html_form' }>

/** The control at exactly `[form key, name]` and its form (`undefined`: no such form or control). */
export function formControlAt(
  doc: HtmlFormDocument,
  path: CodecPath,
): { readonly form: HtmlForm; readonly control: HtmlFormControl } | undefined {
  const [formKey, name] = path
  if (path.length !== 2 || formKey?.kind !== 'key' || name?.kind !== 'key') return undefined
  const form = doc.forms.find(f => f.key === formKey.key)
  const control = doc.controls.find(c => sameCodecPath(c.path, path))
  return form === undefined || control === undefined ? undefined : { form, control }
}

/**
 * The control at exactly `path`: a string leaf, or a checkbox's boolean state; `ambiguous_form_control` for an
 * ambiguous reading or a form whose submission target is undecidable; else `path_missing`.
 */
function readFormControl(doc: HtmlFormDocument, path: CodecPath): CodecRead {
  const at = formControlAt(doc, path)
  if (at === undefined) return { ok: false, reason: 'path_missing' }
  const { reading } = at.control
  if (at.form.target.kind === 'ambiguous' || reading.kind === 'ambiguous')
    return { ok: false, reason: 'ambiguous_form_control' }
  return reading.domain.kind === 'checkbox_boolean'
    ? { ok: true, leaf: { kind: 'boolean', value: reading.domain.checked } }
    : { ok: true, leaf: { kind: 'string', value: reading.value } }
}

/** Exact segment-wise equality of two codec paths (no prefix, suffix or wildcard matching). */
export function sameCodecPath(a: CodecPath, b: CodecPath): boolean {
  if (a.length !== b.length) return false
  return a.every((sa, i) => {
    const sb = b[i]
    if (sb === undefined) return false
    if (sa.kind === 'key') return sb.kind === 'key' && sb.key === sa.key
    return sb.kind === 'index' && sb.index === sa.index
  })
}

function handleOf(leaf: CodecLeaf): EntityHandle | null {
  if (leaf.kind === 'string') return leaf.value.length > 0 ? leaf : null
  if (leaf.kind === 'number') return Number.isSafeInteger(leaf.value) ? leaf : null
  return null
}

/**
 * Binds the entity a host-observed create response produced: the handle is the identifier-shaped scalar (non-empty
 * string or safe integer) at `path`. A root-level scalar has no positional address inside an entity and is refused.
 */
export function bindCreatedEntity(
  createResponse: CodecDocument,
  path: CodecPath,
): EntityBindResult {
  if (path.length === 0) return { ok: false, reason: 'root_scalar_handle' }
  const read = readCodecPath(createResponse, path)
  if (!read.ok) return read
  const handle = handleOf(read.leaf)
  if (handle === null) return { ok: false, reason: 'handle_not_identifier' }
  return { ok: true, binding: Object.freeze({ path: Object.freeze([...path]), handle }) }
}

/**
 * `doc` references the bound entity iff the scalar at the binding's own codec path (the create response's handle
 * position) is the same typed handle. No caller-chosen position exists, so a value elsewhere in `doc` never binds.
 */
export function entityBoundAt(binding: EntityBinding, doc: CodecDocument): EntityMatchResult {
  const read = readCodecPath(doc, binding.path)
  if (!read.ok) return read
  const leaf = read.leaf
  const h = binding.handle
  const same =
    (leaf.kind === 'string' && h.kind === 'string' && leaf.value === h.value) ||
    (leaf.kind === 'number' && h.kind === 'number' && leaf.value === h.value)
  return same ? { ok: true } : { ok: false, reason: 'handle_mismatch' }
}
