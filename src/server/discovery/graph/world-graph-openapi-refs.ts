/**
 * `$ref` resolution of one declared OpenAPI / Swagger document (local pointers and repo-relative files), shared by the
 * document reader (`world-graph-openapi.ts`) and the request-body reader (`world-graph-openapi-body.ts`).
 */
import { posix } from 'node:path'

/**
 * A declared parameter name / body key binds verbatim on the wire, so it is kept byte-exact (never truncated or
 * whitespace-folded); a name carrying control characters or edge whitespace cannot be a wire name and is refused whole.
 */
export function wireName(value: string): string {
  // @syntactic-regex: wire-grammar Unicode — C0 control characters and DEL
  return value !== '' && value === value.trim() && !/[\u0000-\u001f\u007f]/.test(value) ? value : ''
}

export function asRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null
}

/** Where a document's relative-file `$ref`s are read from. */
export type SpecDocumentSource =
  /** One document with no repo around it (served body, stored reference): a file `$ref` never resolves. */
  | { readonly kind: 'single_document' }
  /** A repo file at `path`; `load` parses the referenced repo-relative file (`null`: refused or unparseable). */
  | {
      readonly kind: 'repo_file'
      readonly path: string
      readonly load: (path: string) => unknown
    }

/** One parsed document `$ref` pointers are read against. */
export interface SpecDocument {
  readonly root: unknown
  readonly source: SpecDocumentSource
}

/** A schema object together with the document its own `$ref`s are relative to. */
export interface Located {
  readonly doc: SpecDocument
  readonly node: Record<string, unknown>
}

/**
 * One declared value with its `$ref` chain followed. `dangling`: the chain ends in a reference that resolves to nothing;
 * `node` is the object holding it, so what is declared beside it can still be read, but never as all there is.
 */
export type Resolution =
  | (Located & { readonly kind: 'resolved' | 'dangling' })
  | { readonly kind: 'not_an_object' }

/**
 * Whether every input a declaration holds was read into a name. `partial`: a `$ref` resolves to nothing, an entry has no
 * usable name or location, or a body names no key or may declare more at any depth, so an input may be missing.
 */
export type DeclaredParamRead = 'whole' | 'partial'

/** `$ref` resolution of one declared document: follows references and records each distinct one that resolves to nothing. */
export class RefResolver {
  readonly unresolved = new Set<string>()

  resolve(doc: SpecDocument, value: unknown, depth = 0): Resolution {
    const node = asRecord(value)
    if (!node) return { kind: 'not_an_object' }
    if (typeof node.$ref !== 'string') return { kind: 'resolved', doc, node }
    const target = depth < 4 ? followRef(doc, node.$ref) : null
    const end = target && this.resolve(target.doc, target.value, depth + 1)
    if (end && end.kind !== 'not_an_object') return end
    this.unresolved.add(`${doc.source.kind === 'repo_file' ? doc.source.path : ''}\n${node.$ref}`)
    return { kind: 'dangling', doc, node }
  }
}

function percentDecoded(text: string): string | null {
  try {
    return decodeURIComponent(text)
  } catch (error) {
    if (error instanceof URIError) return null
    throw error
  }
}

/** RFC 6901 token unescape (`~1` before `~0`). */
const pointerKey = (token: string): string => token.replaceAll('~1', '/').replaceAll('~0', '~')

/**
 * The member `key` names in one container, or `null` when it has none. An array holds only its canonical in-range
 * indices (RFC 6901 section 4: no sign, no leading zero, no `-`), never its own `length` property.
 */
function pointerStep(container: unknown, key: string): { readonly value: unknown } | null {
  if (Array.isArray(container)) {
    // @syntactic-regex: rfc RFC 6901 §4 array-index
    return /^(?:0|[1-9][0-9]*)$/.test(key) && Object.hasOwn(container, key)
      ? { value: container[Number(key)] }
      : null
  }
  const record = asRecord(container)
  return record && Object.hasOwn(record, key) ? { value: record[key] } : null
}

/** Target of one `$ref` (`#/pointer`, `file`, `file#/pointer`), or `null` when its document or pointer does not exist. */
function followRef(
  doc: SpecDocument,
  ref: string,
): { readonly doc: SpecDocument; readonly value: unknown } | null {
  const hash = ref.indexOf('#')
  const file = hash < 0 ? ref : ref.slice(0, hash)
  const target = file === '' ? doc : referencedDocument(doc.source, file)
  const pointer = hash < 0 ? '' : ref.slice(hash + 1)
  if (!target || (pointer !== '' && !pointer.startsWith('/'))) return null
  let value = target.root
  for (const raw of pointer.split('/').slice(1)) {
    const verbatim = pointerKey(raw)
    // A pointer in a URI fragment is percent-encoded (`#/~1users~1%7Bid%7D`); a key spelled verbatim wins.
    const step =
      pointerStep(value, verbatim) ?? pointerStep(value, pointerKey(percentDecoded(raw) ?? raw))
    if (!step) return null
    value = step.value
  }
  return { doc: target, value }
}

/** The repo document a relative-file reference names; a URL, an absolute path or one escaping the repo root never resolves. */
function referencedDocument(source: SpecDocumentSource, file: string): SpecDocument | null {
  const relative = percentDecoded(file)
  if (
    source.kind === 'single_document' ||
    relative === null ||
    relative.startsWith('/') ||
    URL.canParse(file)
  )
    return null
  const path = posix.join(posix.dirname(source.path), relative)
  if (path === '..' || path.startsWith('../')) return null
  const root = source.load(path)
  return root === null ? null : { root, source: { ...source, path } }
}
