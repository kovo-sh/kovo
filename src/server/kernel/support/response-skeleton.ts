/**
 * Zero-regex, zero-wordlist response skeleton (`layer: kernel`; pure, sync, locale independent, fail-closed). Lifted
 * verbatim from the C60 differential soft-200 denial oracle so other kernel oracles share one structural decoder:
 *  - JSON decodes to a value-free key shape (`skeleton`), the same shape with every collection collapsed
 *    (`structure`), and every collapsed key path with its value kinds (`paths`);
 *  - markup / text decodes through the shared kernel scanner (`scanMarkup`) to a tag/text skeleton with id-like tokens
 *    masked, and a tag-only `structure`.
 * Past a registered physical walk ceiling (`KERNEL_JSON_WALK_*`, markup node ceiling) a response is undecodable.
 */
import { KERNEL_JSON_WALK_MAX_DEPTH, KERNEL_JSON_WALK_MAX_NODES } from './bounded-json-walk.ts'
import { scanMarkup } from './response-leaves.ts'

export interface DecodedResponse {
  /** Template identity: value-free JSON shape, or the markup tag/text skeleton with id-like tokens masked. */
  readonly skeleton: string
  /** Owner-template identity: JSON shape with every collection collapsed, or the tag-only markup skeleton. */
  readonly structure: string
  /** JSON only: every collapsed key path with its value kinds (array elements share one path); `null` = markup. */
  readonly paths: ReadonlyMap<string, ReadonlySet<string>> | null
  /** Content atoms: whole leaf / text-node values plus id- or canary-like tokens. */
  readonly atoms: ReadonlySet<string>
}

/** A token with a digit at least this long is id / counter / canary material (masked in skeletons, kept as atom). */
const ID_TOKEN_MIN_DIGIT_CHARS = 3
/** A token at least this long is opaque token material (nonce, hash, session id) regardless of its alphabet. */
const OPAQUE_TOKEN_MIN_CHARS = 16

const isSpace = (c: number): boolean => c <= 32 || c === 160
const isDigit = (c: number): boolean => c >= 48 && c <= 57

function tokensOf(text: string): string[] {
  const out: string[] = []
  let start = -1
  for (let i = 0; i <= text.length; i++) {
    const sp = i === text.length || isSpace(text.charCodeAt(i))
    if (!sp && start < 0) start = i
    else if (sp && start >= 0) {
      out.push(text.slice(start, i))
      start = -1
    }
  }
  return out
}
function isIdLike(tok: string): boolean {
  if (tok.length >= OPAQUE_TOKEN_MIN_CHARS) return true
  if (tok.length < ID_TOKEN_MIN_DIGIT_CHARS) return false
  for (let i = 0; i < tok.length; i++) if (isDigit(tok.charCodeAt(i))) return true
  return false
}
function addTextAtoms(text: string, atoms: Set<string>): string[] {
  const toks = tokensOf(text)
  if (toks.length === 0) return toks
  atoms.add(toks.join(' '))
  for (const t of toks) if (isIdLike(t)) atoms.add(t)
  return toks
}

interface JsonForm {
  readonly shape: string
  readonly collapsed: string
}
const LEAF = (t: string): JsonForm => ({ shape: t, collapsed: t })
type PathKinds = Map<string, Set<string>>
const addKind = (paths: PathKinds, path: string, kind: string): void => {
  const set = paths.get(path) ?? new Set<string>()
  set.add(kind)
  paths.set(path, set)
}
function jsonForm(
  v: unknown,
  depth: number,
  left: { n: number },
  atoms: Set<string>,
  paths: PathKinds,
  path: string,
): JsonForm | null {
  if (depth > KERNEL_JSON_WALK_MAX_DEPTH || --left.n < 0) return null
  const f = jsonNode(v, depth, left, atoms, paths, path)
  if (f) addKind(paths, path, f.collapsed.charAt(0))
  return f
}
function jsonNode(
  v: unknown,
  depth: number,
  left: { n: number },
  atoms: Set<string>,
  paths: PathKinds,
  path: string,
): JsonForm | null {
  if (v === null) return LEAF('z')
  if (typeof v === 'string') {
    addTextAtoms(v, atoms)
    return LEAF('s')
  }
  if (typeof v === 'number') {
    if (Number.isFinite(v)) atoms.add(String(v))
    return LEAF('n')
  }
  if (typeof v === 'boolean') return LEAF('b')
  if (Array.isArray(v)) {
    const shapes = new Set<string>()
    for (const el of v) {
      const f = jsonForm(el, depth + 1, left, atoms, paths, `${path}[]`)
      if (!f) return null
      shapes.add(f.shape)
    }
    return { shape: `[${[...shapes].sort().join(',')}]`, collapsed: '[]' }
  }
  if (typeof v !== 'object') return null
  const shapes: string[] = [],
    collapsed: string[] = []
  for (const k of Object.keys(v).sort()) {
    const key = JSON.stringify(k)
    const f = jsonForm(
      (v as Record<string, unknown>)[k],
      depth + 1,
      left,
      atoms,
      paths,
      `${path}.${key}`,
    )
    if (!f) return null
    shapes.push(`${key}:${f.shape}`)
    collapsed.push(`${key}:${f.collapsed}`)
  }
  return { shape: `{${shapes.join(',')}}`, collapsed: `{${collapsed.join(',')}}` }
}

/**
 * Markup / text skeleton: tag names (attributes dropped), text nodes with id-like tokens masked; raw-text skipped. The
 * tokenizer is the shared kernel scanner (`scanMarkup`); past its registered node ceiling the response is undecodable.
 */
function markupForm(body: string): DecodedResponse | null {
  const parts: string[] = [],
    tags: string[] = [],
    atoms = new Set<string>()
  const complete = scanMarkup(body, {
    text: raw => {
      const toks = addTextAtoms(raw, atoms)
      if (toks.length > 0) parts.push(`t:${toks.map(t => (isIdLike(t) ? '#' : t)).join(' ')}`)
    },
    tag: (name, closing) => {
      const tag = `<${closing ? '/' : ''}${name}>`
      parts.push(tag)
      tags.push(tag)
    },
    // Comment / raw-text content never reaches the skeleton (pre-extraction parity).
    opaque: () => undefined,
  })
  if (!complete || parts.length === 0) return null
  return { skeleton: `m:${parts.join('\n')}`, structure: `m:${tags.join('')}`, paths: null, atoms }
}

export function decodeResponse(body: string, json: unknown): DecodedResponse | null {
  if (json !== null && typeof json === 'object') {
    const atoms = new Set<string>(),
      paths: PathKinds = new Map()
    const f = jsonForm(json, 0, { n: KERNEL_JSON_WALK_MAX_NODES }, atoms, paths, '$')
    return f ? { skeleton: `j:${f.shape}`, structure: `j:${f.collapsed}`, paths, atoms } : null
  }
  return body.trim() ? markupForm(body) : null
}

/** A response's template identity (`null` = undecodable): the host ledger's rank-free soft-candidate prefilter. */
export const responseTemplate = (body: string, json: unknown): string | null =>
  decodeResponse(body, json)?.skeleton ?? null

/**
 * `inner`'s structure is contained in `outer`'s: identical tag sequence for markup, or for JSON every `inner` key
 * path (including collapsed array-element paths `...[]`) exists in `outer` with a shared value kind, an `inner` `null`
 * matching any `outer` kind. Markup is never contained in JSON (or vice versa) and an undecodable side is never
 * contained.
 */
export function structureContained(inner: DecodedResponse, outer: DecodedResponse): boolean {
  if (!inner.paths || !outer.paths) return inner.structure === outer.structure
  for (const [path, kinds] of inner.paths) {
    const outerKinds = outer.paths.get(path)
    if (!outerKinds) return false
    for (const k of kinds) if (k !== 'z' && !outerKinds.has(k)) return false
  }
  return true
}
