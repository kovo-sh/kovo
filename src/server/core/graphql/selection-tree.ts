/**
 * BL-R2-C3: the GraphQL selection-tree view built on the ONE spec parser (`./lexer.ts`) — no second token walker.
 *
 * Over the parser's executable-definition AST it derives the fail-closed operation selection signature, the
 * unconditional direct-`id` check, path-keyed inline argument extraction (variables + defaults substituted), and the
 * whitespace/comment-blind but literal-exact document signature over the spec token stream.
 *
 * Pure, synchronous, zero I/O, kernel-reachable (protocol codec). Over-deep selection / input nesting and fragment
 * DAG visits past `GRAPHQL_DOCUMENT_PARSE_BUDGETS.maxFragmentExpansions` fail closed (`null`), never truncate.
 */
import { GRAPHQL_DOCUMENT_PARSE_BUDGETS, parseGraphqlExecutableDocument } from './lexer.ts'
import type {
  GraphqlArgument,
  GraphqlDirective,
  GraphqlOperationNode,
  GraphqlOperationType,
  GraphqlSelection,
  GraphqlToken,
  GraphqlValue,
} from './lexer.ts'

const hasOwn = Object.prototype.hasOwnProperty
/** Own-property write that never mutates a prototype on a `__proto__` key. */
export const setOwn = (o: Record<string, unknown>, k: string, value: unknown): void => {
  Object.defineProperty(o, k, { value, enumerable: true, writable: true, configurable: true })
}

const GQL_ID_LEAVES: ReadonlySet<string> = new Set(
  'id uuid resourceid objectid recordid entityid itemid'.split(' '),
)
const GQL_LIST_WRAPPERS: ReadonlySet<string> = new Set(
  'edges node nodes items records entries results data'.split(' '),
)
/** Input-value nesting (argument literals and variable defaults); deeper fails closed. */
const MAX_GQL_ARG_DEPTH = 6
/** Selection-set nesting (inline fragments included) the tree view accepts; deeper fails closed. */
const MAX_SELECTION_DEPTH = MAX_GQL_ARG_DEPTH + 2
/** Fragment-resolution recursion depth (children and spreads); deeper fails closed. */
const MAX_FRAG_DEPTH = 8

/** One selection node: lower-cased response key / field, directive texts, field arguments, children. */
interface GqlSelNode {
  readonly out: string
  readonly f: string
  readonly dirs: readonly string[]
  readonly args: readonly GraphqlArgument[]
  readonly ch: readonly GqlSelNode[]
}
interface GqlFragment {
  readonly onType: string
  readonly dirs: readonly string[]
  readonly nodes: readonly GqlSelNode[]
}
interface GqlOp {
  readonly kind: GraphqlOperationType
  readonly name: string | null
  readonly variables: GraphqlOperationNode['variables']
  readonly dirs: readonly string[]
  /** Root nodes with inline fragments flattened; fragment spreads stay `...Name` nodes until resolved. */
  readonly nodes: readonly GqlSelNode[]
}

const isCondDir = (ds: readonly string[]): boolean =>
  ds.some(d => /^@(?:skip|include|defer|stream|on\()/.test(d))

/** Concatenated value lexemes (`$var`, decoded string, number lexeme, `[..]`, `{k:v}`), the directive-text form. */
const valueText = (v: GraphqlValue): string => {
  switch (v.kind) {
    case 'variable':
      return `$${v.text}`
    case 'string':
    case 'number':
    case 'enum':
      return v.text
    case 'boolean':
      return String(v.value)
    case 'null':
      return 'null'
    case 'list':
      return `[${v.items.map(valueText).join('')}]`
    case 'object':
      return `{${v.fields.map(f => `${f.name}:${valueText(f.value)}`).join('')}}`
  }
}
const dirTexts = (ds: readonly GraphqlDirective[]): string[] =>
  ds.map(
    d =>
      `@${d.name.toLowerCase()}${d.args.length ? `(${d.args.map(a => `${a.name}:${valueText(a.value)}`).join('')})` : ''}`,
  )

type Lit = { ok: false } | { ok: true; has: false } | { ok: true; has: true; val: unknown }
const LIT_FAIL: Lit = { ok: false }
const LIT_ABSENT: Lit = { ok: true, has: false }
/** Literal value with `$var` substituted from `vars` (absent variables drop out); over-deep nesting fails. */
function literalOf(v: GraphqlValue, d: number, vars: Readonly<Record<string, unknown>>): Lit {
  if (d > MAX_GQL_ARG_DEPTH) return LIT_FAIL
  const lit = (val: unknown): Lit => ({ ok: true, has: true, val })
  switch (v.kind) {
    case 'variable':
      return hasOwn.call(vars, v.text) && vars[v.text] !== undefined
        ? lit(vars[v.text])
        : LIT_ABSENT
    case 'string':
    case 'enum':
      return lit(v.text)
    case 'number':
      return lit(Number(v.text))
    case 'boolean':
      return lit(v.value)
    case 'null':
      return lit(null)
    case 'list': {
      const arr: unknown[] = []
      for (const item of v.items) {
        const r = literalOf(item, d + 1, vars)
        if (!r.ok) return r
        if (r.has) arr.push(r.val)
      }
      return lit(arr)
    }
    case 'object': {
      const obj: Record<string, unknown> = {}
      for (const f of v.fields) {
        const r = literalOf(f.value, d + 1, vars)
        if (!r.ok) return r
        if (r.has) setOwn(obj, f.name, r.val)
      }
      return lit(obj)
    }
  }
}

/** Selection set to nodes: inline fragments flatten into their parent with `@on(Type)` + their directives. */
function toNodes(sels: readonly GraphqlSelection[], d: number): GqlSelNode[] | null {
  if (d > MAX_SELECTION_DEPTH) return null
  const nodes: GqlSelNode[] = []
  for (const s of sels) {
    if (s.kind === 'spread') {
      const sp = `...${s.name}`
      nodes.push({ out: sp, f: sp, dirs: dirTexts(s.directives), args: [], ch: [] })
      continue
    }
    const inner = s.selections.length > 0 ? toNodes(s.selections, d + 1) : []
    if (!inner) return null
    if (s.kind === 'inline') {
      const pre = [
        ...(s.typeCondition !== null ? [`@on(${s.typeCondition})`] : []),
        ...dirTexts(s.directives),
      ]
      for (const n of inner) nodes.push({ ...n, dirs: [...pre, ...n.dirs] })
      continue
    }
    const f = s.field.toLowerCase()
    if (f !== '__typename')
      nodes.push({
        out: s.responseKey.toLowerCase(),
        f,
        dirs: dirTexts(s.directives),
        args: s.args,
        ch: inner,
      })
  }
  return nodes
}

function resolveTree(
  nodes: readonly GqlSelNode[],
  frags: ReadonlyMap<string, GqlFragment>,
  seen: ReadonlySet<string>,
  d: number,
  b = { n: 0 },
): GqlSelNode[] | null {
  if (d > MAX_FRAG_DEPTH) return null
  const out: GqlSelNode[] = []
  for (const n of nodes) {
    // Diamond fragment DAG visit budget (fail-closed, never exponential).
    if ((b.n += 1) > GRAPHQL_DOCUMENT_PARSE_BUDGETS.maxFragmentExpansions) return null
    if (n.f.startsWith('...')) {
      const fn = n.f.slice(3),
        tgt = frags.get(fn)
      if (!tgt || seen.has(fn)) return null
      const exp = resolveTree(tgt.nodes, frags, new Set([...seen, fn]), d + 1, b)
      if (!exp) return null
      for (const e of exp)
        out.push({ ...e, dirs: [`@on(${tgt.onType})`, ...tgt.dirs, ...n.dirs, ...e.dirs] })
    } else {
      const ch = resolveTree(n.ch, frags, seen, d + 1, b)
      if (!ch) return null
      out.push({ ...n, ch })
    }
  }
  return out
}

/** Declared variables only: the supplied value wins, else the const default; an over-deep default fails closed. */
function effectiveVars(
  defs: GqlOp['variables'],
  raw: Readonly<Record<string, unknown>>,
): Record<string, unknown> | null {
  const eff: Record<string, unknown> = {}
  for (const { name, defaultValue } of defs) {
    if (hasOwn.call(raw, name) && raw[name] !== undefined) setOwn(eff, name, raw[name])
    if (defaultValue === null) continue
    const dr = literalOf(defaultValue, 1, eff)
    if (!dr.ok) return null
    if (dr.has && !hasOwn.call(eff, name)) setOwn(eff, name, dr.val)
  }
  return eff
}

/** Path-keyed (`alias.alias.arg`) field arguments; a conflicting repeat of one key fails closed. */
function collectPathArgs(
  nodes: readonly GqlSelNode[],
  pfx: string,
  vars: Readonly<Record<string, unknown>>,
  out: Record<string, unknown>,
): boolean {
  for (const n of nodes) {
    const path = pfx ? `${pfx}.${n.out}` : n.out
    for (const arg of n.args) {
      const vr = literalOf(arg.value, 1, vars)
      if (!vr.ok) return false
      if (!vr.has) continue
      const key = `${path}.${arg.name}`
      if (hasOwn.call(out, key) && JSON.stringify(out[key]) !== JSON.stringify(vr.val)) return false
      setOwn(out, key, vr.val)
    }
    if (!collectPathArgs(n.ch, path, vars, out)) return false
  }
  return true
}

function itemHasDirectId(nodes: readonly GqlSelNode[], wrap: number): boolean {
  let found = false
  for (const n of nodes) {
    if (n.ch.length === 0 && GQL_ID_LEAVES.has(n.f)) {
      if (isCondDir(n.dirs) || !GQL_ID_LEAVES.has(n.out)) return false
      found = true
    } else if (
      wrap < 2 &&
      n.ch.length > 0 &&
      GQL_LIST_WRAPPERS.has(n.f) &&
      !isCondDir(n.dirs) &&
      itemHasDirectId(n.ch, wrap + 1)
    )
      found = true
  }
  return found
}
const sigTree = (ns: readonly GqlSelNode[]): string =>
  ns
    .map(
      n =>
        `${n.out === n.f ? n.f : `${n.out}:${n.f}`}${[...n.dirs].sort().join('')}${n.ch.length ? `{${sigTree(n.ch)}}` : ''}`,
    )
    .sort()
    .join(',')

/**
 * Whitespace-, comment- and comma-blind but literal-exact signature over the spec token stream: string tokens are
 * JSON-quoted, so `"a  b"` never collides with `"a b"` and a string never collides with an enum / name.
 */
export function graphqlTokenSignature(tokens: readonly GraphqlToken[]): string {
  return tokens
    .map(tok => (tok.kind === 'string' ? JSON.stringify(tok.value) : tok.value))
    .join(' ')
}

/** Fail-closed tree view of a spec-valid document (shorthand `{...}` is a `query`); `null` when invalid or over-deep. */
export function parseGraphqlDocument(
  query: string,
): { frags: ReadonlyMap<string, GqlFragment>; ops: readonly GqlOp[] } | null {
  const doc = parseGraphqlExecutableDocument(query, null)
  if (!doc.ok) return null
  const frags = new Map<string, GqlFragment>()
  for (const [name, fr] of doc.definitions.fragments) {
    const nodes = toNodes(fr.selections, 0)
    if (!nodes) return null
    frags.set(name, { onType: fr.typeCondition, dirs: dirTexts(fr.directives), nodes })
  }
  const ops: GqlOp[] = []
  for (const op of doc.definitions.operations) {
    const nodes = toNodes(op.selections, 0)
    if (!nodes) return null
    const { type: kind, name, variables } = op
    ops.push({ kind, name, variables, dirs: dirTexts(op.directives), nodes })
  }
  return { frags, ops }
}

/** Fail-closed GraphQL operation selection signature, unconditional direct-`id` check, and path-keyed inline arg extraction. */
export function parseGraphqlOperationSelection(
  query: string,
  opName?: string,
  rawVars?: Readonly<Record<string, unknown>>,
): { sig: string; hasDirectId: boolean; inlineArgs: Record<string, unknown> } | null {
  const doc = parseGraphqlDocument(query)
  if (!doc) return null
  const { frags, ops } = doc
  const ch = opName ? ops.find(o => o.name === opName) : ops.length === 1 ? ops[0] : undefined
  if (!ch?.nodes.length) return null
  // Operation directives ride every root node (signature + direct-`id` gate).
  const tree = resolveTree(ch.nodes, frags, new Set(), 0)
  if (!tree?.length) return null
  const res = ch.dirs.length ? tree.map(r => ({ ...r, dirs: [...ch.dirs, ...r.dirs] })) : tree
  const inlineArgs: Record<string, unknown> = {}
  // R6-BYPASS-3: opaque definition directives may filter invisibly; the arg view fails closed.
  const defDirs = ch.dirs.length > 0 || [...frags.values()].some(f => f.dirs.length > 0)
  if (rawVars !== undefined && defDirs) return null
  if (rawVars !== undefined) {
    const eff = effectiveVars(ch.variables, rawVars)
    if (!eff || !collectPathArgs(res, '', eff, inlineArgs)) return null
  }
  return {
    sig: sigTree(res),
    hasDirectId: res.every(r => !isCondDir(r.dirs) && itemHasDirectId(r.ch, 0)),
    inlineArgs,
  }
}
