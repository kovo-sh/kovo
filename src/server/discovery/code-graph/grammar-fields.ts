/**
 * Universal Tree-sitter field vocabulary for the code graph: extension -> grammar, grammar field name -> role, and the
 * name / decorator / heritage leaf readers shared by every grammar. Pure `switch` functions over the field names the
 * grammars themselves declare; no per-framework wordlists.
 */
import type { Node as SyntaxNode } from '@vscode/tree-sitter-wasm'
import type { EdgeTier, FieldRole, Grammar, TierFilter } from './types.ts'

export function grammarForExt(ext: string): Grammar | null {
  switch (ext.toLowerCase()) {
    case '.ts':
    case '.mts':
    case '.cts':
      return 'typescript'
    case '.tsx':
      return 'tsx'
    case '.js':
    case '.mjs':
    case '.cjs':
    case '.jsx':
      return 'javascript'
    case '.py':
      return 'python'
    case '.java':
      return 'java'
    case '.php':
      return 'php'
    case '.go':
      return 'go'
    case '.rb':
      return 'ruby'
    case '.rs':
      return 'rust'
    case '.cs':
      return 'c-sharp'
    case '.c':
    case '.h':
    case '.cc':
    case '.cpp':
    case '.cxx':
    case '.hpp':
      return 'cpp'
    default:
      return null
  }
}

/** Extension membership for the shared repo walk, answered by {@link grammarForExt} (no literal extension list). */
export class GrammarExtSet extends Set<string> {
  override has(ext: string): boolean {
    return grammarForExt(ext) !== null
  }
}

/** Basename stem a package directory resolves to when imported by its directory path. */
export function isPackageEntryStem(stem: string): boolean {
  switch (stem) {
    case 'index':
    case '__init__':
      return true
    default:
      return false
  }
}

export function fieldRole(fieldName: string): FieldRole | null {
  switch (fieldName) {
    case 'name':
      return 'name'
    case 'body':
    case 'block':
      return 'body'
    case 'parameters':
      return 'params'
    case 'receiver':
      return 'receiver'
    case 'arguments':
      return 'args'
    case 'method':
      return 'callee'
    case 'function':
      return 'func'
    case 'object':
    case 'operand':
    case 'scope':
      return 'object'
    case 'property':
    case 'attribute':
    case 'field':
    case 'key':
      return 'member'
    case 'type':
    case 'return_type':
    case 'type_parameters':
    case 'type_arguments':
      return 'type'
    case 'pattern':
    case 'declarator':
    case 'alias':
      return 'bind'
    case 'decorator':
    case 'attributes':
      return 'decoration'
    case 'superclasses':
    case 'superclass':
    case 'interfaces':
      return 'heritage'
    case 'source':
    case 'path':
    case 'module_name':
      return 'import_src'
    case 'declaration':
    case 'definition':
      return 'wrapped_def'
    case 'value':
      return 'value'
    default:
      return null
  }
}

/** Rank of a materialized edge tier (1 lexical .. 5 name-unique). */
export function edgeRank(tier: EdgeTier): number {
  switch (tier) {
    case 'lexical':
      return 1
    case 'self':
    case 'self-super':
    case 'self-sub':
      return 2
    case 'typed':
    case 'typed-super':
    case 'typed-sub':
    case 'receiver-type':
      return 3
    case 'import':
      return 4
    case 'name-unique':
      return 5
  }
}

/** Max edge rank followed for a `--tier` filter. */
export function tierToRank(tier: TierFilter): number {
  switch (tier) {
    case 'lexical':
      return 1
    case 'self':
      return 2
    case 'typed':
      return 3
    case 'import':
      return 4
    case 'name-unique':
    case 'any':
      return 5
  }
}

export function parseTierFilter(raw: string): TierFilter | null {
  switch (raw) {
    case 'lexical':
    case 'self':
    case 'typed':
    case 'import':
    case 'name-unique':
    case 'any':
      return raw
    default:
      return null
  }
}

const textOf = (node: SyntaxNode, src: string): string => src.slice(node.startIndex, node.endIndex)

const isIdentChar = (ch: number): boolean =>
  (ch >= 65 && ch <= 90) ||
  (ch >= 97 && ch <= 122) ||
  (ch >= 48 && ch <= 57) ||
  ch === 95 ||
  ch === 36

/** Named leaf whose text is an identifier (letters, digits, `_`, `$`; not starting with a digit or quote). */
export function isNameLeaf(node: SyntaxNode | null, src: string): boolean {
  if (!node || !node.isNamed || node.namedChildCount > 0) return false
  const txt = textOf(node, src)
  if (txt.length === 0) return false
  const c0 = txt.charCodeAt(0)
  if (c0 >= 48 && c0 <= 57) return false
  for (let i = 0; i < txt.length; i++) if (!isIdentChar(txt.charCodeAt(i))) return false
  return true
}

/** Keyword receiver leaf (`this` / `self` node typed as its own text) or PHP `$this`. */
export function isKeywordSelfLeaf(node: SyntaxNode, src: string): boolean {
  if (!node.isNamed) return false
  const txt = textOf(node, src)
  if (node.namedChildCount === 0 && node.type === txt) return true
  return node.namedChildCount === 1 && txt === '$this'
}

const isQuote = (c: string): boolean => c === '"' || c === "'" || c === '`'

export function unquote(s: string): string {
  return s.length >= 2 && isQuote(s[0]!) && s[0] === s[s.length - 1] ? s.slice(1, -1) : s
}

/** Last identifier leaf outside nested args / params / bodies / values / type-argument lists. */
export function headName(node: SyntaxNode | null, src: string): string | null {
  if (!node || !node.isNamed) return null
  if (isNameLeaf(node, src)) return textOf(node, src)
  let last: string | null = null
  for (let i = 0; i < node.childCount; i++) {
    const ch = node.child(i)
    if (!ch || !ch.isNamed) continue
    const f = node.fieldNameForChild(i)
    const role = f ? fieldRole(f) : null
    if (role === 'args' || role === 'params' || role === 'body' || role === 'value') continue
    if (f === 'type_arguments' || f === 'type_parameters') continue
    const h = headName(ch, src)
    if (h) last = h
  }
  return last
}

export function firstParamName(defNode: SyntaxNode, src: string): string | null {
  const params = defNode.childForFieldName('parameters')
  if (!params) return null
  for (let i = 0; i < params.childCount; i++) {
    const ch = params.child(i)
    if (!ch || !ch.isNamed) continue
    if (isNameLeaf(ch, src)) return textOf(ch, src)
    const nm = ch.childForFieldName('name') ?? ch.childForFieldName('pattern')
    return nm && isNameLeaf(nm, src) ? textOf(nm, src) : null
  }
  return null
}

/** Go method receiver `(h *Handler)`: bound name + receiver type head. */
export function goReceiverInfo(
  defNode: SyntaxNode,
  src: string,
): { readonly paramName: string | null; readonly typeHead: string } | null {
  const rec = defNode.childForFieldName('receiver')
  if (!rec) return null
  for (let i = 0; i < rec.childCount; i++) {
    const ch = rec.child(i)
    if (!ch || !ch.isNamed) continue
    const nm = ch.childForFieldName('name')
    const tp = ch.childForFieldName('type')
    const paramName = nm && isNameLeaf(nm, src) ? textOf(nm, src) : null
    const typeHead = tp ? headName(tp, src) : nm ? null : headName(ch, src)
    return typeHead ? { paramName, typeHead } : null
  }
  return null
}

export interface HeadRef {
  readonly head: string
  readonly via: string
  readonly line: number
}

/** Decorator / annotation / attribute heads in a container (unwraps Java `modifiers`, PHP attribute groups). */
export function collectDecorations(
  container: SyntaxNode | null,
  src: string,
  out: HeadRef[],
  via: string,
): void {
  if (!container || !container.isNamed) return
  const line = container.startPosition.row + 1
  if (container.childForFieldName('name') || container.childForFieldName('function')) {
    const h = headName(container, src)
    if (h) out.push({ head: h, via, line })
    return
  }
  if (isNameLeaf(container, src)) {
    out.push({ head: textOf(container, src), via, line })
    return
  }
  let emitted = false
  for (let i = 0; i < container.childCount; i++) {
    const ch = container.child(i)
    if (!ch || !ch.isNamed) continue
    if (ch.namedChildCount === 0) {
      const txt = textOf(ch, src)
      if (!isNameLeaf(ch, src) || txt === ch.type || ch.type.endsWith('_modifier')) continue
      out.push({ head: txt, via, line: ch.startPosition.row + 1 })
    } else collectDecorations(ch, src, out, via)
    emitted = true
  }
  if (!emitted) {
    const h = headName(container, src)
    if (h) out.push({ head: h, via, line })
  }
}

/** Base-type heads in a class header clause (`extends` / `implements` / superclass lists / trait `use`). */
export function collectHeritage(
  node: SyntaxNode | null,
  src: string,
  out: HeadRef[],
  via: string,
): void {
  if (!node || !node.isNamed) return
  if (isNameLeaf(node, src)) {
    out.push({ head: textOf(node, src), via, line: node.startPosition.row + 1 })
    return
  }
  let handled = false
  for (let i = 0; i < node.childCount; i++) {
    const ch = node.child(i)
    if (!ch || !ch.isNamed) continue
    const f = node.fieldNameForChild(i)
    if (f === 'type_arguments' || f === 'type_parameters') continue
    const childVia = f ?? node.type
    handled = true
    if (isNameLeaf(ch, src)) {
      out.push({ head: textOf(ch, src), via: childVia, line: ch.startPosition.row + 1 })
    } else if (
      ch.childForFieldName('type_arguments') ||
      ch.childForFieldName('object') ||
      ch.childForFieldName('attribute')
    ) {
      const h = headName(ch, src)
      if (h) out.push({ head: h, via: childVia, line: ch.startPosition.row + 1 })
    } else collectHeritage(ch, src, out, f ?? ch.type)
  }
  if (!handled) {
    const h = headName(node, src)
    if (h) out.push({ head: h, via, line: node.startPosition.row + 1 })
  }
}
