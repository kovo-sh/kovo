/**
 * Single-pass Tree-sitter extractor for the code graph: definitions (with decorators and heritage), call sites (with
 * classified receivers and callback-reference args), typed bindings and relative imports — read only from
 * universal grammar fields, so every shipped grammar works with zero per-language rules.
 */
import { createHash } from 'node:crypto'
import { createRequire } from 'node:module'
import { dirname, join } from 'node:path'
import type { Node as SyntaxNode, Parser as SyntaxParser, Tree } from '@vscode/tree-sitter-wasm'
import {
  collectDecorations,
  collectHeritage,
  fieldRole,
  firstParamName,
  goReceiverInfo,
  headName,
  isKeywordSelfLeaf,
  isNameLeaf,
  unquote,
  type HeadRef,
} from './grammar-fields.ts'
import { codeGraphFailureReason } from './failure-reason.ts'
import type {
  ArgumentFunctionRecord,
  CallRecord,
  DefRecord,
  ExtractedFile,
  Grammar,
  HeaderRefRecord,
  ImportRecord,
  ReceiverKind,
  ShardItem,
  ShardMessage,
  TypedBindingRecord,
} from './types.ts'

interface Receiver {
  readonly receiver: string | null
  readonly receiverKind: ReceiverKind
  readonly receiverName: string | null
}

type DefShape =
  | { readonly kind: 'named'; readonly nameNode: SyntaxNode; readonly callable: 0 | 1 }
  | { readonly kind: 'type_spec'; readonly nameNode: SyntaxNode; readonly callable: 0 }
  | { readonly kind: 'binder'; readonly nameNode: SyntaxNode; readonly callable: 1 }

/** One pending step of the explicit-stack tree walk (syntax depth is repo-controlled, so it never uses the JS stack). */
type WalkStep =
  | { readonly kind: 'visit'; readonly node: SyntaxNode; readonly parent: SyntaxNode | null }
  | { readonly kind: 'leave_def' }

const textOf = (node: SyntaxNode, src: string): string => src.slice(node.startIndex, node.endIndex)
const memberOf = (n: SyntaxNode): SyntaxNode | null =>
  n.childForFieldName('property') ??
  n.childForFieldName('attribute') ??
  n.childForFieldName('field') ??
  n.childForFieldName('name')
const bodyOf = (n: SyntaxNode): SyntaxNode | null =>
  n.childForFieldName('body') ?? n.childForFieldName('block')

/** A node with parameters and a body: a function, whatever the language calls it. */
const isFunctionLiteral = (n: SyntaxNode): boolean =>
  bodyOf(n) !== null &&
  (n.childForFieldName('parameters') ?? n.childForFieldName('parameter')) !== null

function defShape(node: SyntaxNode, src: string): DefShape | null {
  const nm = node.childForFieldName('name')
  const pr = node.childForFieldName('parameters')
  const vl = node.childForFieldName('value')
  if (nm && (bodyOf(node) || pr) && !vl)
    return { kind: 'named', nameNode: nm, callable: pr ? 1 : 0 }
  const tp = node.childForFieldName('type')
  if (nm && tp && !vl && !pr && tp.namedChildCount > 0 && node.type === 'type_spec') {
    return { kind: 'type_spec', nameNode: nm, callable: 0 }
  }
  if (!nm && pr && bodyOf(node) && node.parent) {
    const p = node.parent
    const pVal = p.childForFieldName('value')
    const pName =
      p.childForFieldName('name') ??
      p.childForFieldName('pattern') ??
      p.childForFieldName('declarator')
    if (pVal && pName && pVal.id === node.id && isNameLeaf(pName, src)) {
      return { kind: 'binder', nameNode: pName, callable: 1 }
    }
  }
  return null
}

/** Decorators written before a def: wrapped-def siblings (Python, TS export) or preceding `decorator` fields. */
function precedingDecorations(node: SyntaxNode, parent: SyntaxNode | null, src: string): HeadRef[] {
  const out: HeadRef[] = []
  if (!parent) return out
  let idx = -1
  for (let i = 0; i < parent.childCount; i++) {
    if (parent.child(i)?.id === node.id) {
      idx = i
      break
    }
  }
  if (idx <= 0) return out
  const myField = parent.fieldNameForChild(idx)
  if (myField && fieldRole(myField) === 'wrapped_def') {
    for (let i = 0; i < idx; i++) {
      const sib = parent.child(i)
      if (sib?.isNamed) collectDecorations(sib, src, out, parent.fieldNameForChild(i) ?? sib.type)
    }
    return out
  }
  for (let i = idx - 1; i >= 0; i--) {
    const sib = parent.child(i)
    if (!sib?.isNamed) continue
    const sf = parent.fieldNameForChild(i)
    if (!sf || fieldRole(sf) !== 'decoration') break
    collectDecorations(sib, src, out, sf)
  }
  return out
}

export function extractFile(
  tree: Tree,
  relPath: string,
  grammar: Grammar,
  src: string,
): ExtractedFile {
  const defs: DefRecord[] = []
  const calls: CallRecord[] = []
  const argumentFunctions: ArgumentFunctionRecord[] = []
  const headerRefs: HeaderRefRecord[] = []
  const typedBindings: TypedBindingRecord[] = []
  const imports: ImportRecord[] = []
  const defStack: DefRecord[] = []
  let parseErrors = 0

  const currentDef = (): DefRecord | null => defStack[defStack.length - 1] ?? null
  const currentOwner = (): DefRecord | null => {
    for (let i = defStack.length - 1; i >= 0; i--)
      if (defStack[i]!.callable === 0) return defStack[i]!
    return null
  }

  const isSelf = (rec: SyntaxNode, cur: DefRecord | null): boolean =>
    isKeywordSelfLeaf(rec, src) ||
    (isNameLeaf(rec, src) && cur?.selfParam === textOf(rec, src).trim())

  const classifyReceiver = (rec: SyntaxNode | null, cur: DefRecord | null): Receiver => {
    if (!rec) return { receiver: null, receiverKind: 'none', receiverName: null }
    const raw = textOf(rec, src).trim()
    if (isSelf(rec, cur)) return { receiver: raw, receiverKind: 'self', receiverName: null }
    if (isNameLeaf(rec, src)) return { receiver: raw, receiverKind: 'name', receiverName: raw }
    if (rec.namedChildCount === 1 && raw.startsWith('$')) {
      return { receiver: raw, receiverKind: 'name', receiverName: raw.slice(1) }
    }
    const obj = rec.childForFieldName('object') ?? rec.childForFieldName('operand')
    const mem = memberOf(rec)
    if (obj && mem && isSelf(obj, cur)) {
      const memName = headName(mem, src)
      if (memName) return { receiver: raw, receiverKind: 'self_field', receiverName: memName }
    }
    // Multi-line receiver expressions (builder chains, inline lambdas) are kept as `expr` without their text.
    const singleLine = rec.startPosition.row === rec.endPosition.row
    return { receiver: singleLine ? raw : null, receiverKind: 'expr', receiverName: null }
  }

  const recordImport = (node: SyntaxNode): void => {
    const srcField =
      node.childForFieldName('source') ??
      node.childForFieldName('module_name') ??
      node.childForFieldName('path')
    if (!srcField) return
    const spec = unquote(textOf(srcField, src).trim())
    if (!spec.startsWith('.')) return
    const walkNames = (n: SyntaxNode | null): void => {
      if (!n || !n.isNamed || n.id === srcField.id) return
      if (isNameLeaf(n, src)) {
        imports.push({ line: node.startPosition.row + 1, bound: textOf(n, src), specifier: spec })
        return
      }
      for (let i = 0; i < n.childCount; i++) walkNames(n.child(i))
    }
    walkNames(node)
  }

  const recordDef = (
    node: SyntaxNode,
    parent: SyntaxNode | null,
    shape: DefShape,
    name: string,
  ): DefRecord => {
    const parentDef = currentDef()
    const ownerDef = currentOwner()
    const goRec = shape.callable ? goReceiverInfo(node, src) : null
    const owner = goRec ? goRec.typeHead : (ownerDef?.name ?? null)
    let selfParam = goRec?.paramName ?? null
    if (!selfParam && shape.callable && owner && grammar === 'python')
      selfParam = firstParamName(node, src)
    const localId = defs.length
    const def: DefRecord = {
      localId,
      parentLocalId: parentDef?.localId ?? null,
      name,
      nameVia: shape.kind === 'binder' ? 'binder' : 'name',
      qualname: goRec
        ? `${goRec.typeHead}.${name}`
        : parentDef
          ? `${parentDef.qualname}.${name}`
          : name,
      owner,
      isLocal: defStack.some(d => d.callable === 1) ? 1 : 0,
      nodeType: node.type,
      callable: shape.callable,
      startLine: node.startPosition.row + 1,
      nameLine: shape.nameNode.startPosition.row + 1,
      endLine: node.endPosition.row + 1,
      selfParam,
    }
    defs.push(def)
    const decs = precedingDecorations(node, parent, src)
    const nameStart = shape.nameNode.startIndex
    const body = bodyOf(node)
    const bodyStart = body ? body.startIndex : node.endIndex
    for (let i = 0; i < node.childCount; i++) {
      const ch = node.child(i)
      if (!ch?.isNamed) continue
      const f = node.fieldNameForChild(i)
      const role = f ? fieldRole(f) : null
      if (role === 'decoration') collectDecorations(ch, src, decs, f ?? ch.type)
      else if (
        ch.endIndex <= nameStart &&
        role !== 'type' &&
        role !== 'receiver' &&
        role !== 'name'
      ) {
        if (ch.namedChildCount > 0) collectDecorations(ch, src, decs, f ?? ch.type)
      } else if (
        shape.callable === 0 &&
        ch.startIndex >= shape.nameNode.endIndex &&
        ch.endIndex <= bodyStart &&
        f !== 'type_parameters' &&
        role !== 'body' &&
        role !== 'type'
      ) {
        const hers: HeadRef[] = []
        collectHeritage(ch, src, hers, f ?? ch.type)
        for (const h of hers) headerRefs.push({ defLocalId: localId, role: 'heritage', ...h })
      }
    }
    for (const d of decs) {
      headerRefs.push({ defLocalId: localId, role: 'decoration', ...d })
      if (d.line < def.startLine) def.startLine = d.line
    }
    return def
  }

  const recordTypedBinding = (node: SyntaxNode, scope: DefRecord): void => {
    const tp = node.childForFieldName('type')
    const bind =
      node.childForFieldName('name') ??
      node.childForFieldName('pattern') ??
      node.childForFieldName('declarator')
    if (!tp || !bind || bodyOf(node) || node.childForFieldName('parameters')) return
    const bName = headName(bind, src)
    const tHead = headName(tp, src)
    if (!bName || !tHead) return
    typedBindings.push({
      scopeLocalId: scope.localId,
      name: bName.startsWith('$') ? bName.slice(1) : bName,
      typeHead: tHead,
      line: node.startPosition.row + 1,
    })
  }

  const recordCalls = (node: SyntaxNode, argsNode: SyntaxNode): void => {
    const cur = currentDef()
    const funcNode = node.childForFieldName('function')
    const nameNode = node.childForFieldName('name') ?? node.childForFieldName('method')
    let callee: string | null = null
    let recNode: SyntaxNode | null = null
    if (funcNode) {
      const mem = memberOf(funcNode)
      const subObj =
        funcNode.childForFieldName('object') ??
        funcNode.childForFieldName('operand') ??
        funcNode.childForFieldName('scope')
      if (mem && subObj) {
        callee = headName(mem, src)
        recNode = subObj
      } else callee = headName(funcNode, src)
    } else if (nameNode) {
      callee = headName(nameNode, src)
      recNode = node.childForFieldName('object') ?? node.childForFieldName('scope')
    }
    const callerLocalId = cur?.localId ?? null
    if (callee) {
      const line = node.startPosition.row + 1
      calls.push({
        callerLocalId,
        line,
        callee,
        ...classifyReceiver(recNode, cur),
        nodeType: node.type,
      })
    }
    // Callback args, by member (`mux.Handle("/x", h.Export)`) or bare name (`router.post('/x', save)`), are recorded as
    // `arg_ref` call sites; the builder keeps a bare name only when the repository defines a callable of that name.
    for (let i = 0; i < argsNode.childCount; i++) {
      const arg = argsNode.child(i)
      if (!arg?.isNamed) continue
      const inner = arg.type === 'argument' && arg.namedChildCount === 1 ? arg.namedChild(0)! : arg
      if (isFunctionLiteral(inner))
        argumentFunctions.push({ start: inner.startIndex, end: inner.endIndex })
      const line = inner.startPosition.row + 1
      if (isNameLeaf(inner, src)) {
        const callee = textOf(inner, src)
        calls.push({
          callerLocalId,
          line,
          callee,
          ...classifyReceiver(null, cur),
          nodeType: 'arg_ref',
        })
        continue
      }
      if (inner.childForFieldName('arguments')) continue
      const aMem =
        inner.childForFieldName('property') ??
        inner.childForFieldName('attribute') ??
        inner.childForFieldName('field')
      const aObj = inner.childForFieldName('object') ?? inner.childForFieldName('operand')
      const refCallee = aMem && aObj ? headName(aMem, src) : null
      if (!refCallee) continue
      const receiver = classifyReceiver(aObj, cur)
      calls.push({ callerLocalId, line, callee: refCallee, ...receiver, nodeType: 'arg_ref' })
    }
  }

  const steps: WalkStep[] = [{ kind: 'visit', node: tree.rootNode, parent: null }]
  /** Queue the named children so the first one is popped next (pre-order, source order). */
  const visitChildren = (node: SyntaxNode): void => {
    for (let i = node.childCount - 1; i >= 0; i--) {
      const ch = node.child(i)
      if (ch?.isNamed) steps.push({ kind: 'visit', node: ch, parent: node })
    }
  }

  const visit = (node: SyntaxNode, parent: SyntaxNode | null): void => {
    if (node.isError || node.isMissing) {
      parseErrors++
      return
    }
    const cur = currentDef()
    if (!cur) recordImport(node)
    if (cur && cur.callable === 0 && node.type === 'use_declaration') {
      const tmp: HeadRef[] = []
      collectHeritage(node, src, tmp, 'trait_use')
      for (const h of tmp) headerRefs.push({ defLocalId: cur.localId, role: 'heritage', ...h })
      return
    }
    const shape = defShape(node, src)
    const name = shape ? headName(shape.nameNode, src) : null
    if (shape && name) {
      defStack.push(recordDef(node, parent, shape, name))
      steps.push({ kind: 'leave_def' })
      visitChildren(node)
      return
    }
    if (cur) recordTypedBinding(node, cur)
    const argsNode = node.childForFieldName('arguments')
    if (argsNode) recordCalls(node, argsNode)
    visitChildren(node)
  }

  for (let step = steps.pop(); step; step = steps.pop()) {
    if (step.kind === 'visit') visit(step.node, step.parent)
    else defStack.pop()
  }
  return {
    relPath,
    grammar,
    lines: src.split('\n').length,
    sha1: createHash('sha1').update(src).digest('hex'),
    parseErrors,
    defs,
    calls,
    argumentFunctions,
    headerRefs,
    typedBindings,
    imports,
  }
}

const require = createRequire(import.meta.url)
const treeSitter = require('@vscode/tree-sitter-wasm') as typeof import('@vscode/tree-sitter-wasm')
const WASM_DIR = dirname(require.resolve('@vscode/tree-sitter-wasm'))

function parseItem(parser: SyntaxParser, item: ShardItem): ExtractedFile {
  const tree = parser.parse(item.text)
  if (!tree) throw new Error('tree-sitter returned no tree')
  const file = extractFile(tree, item.rel, item.grammar, item.text)
  tree.delete()
  return file
}

/**
 * Parse one shard with one parser per grammar, streaming one message per file. A grammar that does not load rejects
 * (the install is broken). A file that throws is reported and ends the shard without touching the WASM heap again: the
 * thread exits and frees it, and the builder resumes the files after it in a fresh worker.
 */
export async function parseShard(
  items: readonly ShardItem[],
  send: (msg: ShardMessage) => void,
): Promise<void> {
  await treeSitter.Parser.init({ locateFile: (file: string) => join(WASM_DIR, file) })
  const parsers = new Map<Grammar, SyntaxParser>()
  const parserFor = async (grammar: Grammar): Promise<SyntaxParser> => {
    const loaded = parsers.get(grammar)
    if (loaded) return loaded
    const lang = await treeSitter.Language.load(join(WASM_DIR, `tree-sitter-${grammar}.wasm`))
    const parser = new treeSitter.Parser()
    parser.setLanguage(lang)
    parsers.set(grammar, parser)
    return parser
  }
  for (const item of items) await parserFor(item.grammar)
  send({ kind: 'ready' })
  for (const item of items) {
    const parser = await parserFor(item.grammar)
    let file: ExtractedFile
    try {
      file = parseItem(parser, item)
    } catch (err) {
      send({ kind: 'file_failed', reason: codeGraphFailureReason(err) })
      return
    }
    send({ kind: 'file', file })
  }
  for (const p of parsers.values()) p.delete()
}
