/**
 * Universal backward def-use slicer over Tree-sitter syntax trees (`kovo-slice` host primitive).
 *
 * Given `file:line` and a criterion (one identifier, or every identifier read on that line), returns the compact
 * set of source lines feeding it: data dependences (preceding statements that bind a needed name, followed
 * transitively), control dependences (the header line of every enclosing construct — function signature, branch or
 * loop condition), and one hop through relative module specifiers to the imported top-level definition.
 *
 * Language-agnostic by construction: it reads only Tree-sitter's universal structure — named leaves as names, grammar
 * field names as binding positions (`name` / `pattern` / `alias` / `parameters`, `left` of a binding operator) and
 * `body` fields as definition bodies — so every grammar shipped by `@vscode/tree-sitter-wasm` works with zero
 * per-language rules. Unsupported extensions fail closed with the supported list.
 *
 * Approximations (sound-leaning, documented in the result): a binding on one line kills earlier bindings of the
 * same name (multi-line or nested bindings never kill); loop back-edges are not followed; multi-line block bodies of
 * definitions and callbacks are summarized by their header line (slice into them with a second call).
 */
import { readFileSync, existsSync, statSync } from 'node:fs'
import { createRequire } from 'node:module'
import { dirname, extname, join, resolve } from 'node:path'
import type { Language, Node as SyntaxNode, Parser as SyntaxParser } from '@vscode/tree-sitter-wasm'

const require = createRequire(import.meta.url)
const treeSitter = require('@vscode/tree-sitter-wasm') as typeof import('@vscode/tree-sitter-wasm')
const WASM_DIR = dirname(require.resolve('@vscode/tree-sitter-wasm'))

/** File extension -> grammar file shipped by `@vscode/tree-sitter-wasm` (`tree-sitter-<grammar>.wasm`). */
const GRAMMAR_BY_EXTENSION: Readonly<Record<string, string>> = {
  '.ts': 'typescript',
  '.mts': 'typescript',
  '.cts': 'typescript',
  '.tsx': 'tsx',
  '.js': 'javascript',
  '.mjs': 'javascript',
  '.cjs': 'javascript',
  '.jsx': 'javascript',
  '.py': 'python',
  '.go': 'go',
  '.java': 'java',
  '.rb': 'ruby',
  '.php': 'php',
  '.rs': 'rust',
  '.cs': 'c-sharp',
  '.c': 'cpp',
  '.h': 'cpp',
  '.cc': 'cpp',
  '.cpp': 'cpp',
  '.cxx': 'cpp',
  '.hpp': 'cpp',
  '.sh': 'bash',
  '.bash': 'bash',
}

export const SLICE_SUPPORTED_EXTENSIONS: readonly string[] =
  Object.keys(GRAMMAR_BY_EXTENSION).sort()

let runtimeReady: Promise<void> | null = null
/** Process-lifetime grammar cache, bounded by the shipped grammar set. */
const grammarCache = new Map<string, Promise<Language>>()

async function parserFor(grammar: string): Promise<SyntaxParser> {
  runtimeReady ??= treeSitter.Parser.init({ locateFile: (file: string) => join(WASM_DIR, file) })
  await runtimeReady
  let language = grammarCache.get(grammar)
  if (language === undefined) {
    language = treeSitter.Language.load(join(WASM_DIR, `tree-sitter-${grammar}.wasm`))
    grammarCache.set(grammar, language)
  }
  const parser = new treeSitter.Parser()
  parser.setLanguage(await language)
  return parser
}

export type SliceCriterion =
  | { readonly kind: 'symbol'; readonly name: string }
  | { readonly kind: 'line_uses' }

export type SliceRole = 'criterion' | 'data' | 'control' | 'definition_header'

export interface SliceUnit {
  /** 1-based inclusive line range. */
  readonly startLine: number
  readonly endLine: number
  readonly role: SliceRole
  /** Needed names this unit binds (data / definition_header) or reads (criterion / control). */
  readonly symbols: readonly string[]
}

export interface ImportHop {
  readonly symbol: string
  readonly specifier: string
  readonly resolvedFile: string | null
  readonly definitions: readonly {
    readonly startLine: number
    readonly endLine: number
    readonly text: string
  }[]
}

export type BackwardSliceResult =
  | {
      readonly kind: 'sliced'
      readonly file: string
      readonly grammar: string
      readonly line: number
      readonly criterion: SliceCriterion
      readonly units: readonly SliceUnit[]
      /** Sorted 1-based lines of the slice. */
      readonly lines: readonly number[]
      /** `grep -n` style rendering (`NN:source`, `--` between non-adjacent groups). */
      readonly text: string
      readonly imports: readonly ImportHop[]
      /** Needed names with no binding in the file (globals, builtins, non-relative imports). */
      readonly unresolvedSymbols: readonly string[]
    }
  | {
      readonly kind: 'unsupported_language'
      readonly file: string
      readonly extension: string
      readonly supported: readonly string[]
    }
  | {
      readonly kind: 'line_out_of_range'
      readonly file: string
      readonly line: number
      readonly lineCount: number
    }
  | { readonly kind: 'parse_failed'; readonly file: string }

export interface BackwardSliceRequest {
  readonly file: string
  /** 1-based line of the slicing criterion. */
  readonly line: number
  readonly criterion: SliceCriterion
}

// ── Structural name analysis ─────────────────────────────────────────────────────────────────────────────────────

type MentionRole = 'def' | 'def_use' | 'use'

interface Mention {
  readonly name: string
  readonly role: MentionRole
  readonly row: number
}

const BINDING_FIELDS = ['name', 'pattern', 'alias', 'parameters']
const VALUE_FIELDS = ['value', 'right', 'type', 'default', 'body']
const MEMBER_FIELDS = ['property', 'attribute', 'field', 'key']
const COMPARISON_OPERATORS = ['==', '===', '!=', '!==', '<=', '>=']
const QUOTES = '\'"`'

/** `plain` (`=`, `:=`, `in` / `of` loop binding), `compound` (`+=`, `<<=`, ...), or `none` for the anonymous tokens. */
function bindingOperator(node: SyntaxNode): 'plain' | 'compound' | 'none' {
  for (const child of node.children) {
    if (child === null || child.isNamed) continue
    const op = child.type
    if (op === '=' || op === ':=' || op === 'in' || op === 'of') return 'plain'
    if (op.length >= 2 && op.endsWith('=') && !COMPARISON_OPERATORS.includes(op)) return 'compound'
  }
  return 'none'
}

function isNameLeaf(node: SyntaxNode): boolean {
  if (!node.isNamed || node.childCount !== 0) return false
  const text = node.text
  if (text === '') return false
  const first = text[0]!
  if (!(first === '_' || first === '$' || first.toLowerCase() !== first.toUpperCase())) return false
  for (const ch of text)
    if (
      !(
        ch === '_' ||
        ch === '$' ||
        (ch >= '0' && ch <= '9') ||
        ch.toLowerCase() !== ch.toUpperCase()
      )
    )
      return false
  return node.parent === null || !isQuotedLiteral(node.parent)
}

/** Lexical string literal: first child token ends with a quote (`'`, `f"`, ...) and last child token starts with one. */
function isQuotedLiteral(node: SyntaxNode): boolean {
  if (node.childCount < 2) return false
  const open = node.child(0)?.text ?? ''
  const close = node.child(node.childCount - 1)?.text ?? ''
  return (
    open !== '' &&
    close !== '' &&
    QUOTES.includes(open[open.length - 1]!) &&
    QUOTES.includes(close[0]!)
  )
}

/** True when `body` is a multi-line block summarized by its header line. */
const isBlockBody = (field: string | null, child: SyntaxNode): boolean =>
  field === 'body' && child.endPosition.row > child.startPosition.row

interface Collected {
  readonly mentions: Mention[]
  readonly skippedBodies: SyntaxNode[]
}

/** Every name mention under `node` with its binding role; multi-line `body` blocks are skipped when `skipBodies`. */
function collectMentions(
  node: SyntaxNode,
  role: MentionRole,
  skipBodies: boolean,
  out: Collected,
  ownField: string | null,
): void {
  if (isNameLeaf(node)) {
    if (ownField === null || !MEMBER_FIELDS.includes(ownField))
      out.mentions.push({ name: node.text, role, row: node.startPosition.row })
    return
  }
  for (let i = 0; i < node.childCount; i += 1) {
    const child = node.child(i)
    if (child === null) continue
    const field = node.fieldNameForChild(i)
    if (skipBodies && isBlockBody(field, child)) {
      out.skippedBodies.push(child)
      continue
    }
    collectMentions(child, roleUnder(node, field, role), skipBodies, out, field)
  }
}

/** Binding role of a child reached through `field` of `parent`. */
function roleUnder(parent: SyntaxNode, field: string | null, inherited: MentionRole): MentionRole {
  if (field === null) return inherited
  if (VALUE_FIELDS.includes(field)) return 'use'
  if (BINDING_FIELDS.includes(field)) return 'def'
  if (field !== 'left') return inherited
  const op = bindingOperator(parent)
  return op === 'plain' ? 'def' : op === 'compound' ? 'def_use' : inherited
}

function fieldOf(node: SyntaxNode): string | null {
  const parent = node.parent
  if (parent === null) return null
  for (let i = 0; i < parent.childCount; i += 1)
    if (parent.child(i)?.id === node.id) return parent.fieldNameForChild(i)
  return null
}

/** Mentions of a whole node, its own field in its parent applied to the starting role. */
function mentionsOf(node: SyntaxNode, skipBodies: boolean): Collected {
  const out: Collected = { mentions: [], skippedBodies: [] }
  const field = fieldOf(node)
  const role = node.parent === null ? 'use' : roleUnder(node.parent, field, 'use')
  collectMentions(node, role, skipBodies, out, field)
  return out
}

/** Rows of a unit, minus the interior of skipped multi-line bodies (the header line stays). */
function unitRows(unit: SyntaxNode, skipped: readonly SyntaxNode[]): number[] {
  const rows: number[] = []
  for (let r = unit.startPosition.row; r <= unit.endPosition.row; r += 1) {
    const hidden = skipped.some(b => {
      const from =
        b.startPosition.row > unit.startPosition.row ? b.startPosition.row : b.startPosition.row + 1
      return r >= from && r <= b.endPosition.row
    })
    if (!hidden) rows.push(r)
  }
  return rows
}

const isRelativeSpecifier = (s: string): boolean => s.startsWith('./') || s.startsWith('../')

/** Quoted relative module specifiers under `node` (lexical: a named node whose text is one quoted literal). */
function relativeSpecifiers(node: SyntaxNode): string[] {
  const out: string[] = []
  const visit = (n: SyntaxNode): void => {
    if (isQuotedLiteral(n)) {
      const open = n.child(0)!.text.length
      const close = n.child(n.childCount - 1)!.text.length
      const inner = n.text.slice(open, n.text.length - close)
      if (isRelativeSpecifier(inner)) out.push(inner)
      return
    }
    for (const c of n.namedChildren) if (c !== null) visit(c)
  }
  visit(node)
  return out
}

function resolveSpecifier(fromFile: string, specifier: string): string | null {
  const ext = extname(fromFile)
  const base = resolve(dirname(fromFile), specifier)
  const specExt = extname(base)
  const candidates = [base, base + ext, join(base, `index${ext}`)]
  if (specExt !== '') candidates.push(base.slice(0, -specExt.length) + ext)
  return candidates.find(c => existsSync(c) && statSync(c).isFile()) ?? null
}

function renderLines(sourceLines: readonly string[], lines: readonly number[]): string {
  const out: string[] = []
  let prev = -1
  for (const line of lines) {
    if (prev !== -1 && line !== prev + 1) out.push('--')
    out.push(`${line}:${sourceLines[line - 1] ?? ''}`)
    prev = line
  }
  return out.join('\n')
}

async function topLevelDefinitions(
  file: string,
  symbol: string,
): Promise<ImportHop['definitions']> {
  const grammar = GRAMMAR_BY_EXTENSION[extname(file)]
  if (grammar === undefined) return []
  const source = readFileSync(file, 'utf8')
  const parser = await parserFor(grammar)
  const tree = parser.parse(source)
  try {
    if (tree === null) return []
    const sourceLines = source.split('\n')
    const defs: { startLine: number; endLine: number; text: string }[] = []
    for (const unit of tree.rootNode.namedChildren) {
      if (unit === null) continue
      const c = mentionsOf(unit, true)
      if (!c.mentions.some(m => m.role !== 'use' && m.name === symbol)) continue
      const rows = unitRows(unit, c.skippedBodies).map(r => r + 1)
      defs.push({
        startLine: rows[0]!,
        endLine: rows[rows.length - 1]!,
        text: renderLines(sourceLines, rows),
      })
    }
    return defs
  } finally {
    tree?.delete()
    parser.delete()
  }
}

// ── Slicer ───────────────────────────────────────────────────────────────────────────────────────────────────────

export async function backwardSlice(req: BackwardSliceRequest): Promise<BackwardSliceResult> {
  const file = resolve(req.file)
  const extension = extname(file)
  const grammar = GRAMMAR_BY_EXTENSION[extension]
  if (grammar === undefined)
    return { kind: 'unsupported_language', file, extension, supported: SLICE_SUPPORTED_EXTENSIONS }
  const source = readFileSync(file, 'utf8')
  const sourceLines = source.split('\n')
  if (!Number.isInteger(req.line) || req.line < 1 || req.line > sourceLines.length) {
    return { kind: 'line_out_of_range', file, line: req.line, lineCount: sourceLines.length }
  }
  const parser = await parserFor(grammar)
  const tree = parser.parse(source)
  try {
    if (tree === null) return { kind: 'parse_failed', file }
    return await sliceTree(file, grammar, tree.rootNode, sourceLines, req)
  } finally {
    tree?.delete()
    parser.delete()
  }
}

async function sliceTree(
  file: string,
  grammar: string,
  root: SyntaxNode,
  sourceLines: readonly string[],
  req: BackwardSliceRequest,
): Promise<BackwardSliceResult> {
  const row = req.line - 1
  const lineText = sourceLines[row]!
  const firstCol = lineText.length - lineText.trimStart().length
  const lastCol = Math.max(firstCol, lineText.trimEnd().length)
  const cover =
    root.namedDescendantForPosition({ row, column: firstCol }, { row, column: lastCol }) ?? root

  const criterionMentions = mentionsOf(cover, false)
  const onLine = criterionMentions.mentions.filter(m => m.row === row)
  const lineUses = [...new Set(onLine.filter(m => m.role !== 'def').map(m => m.name))]
  const worklist = new Set<string>()
  const criterion = req.criterion
  if (criterion.kind === 'line_uses') for (const n of lineUses) worklist.add(n)
  else if (onLine.some(m => m.name === criterion.name && m.role !== 'use'))
    for (const n of lineUses) worklist.add(n)
  else worklist.add(criterion.name)

  const units: SliceUnit[] = [
    { startLine: req.line, endLine: req.line, role: 'criterion', symbols: [...worklist].sort() },
  ]
  const lines = new Set<number>([req.line])
  const imports: ImportHop[] = []

  for (let child = cover, anc = cover.parent; anc !== null; child = anc, anc = anc.parent) {
    const preceding = anc.namedChildren.filter(
      (n): n is SyntaxNode => n !== null && n.startIndex < child.startIndex,
    )
    for (let i = preceding.length - 1; i >= 0; i -= 1) {
      const unit = preceding[i]!
      const c = mentionsOf(unit, true)
      const bound = [
        ...new Set(
          c.mentions.filter(m => m.role !== 'use' && worklist.has(m.name)).map(m => m.name),
        ),
      ].sort()
      if (bound.length === 0) continue
      const rows = unitRows(unit, c.skippedBodies)
      for (const r of rows) lines.add(r + 1)
      units.push({
        startLine: rows[0]! + 1,
        endLine: rows[rows.length - 1]! + 1,
        role: c.skippedBodies.length > 0 ? 'definition_header' : 'data',
        symbols: bound,
      })
      const killed = unit.startPosition.row === unit.endPosition.row || c.skippedBodies.length > 0
      if (killed)
        for (const n of bound)
          if (!c.mentions.some(m => m.name === n && m.role === 'def_use')) worklist.delete(n)
      for (const m of c.mentions) if (m.role !== 'def') worklist.add(m.name)
      if (anc.parent === null) {
        for (const specifier of relativeSpecifiers(unit)) {
          const resolvedFile = resolveSpecifier(file, specifier)
          for (const symbol of bound) {
            const definitions =
              resolvedFile === null ? [] : await topLevelDefinitions(resolvedFile, symbol)
            imports.push({ symbol, specifier, resolvedFile, definitions })
          }
        }
      }
    }
    // A construct header exists only where the path enters through a grammar field (`body`, `consequence`, ...);
    // statements of a block are field-less children, so a block contributes no header of its own.
    if (anc.parent !== null && anc.startPosition.row < row && fieldOf(child) !== null) {
      const c: Collected = { mentions: [], skippedBodies: [] }
      for (let i = 0; i < anc.childCount; i += 1) {
        const part = anc.child(i)
        const field = anc.fieldNameForChild(i)
        if (part === null || part.id === child.id || isBlockBody(field, part)) continue
        collectMentions(part, roleUnder(anc, field, 'use'), true, c, field)
      }
      const header = c.mentions.filter(m => m.row === anc!.startPosition.row)
      for (const m of header) if (m.role === 'def') worklist.delete(m.name)
      const reads = [...new Set(header.filter(m => m.role !== 'def').map(m => m.name))].sort()
      for (const n of reads) worklist.add(n)
      lines.add(anc.startPosition.row + 1)
      units.push({
        startLine: anc.startPosition.row + 1,
        endLine: anc.startPosition.row + 1,
        role: 'control',
        symbols: reads,
      })
    }
  }

  const sorted = [...lines].sort((a, b) => a - b)
  const merged = new Map<string, SliceUnit>()
  for (const u of units) {
    const k = `${u.startLine}:${u.endLine}:${u.role}`
    const prev = merged.get(k)
    merged.set(
      k,
      prev === undefined
        ? u
        : { ...u, symbols: [...new Set([...prev.symbols, ...u.symbols])].sort() },
    )
  }
  return {
    kind: 'sliced',
    file,
    grammar,
    line: req.line,
    criterion: req.criterion,
    units: [...merged.values()].sort((a, b) => a.startLine - b.startLine || a.endLine - b.endLine),
    lines: sorted,
    text: renderLines(sourceLines, sorted),
    imports,
    unresolvedSymbols: [...worklist].sort(),
  }
}
