/**
 * One hermetic, AST-only tree walk for the zero-contention registry ratchet (Golden Architecture Law #8;
 * `scripts/check-zero-contention-registries.ts` is the one reader).
 *
 * Route-identity branches (`src/**`): a hand-written branch on WHICH oracle route / settlement kind a round is is a
 * switch hub that serializes every oracle lane on one file; a route's behavior belongs on its own auto-discovered row
 * (`oracles/<canonical>.route.ts`, e.g. `isolation` / `nonAuthz`) or its own per-item module. Two shapes are counted:
 *   - `switch_case_arms`: every `case` arm of a `switch` over a route identity whose label is a route constant;
 *   - `canonical_literal_branch`: every `===` / `!==` between a route identity and a route constant.
 * A route identity is a `.canonical` / `.settlement` property read, or a local `const` bound to one (or typed
 * `ProveSettlementKind`). A route constant is a string literal naming a settlement kind (`SETTLEMENT_KINDS` of
 * `oracle-spec-compile.ts`) or a route canonical (an `oracles/<canonical>.route.ts` stem), or a `const` identifier
 * (same file or one named-import hop) bound to such a literal or to any non-literal value (an opaque constant counts:
 * the ratchet over-counts rather than under-counts). A per-sub-route `oracles/**\/*.variant.ts` module may hold ONE
 * self-identity guard (`ctx.plan.route.canonical !== <its own route>`): it is a per-item file, never a hub.
 *
 * Two closed-union shapes share words with the route vocabulary but are not route hubs, so they are never counted:
 *   - `src/server/kernel/**`: `check-layer-boundaries` forbids it from importing a route row, so its switches cannot
 *     move onto one (retired anchors are still scanned there);
 *   - an exhaustive codec switch over the kernel's causal families ({@link isCausalFamilyCodec}).
 *
 * Retired hub anchors (`src/**`, `tests/**`, `scripts/**`, `worker/**`): every declaration whose name contains the
 * anchor case- and underscore-insensitively (`settlementArms` also matches `SETTLEMENT_ARMS`, `settlementArmsTable`),
 * in ANY file, so moving or renaming a retired hub still fails closed.
 */
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { dirname, join, posix, relative, resolve } from 'node:path'
import ts from 'typescript-v6'
import { perFileFindingsCache } from './static-check-file-cache.mts'
import { unwrapExpression } from './ts-unwrap-expression.mts'

export type RouteBranchKind = 'switch_case_arms' | 'canonical_literal_branch'

export const ROUTE_BRANCH_KINDS: readonly RouteBranchKind[] = [
  'switch_case_arms',
  'canonical_literal_branch',
]

interface BranchSite {
  readonly kind: RouteBranchKind
  readonly line: number
  readonly text: string
}

interface AnchorSite {
  readonly file: string
  readonly line: number
  readonly name: string
}

export type TreeScan =
  | {
      readonly kind: 'scanned'
      /** Repo-relative file -> its route-identity branch sites (files without any are absent). */
      readonly branches: ReadonlyMap<string, readonly BranchSite[]>
      /** Anchor -> every declaration matching it anywhere in the scanned tree. */
      readonly anchors: ReadonlyMap<string, readonly AnchorSite[]>
    }
  | { readonly kind: 'invalid'; readonly error: string }

const fileCache = perFileFindingsCache(import.meta.url)

const CODING_PROVE = 'src/server/verify/coding-prove'
const SETTLEMENT_KINDS_FILE = `${CODING_PROVE}/oracle-spec-compile.ts`
const ROUTE_ROW_DIR = `${CODING_PROVE}/oracles`
const ROUTE_ROW_SUFFIX = '.route.ts'
const KERNEL_ROOT = 'src/server/kernel/'
const CAUSAL_FAMILIES_FILE = 'src/server/verify/replay/kis-closed-tags.ts'
const VARIANT_SUFFIX = '.variant.ts'
const BRANCH_ROOTS = ['src'] as const
const ANCHOR_ROOTS = ['src', 'tests', 'scripts', 'worker'] as const
const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', 'coverage'])
const SETTLEMENT_KIND_TYPE_NAME = 'ProveSettlementKind'
const SOURCE_EXTS = ['.ts', '.mts', '.cts', '.tsx'] as const
const IDENTITY_PROPS = new Set(['canonical', 'settlement'])

/** The implicit ceiling of a file no registry pins: 0, except one self-identity guard in a per-sub-route variant. */
export function implicitBranchCeiling(file: string, kind: RouteBranchKind): number {
  const variant = file.startsWith(`${ROUTE_ROW_DIR}/`) && file.endsWith(VARIANT_SUFFIX)
  return variant && kind === 'canonical_literal_branch' ? 1 : 0
}

const normalizeName = (name: string): string => name.toLowerCase().replaceAll('_', '')

function walk(root: string, rel: string, out: string[]): void {
  const dir = join(root, rel)
  if (!existsSync(dir)) return
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.isSymbolicLink() || SKIP_DIRS.has(entry.name)) continue
    const child = rel === '' ? entry.name : `${rel}/${entry.name}`
    if (entry.isDirectory()) walk(root, child, out)
    else if (
      entry.isFile() &&
      SOURCE_EXTS.some(ext => entry.name.endsWith(ext)) &&
      !entry.name.endsWith('.d.ts')
    )
      out.push(child)
  }
}

type Vocabulary =
  | { readonly kind: 'none' }
  | { readonly kind: 'loaded'; readonly names: ReadonlySet<string> }
  | { readonly kind: 'invalid'; readonly error: string }

/** Route constants: every settlement kind plus every route canonical. A tree without coding-prove has none. */
function loadVocabulary(root: string): Vocabulary {
  if (!existsSync(join(root, CODING_PROVE))) return { kind: 'none' }
  const path = join(root, SETTLEMENT_KINDS_FILE)
  if (!existsSync(path))
    return {
      kind: 'invalid',
      error: `${SETTLEMENT_KINDS_FILE} is missing (the settlement-kind vocabulary)`,
    }
  const sf = parse(SETTLEMENT_KINDS_FILE, readFileSync(path, 'utf8'))
  const decl = declarationsOf(sf).get('SETTLEMENT_KINDS')
  const init = decl?.initializer === undefined ? undefined : unwrapExpression(decl.initializer)
  if (
    !init ||
    !ts.isArrayLiteralExpression(init) ||
    !init.elements.every(ts.isStringLiteral) ||
    init.elements.length === 0
  )
    return {
      kind: 'invalid',
      error: `${SETTLEMENT_KINDS_FILE}: \`SETTLEMENT_KINDS\` must be a non-empty string-literal array`,
    }
  const names = new Set(init.elements.map(e => (e as ts.StringLiteral).text))
  const rows = join(root, ROUTE_ROW_DIR)
  if (existsSync(rows))
    for (const f of readdirSync(rows))
      if (f.endsWith(ROUTE_ROW_SUFFIX)) names.add(f.slice(0, -ROUTE_ROW_SUFFIX.length))
  return { kind: 'loaded', names }
}

/** The kernel's causal family tags (`CAUSAL_FAMILIES` keys). Empty when absent: no switch is then exempt. */
function loadCausalFamilies(root: string): ReadonlySet<string> {
  const path = join(root, CAUSAL_FAMILIES_FILE)
  if (!existsSync(path)) return new Set()
  const sf = parse(CAUSAL_FAMILIES_FILE, readFileSync(path, 'utf8'))
  const decl = declarationsOf(sf).get('CAUSAL_FAMILIES')
  const init = decl?.initializer === undefined ? undefined : unwrapExpression(decl.initializer)
  if (!init || !ts.isObjectLiteralExpression(init)) return new Set()
  return new Set(
    init.properties.flatMap(p =>
      ts.isPropertyAssignment(p) && (ts.isIdentifier(p.name) || ts.isStringLiteral(p.name))
        ? [p.name.text]
        : [],
    ),
  )
}

/** A `default` clause that itself runs `assertNever(...)`, as a `return` or a bare statement. */
function defaultAssertsNever(n: ts.SwitchStatement): boolean {
  const clause = n.caseBlock.clauses.find(ts.isDefaultClause)
  return (
    clause !== undefined &&
    clause.statements.some(s => {
      const e = ts.isReturnStatement(s) || ts.isExpressionStatement(s) ? s.expression : undefined
      return (
        e !== undefined &&
        ts.isCallExpression(e) &&
        ts.isIdentifier(e.expression) &&
        e.expression.text === 'assertNever'
      )
    })
  )
}

/**
 * An exhaustive switch over the causal-family union: every label is a causal family, at least one of them is no route
 * constant (so the discriminant cannot be a route), and `default` asserts never.
 */
function isCausalFamilyCodec(
  n: ts.SwitchStatement,
  families: ReadonlySet<string>,
  vocab: ReadonlySet<string>,
): boolean {
  const labels = n.caseBlock.clauses.filter(ts.isCaseClause).map(c => {
    const x = unwrapExpression(c.expression)
    return ts.isStringLiteralLike(x) ? x.text : null
  })
  return (
    labels.every(l => l !== null && families.has(l)) &&
    labels.some(l => l !== null && !vocab.has(l)) &&
    defaultAssertsNever(n)
  )
}

function parse(file: string, text: string): ts.SourceFile {
  return ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
}

/** Every `const`/`let`/`var` declaration with a plain identifier name in the file (last one wins on shadowing). */
function declarationsOf(sf: ts.SourceFile): Map<string, ts.VariableDeclaration> {
  const out = new Map<string, ts.VariableDeclaration>()
  const visit = (n: ts.Node): void => {
    if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name)) out.set(n.name.text, n)
    n.forEachChild(visit)
  }
  sf.forEachChild(visit)
  return out
}

/** Every `const` / parameter binding the file annotates with the settlement-kind type. */
function settlementTypedBindingsOf(sf: ts.SourceFile): Set<string> {
  const out = new Set<string>()
  const visit = (n: ts.Node): void => {
    const typed = ts.isParameter(n) || (ts.isVariableDeclaration(n) && isConst(n))
    if (typed && ts.isIdentifier(n.name) && n.type?.getText(sf) === SETTLEMENT_KIND_TYPE_NAME)
      out.add(n.name.text)
    n.forEachChild(visit)
  }
  sf.forEachChild(visit)
  return out
}

const isConst = (d: ts.VariableDeclaration): boolean =>
  ts.isVariableDeclarationList(d.parent) && (d.parent.flags & ts.NodeFlags.Const) !== 0

/** Named imports of a file: local name -> { module path, exported name } (relative specifiers only). */
function namedImportsOf(
  sf: ts.SourceFile,
): Map<string, { readonly from: string; readonly name: string }> {
  const out = new Map<string, { readonly from: string; readonly name: string }>()
  for (const stmt of sf.statements) {
    if (!ts.isImportDeclaration(stmt) || !ts.isStringLiteral(stmt.moduleSpecifier)) continue
    const bindings = stmt.importClause?.namedBindings
    if (!bindings || !ts.isNamedImports(bindings) || !stmt.moduleSpecifier.text.startsWith('.'))
      continue
    for (const el of bindings.elements)
      out.set(el.name.text, {
        from: stmt.moduleSpecifier.text,
        name: (el.propertyName ?? el.name).text,
      })
  }
  return out
}

type ConstValue =
  | { readonly kind: 'literal'; readonly text: string }
  | { readonly kind: 'opaque' }
  | { readonly kind: 'not_const' }

interface FileFacts {
  readonly file: string
  readonly sf: ts.SourceFile
  readonly decls: Map<string, ts.VariableDeclaration>
  /** `const` / parameter bindings annotated `ProveSettlementKind`. */
  readonly settlementTyped: ReadonlySet<string>
  readonly imports: Map<string, { readonly from: string; readonly name: string }>
}

const factsOf = (file: string, sf: ts.SourceFile): FileFacts => ({
  file,
  sf,
  decls: declarationsOf(sf),
  settlementTyped: settlementTypedBindingsOf(sf),
  imports: namedImportsOf(sf),
})

type BranchScan = (file: string, text: string) => readonly BranchSite[]

/** A constant the scanned file imports by name and uses where a route constant may stand. */
type ImportedConst = { readonly from: string; readonly name: string }

/** What an identifier of one file is bound to; `imported` answers for a named import. */
function constValueOf(
  facts: FileFacts,
  name: string,
  imported: (wanted: ImportedConst) => ConstValue,
): ConstValue {
  const decl = facts.decls.get(name)
  if (decl !== undefined) {
    if (!isConst(decl) || decl.initializer === undefined) return { kind: 'not_const' }
    const init = unwrapExpression(decl.initializer)
    return ts.isStringLiteralLike(init) ? { kind: 'literal', text: init.text } : { kind: 'opaque' }
  }
  const wanted = facts.imports.get(name)
  return wanted === undefined ? { kind: 'not_const' } : imported(wanted)
}

/**
 * The route-identity branch scanner over one vocabulary, through the findings cache. A file's sites can depend on
 * constants it imports (one hop), so the first scan also lists those: a file that uses none is done, and any other is
 * looked up again under a scan id that holds the value of each.
 */
function branchScannerOf(root: string, vocab: ReadonlySet<string>): BranchScan {
  const families = loadCausalFamilies(root)
  const vocabId = JSON.stringify([[...vocab].sort(), [...families].sort()])
  const importedConst = (fromFile: string, { from, name }: ImportedConst): ConstValue => {
    const abs = resolve(root, dirname(fromFile), from)
    if (!existsSync(abs)) return { kind: 'opaque' }
    const rel = relative(root, abs).split('\\').join(posix.sep)
    return fileCache.findings(
      `const-value\0${name}`,
      rel,
      readFileSync(abs, 'utf8'),
      (file, text) =>
        constValueOf(factsOf(file, parse(file, text)), name, () => ({ kind: 'opaque' })),
    )
  }
  return (file, text) => {
    const first = fileCache.findings(`branches\0${vocabId}`, file, text, (rel, source) => {
      const wanted: ImportedConst[] = []
      const sites = branchSitesOf(rel, source, vocab, families, w => {
        wanted.push(w)
        return { kind: 'opaque' }
      })
      return { wanted, sites }
    })
    if (first.wanted.length === 0) return first.sites
    const values = new Map(
      first.wanted.map(w => [JSON.stringify([w.from, w.name]), importedConst(file, w)]),
    )
    const scanId = `branches\0${vocabId}\0${JSON.stringify([...values])}`
    return fileCache.findings(scanId, file, text, (rel, source) =>
      branchSitesOf(rel, source, vocab, families, w => {
        const value = values.get(JSON.stringify([w.from, w.name]))
        if (value === undefined)
          throw new Error(`${rel}: unresolved constant ${w.name} of ${w.from}`)
        return value
      }),
    )
  }
}

/** The route-identity branches of one file, given what its imported constants are bound to. */
function branchSitesOf(
  file: string,
  text: string,
  vocab: ReadonlySet<string>,
  families: ReadonlySet<string>,
  imported: (wanted: ImportedConst) => ConstValue,
): BranchSite[] {
  const isRouteConstant = (facts: FileFacts, e: ts.Expression): boolean => {
    const x = unwrapExpression(e)
    if (ts.isStringLiteralLike(x)) return vocab.has(x.text)
    if (!ts.isIdentifier(x)) return false
    const v = constValueOf(facts, x.text, imported)
    return v.kind === 'opaque' || (v.kind === 'literal' && vocab.has(v.text))
  }
  const isRouteIdentity = (facts: FileFacts, e: ts.Expression): boolean => {
    const x = unwrapExpression(e)
    if (ts.isPropertyAccessExpression(x)) return IDENTITY_PROPS.has(x.name.text)
    if (!ts.isIdentifier(x)) return false
    if (facts.settlementTyped.has(x.text)) return true
    const decl = facts.decls.get(x.text)
    if (decl === undefined || !isConst(decl)) return false
    const init = decl.initializer === undefined ? undefined : unwrapExpression(decl.initializer)
    return (
      init !== undefined &&
      ts.isPropertyAccessExpression(init) &&
      IDENTITY_PROPS.has(init.name.text)
    )
  }
  const facts = factsOf(file, parse(file, text))
  const sites: BranchSite[] = []
  const site = (kind: RouteBranchKind, n: ts.Node): void => {
    const { line } = facts.sf.getLineAndCharacterOfPosition(n.getStart(facts.sf))
    sites.push({ kind, line: line + 1, text: n.getText(facts.sf).split('\n')[0]!.trim() })
  }
  const pair = (a: ts.Expression, b: ts.Expression): boolean =>
    isRouteIdentity(facts, a) && !isRouteIdentity(facts, b) && isRouteConstant(facts, b)
  const visit = (n: ts.Node): void => {
    if (ts.isSwitchStatement(n)) {
      const arms = n.caseBlock.clauses.filter(
        (c): c is ts.CaseClause => ts.isCaseClause(c) && isRouteConstant(facts, c.expression),
      )
      // A switch over a route identity, or one whose labels name >= 2 route constants (any other discriminant,
      // except the causal-family codec).
      const counted =
        isRouteIdentity(facts, n.expression) ||
        (arms.length >= 2 && !isCausalFamilyCodec(n, families, vocab))
      if (counted) for (const clause of arms) site('switch_case_arms', clause)
    } else if (ts.isBinaryExpression(n)) {
      const op = n.operatorToken.kind
      const eq =
        op === ts.SyntaxKind.EqualsEqualsEqualsToken ||
        op === ts.SyntaxKind.ExclamationEqualsEqualsToken
      if (eq && (pair(n.left, n.right) || pair(n.right, n.left)))
        site('canonical_literal_branch', n)
    }
    n.forEachChild(visit)
  }
  facts.sf.forEachChild(visit)
  return sites
}

function anchorSitesOf(
  file: string,
  text: string,
  anchors: readonly string[],
): [string, AnchorSite][] {
  const flat = normalizeName(text)
  const wanted = anchors.filter(a => flat.includes(normalizeName(a)))
  if (wanted.length === 0) return []
  const sf = parse(file, text)
  const out: [string, AnchorSite][] = []
  const visit = (n: ts.Node): void => {
    if (
      (ts.isVariableDeclaration(n) ||
        ts.isFunctionDeclaration(n) ||
        ts.isClassDeclaration(n) ||
        ts.isParameter(n)) &&
      n.name !== undefined &&
      ts.isIdentifier(n.name)
    ) {
      const name = n.name.text
      for (const a of wanted)
        if (normalizeName(name).includes(normalizeName(a))) {
          const { line } = sf.getLineAndCharacterOfPosition(n.getStart(sf))
          out.push([a, { file, line: line + 1, name }])
        }
    }
    n.forEachChild(visit)
  }
  sf.forEachChild(visit)
  return out
}

/** One walk over the tree under `root`: route-identity branches under `src/`, retired anchors everywhere. */
export function scanZeroContentionTree(root: string, anchors: readonly string[]): TreeScan {
  const vocab = loadVocabulary(root)
  if (vocab.kind === 'invalid') return { kind: 'invalid', error: vocab.error }
  const scanner = vocab.kind === 'loaded' ? branchScannerOf(root, vocab.names) : null
  const files: string[] = []
  for (const top of ANCHOR_ROOTS) walk(root, top, files)
  const branches = new Map<string, readonly BranchSite[]>()
  const anchorSites = new Map<string, AnchorSite[]>(anchors.map(a => [a, []]))
  for (const file of files) {
    const text = readFileSync(join(root, file), 'utf8')
    for (const [a, s] of anchorSitesOf(file, text, anchors)) anchorSites.get(a)!.push(s)
    const branchScoped =
      BRANCH_ROOTS.some(r => file.startsWith(`${r}/`)) && !file.startsWith(KERNEL_ROOT)
    // No text prefilter: a switch over route constants imported one hop away, or labelled by backtick literals,
    // names no identity marker and no single-quoted vocabulary word, yet the scanner must still count it.
    if (scanner === null || !branchScoped) continue
    const sites = scanner(file, text)
    if (sites.length > 0) branches.set(file, sites)
  }
  return { kind: 'scanned', branches, anchors: anchorSites }
}

/** An anchored registry's entry count, or why its literal cannot be counted. */
export type CountOutcome =
  | { readonly kind: 'counted'; readonly count: number }
  | { readonly kind: 'uncountable'; readonly error: string }

function findNode<T extends ts.Node>(sf: ts.SourceFile, match: (n: ts.Node) => n is T): T[] {
  const out: T[] = []
  const visit = (n: ts.Node): void => {
    if (match(n)) out.push(n)
    n.forEachChild(visit)
  }
  sf.forEachChild(visit)
  return out
}

/** `...Object.fromEntries([ 'a', 'b' ].map(...))` → 2; any other spread shape is uncountable. */
function fromEntriesSpreadIds(spread: ts.SpreadAssignment): number | null {
  const call = spread.expression
  if (!ts.isCallExpression(call) || call.arguments.length !== 1) return null
  if (
    !ts.isPropertyAccessExpression(call.expression) ||
    call.expression.getText() !== 'Object.fromEntries'
  )
    return null
  const mapped = call.arguments[0]!
  if (!ts.isCallExpression(mapped) || !ts.isPropertyAccessExpression(mapped.expression)) return null
  if (
    mapped.expression.name.text !== 'map' ||
    !ts.isArrayLiteralExpression(mapped.expression.expression)
  )
    return null
  const ids = mapped.expression.expression.elements
  return ids.every(e => ts.isStringLiteralLike(e)) ? ids.length : null
}

function countObjectLiteralEntries(sf: ts.SourceFile, name: string): CountOutcome {
  const decls = findNode(sf, ts.isVariableDeclaration).filter(
    d => ts.isIdentifier(d.name) && d.name.text === name,
  )
  if (decls.length !== 1)
    return {
      kind: 'uncountable',
      error: `expected exactly one \`${name}\` declaration, found ${decls.length}`,
    }
  const init = decls[0]!.initializer
  if (!init || !ts.isObjectLiteralExpression(init))
    return { kind: 'uncountable', error: `\`${name}\` is not initialized by an object literal` }
  let count = 0
  for (const prop of init.properties) {
    if (ts.isPropertyAssignment(prop) || ts.isShorthandPropertyAssignment(prop)) count += 1
    else if (ts.isSpreadAssignment(prop)) {
      const ids = fromEntriesSpreadIds(prop)
      if (ids === null) {
        const { line } = sf.getLineAndCharacterOfPosition(prop.getStart(sf))
        return {
          kind: 'uncountable',
          error: `line ${line + 1}: spread entry is not \`...Object.fromEntries([<string ids>].map(...))\``,
        }
      }
      count += ids
    } else {
      const { line } = sf.getLineAndCharacterOfPosition(prop.getStart(sf))
      return {
        kind: 'uncountable',
        error: `line ${line + 1}: unsupported \`${name}\` member kind ${ts.SyntaxKind[prop.kind]}`,
      }
    }
  }
  return { kind: 'counted', count }
}

function countArrayLiteralElements(sf: ts.SourceFile, name: string): CountOutcome {
  const decls = findNode(sf, ts.isVariableDeclaration).filter(
    d => ts.isIdentifier(d.name) && d.name.text === name,
  )
  if (decls.length !== 1)
    return {
      kind: 'uncountable',
      error: `expected exactly one \`${name}\` declaration, found ${decls.length}`,
    }
  const init = decls[0]!.initializer
  if (!init || !ts.isArrayLiteralExpression(init))
    return { kind: 'uncountable', error: `\`${name}\` is not initialized by an array literal` }
  const spread = init.elements.find(e => ts.isSpreadElement(e) || ts.isOmittedExpression(e))
  if (spread) {
    const { line } = sf.getLineAndCharacterOfPosition(spread.getStart(sf))
    return {
      kind: 'uncountable',
      error: `line ${line + 1}: \`${name}\` element is a spread or hole`,
    }
  }
  return { kind: 'counted', count: init.elements.length }
}

/** The entry count of the object / array literal `anchor` in `text`. */
export function countLiteralEntries(
  kind: 'object_literal_entries' | 'array_literal_elements',
  anchor: string,
  file: string,
  text: string,
): CountOutcome {
  const count =
    kind === 'object_literal_entries' ? countObjectLiteralEntries : countArrayLiteralElements
  return fileCache.findings(`${kind}\0${anchor}`, file, text, (rel, source) =>
    count(parse(rel, source), anchor),
  )
}
