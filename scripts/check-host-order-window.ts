#!/usr/bin/env node
/**
 * FIX-QA-282F178E4-HOST-ORDER-PRIMITIVE: raw completion-order window guard (syntax-only: ONE parse + ONE walk per file).
 *
 * Kernel `seq` and the host fact-log stamp (`factLogSeq`) are completion-ordered, so `a.seq < b.seq` misses a straddle
 * (`a.sent < b.sent < a.done`): `a` was still in flight when `b` was sent. Host order goes through
 * `src/server/kernel/support/host-order.ts` (`strictlyBeforeByHostOrder` / `withinExclusiveHostWindow`) or, inside the
 * EvidenceView seal, `host-window.ts`. This guard counts every ordering comparison (`<`, `<=`, `>`, `>=`) in
 * every scanned file (scope below) whose operand reads a completion-order field:
 *   - a `.seq` / `.factLogSeq` property (or `['seq']` element) read, or a bare identifier of that name;
 *   - QA-3E3142DEB: likewise a completion-rank field (`completionRank` / `doneRank` / `rank`: a position in completion
 *     order) or a raw host clock field (`timestampMs` / `timestamp`: one instant, blind to the request's send/done span);
 *     the generic `rank` / `timestamp` names count only as property / element reads, never as bare identifiers;
 *   - a local bound directly to such a read (`const s = e.seq`), resolved lexically (a shadowing loop index is not it);
 *   - a call to a same-file helper whose body reads one, transitively (`fl(a) < fl(b)`);
 *   - QA-55351BC6B: a `Math.min` / `Math.max` over such an operand (direct, or a local bound / assigned to one), a property
 *     an object literal binds to one (`{ fl: flOf(ex) }` makes `r.fl` an order read), and a host span bound
 *     (`sent` / `done` / `sentOrder` / `doneOrder`) compared against another exchange's bound (`a.ho.done < b.ho.sent`).
 * The legacy-order axis (a host-clock legacy order used as an order itself) lives in `lib/host-order-legacy-order.ts`.
 * QA-08B119959: it also counts array-index orderings of one host-ordered exchange array (`xs.indexOf(a) <
 * xs.indexOf(b)`, a local bound to such a position, or a conditional whose branch is one) in the same files: an array's position among equal-rank (concurrent) exchanges is citation order, never host order;
 * order through `compareHostOrder` / `stepHostOrder` (a `'concurrent'` pair vetoes). A string scan (a literal needle or
 * a `from` position argument) is not a position read.
 * c79 Move #7 / QA-D3B9C4FCF: ONE scope for both axes: `SCAN_DIR`, every `scripts/kernel-manifest.json` `.ts` file
 * (no timestamp-only tier for the monoliths outside `SCAN_DIR`) and the explicit `SCAN_FILES` monoliths; an unreadable
 * manifest fails closed. Host span bounds (`startedAt` / `endedAt`) and the receive stamp (`receivedAtMs`) are raw host
 * clock fields too (property / element reads only), as is every `*AtMs` name; Pack 3B: a sealed unit's `tick` (property
 * reads only) and a capture's own `streamTick` count as `host-tick`. The two canonical comparators are exempt. Pre-existing sites are pinned per file in the shrink-only
 * `scripts/host-order-window-baseline.json` (`sites`; array-index sites under `indexSites`): a file above its pin (or
 * unpinned with sites) fails; a file below its pin fails until pruned with `--write-baseline`, which only ever lowers
 * pins. Conserved mass: a validated `liveShimUntil` split (`scripts/path-moves.json`) is ONE pooled group on both axes
 * (`sum(from, ...targets) <= pin(from)`), its targets inherit the monolith's manifest / `SCAN_FILES` scope, and
 * `--write-baseline` re-keys a non-grown group onto its members' current counts (never raising the group total).
 *
 * Usage: node scripts/check-host-order-window.ts [--json] [--root <dir>] [--write-baseline]
 */
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript-v6'
import { loadKernelManifestStrict } from './kernel-manifest-membership.ts'
import {
  comparePooledCounts,
  liveShimGroupFiles,
  loadLiveShimPooling,
  pooledGroupLabel,
} from './lib/path-aliases.ts'
import type { LiveShimPooling } from './lib/path-aliases.ts'
import {
  judgeLegacy,
  legacyOrderScanner,
  type HostOrderSite,
} from './lib/host-order-legacy-order.ts'
import {
  bindingOf,
  hasExport,
  indexRead,
  indexValue,
  isAggregate,
  orderFieldRead,
  resolveScanned,
  specOf,
  unwrap,
  type Binding,
  type OrderKind,
  type OrderRead,
} from './lib/host-order-syntax.ts'

export type { HostOrderSite }

export const BASELINE_FILE = 'scripts/host-order-window-baseline.json'
export const SCAN_DIR = 'src/server/kernel'
/** Monoliths outside `SCAN_DIR` always scanned on both axes, even when absent from the kernel manifest. */
export const SCAN_FILES: readonly string[] = [
  'src/server/composite-receipt.ts',
  'src/server/oracle-invariants.ts',
]
/** The canonical host-order comparators (the seal's private window and the kernel primitive). */
export const COMPARATOR_FILES: ReadonlySet<string> = new Set([
  'src/server/kernel/support/host-window.ts',
  'src/server/kernel/support/host-order.ts',
])
/** The node kinds `orderFieldRead` can return a read for without unwrapping into a later-visited child. */
const READ_KINDS: ReadonlySet<ts.SyntaxKind> = new Set([
  ts.SyntaxKind.Identifier,
  ts.SyntaxKind.PropertyAccessExpression,
  ts.SyntaxKind.ElementAccessExpression,
  ts.SyntaxKind.TypeAssertionExpression, // `<T>x` visits its type before the operand it unwraps to
])
const OR_OPERATORS: ReadonlySet<ts.SyntaxKind> = new Set([
  ts.SyntaxKind.QuestionQuestionToken,
  ts.SyntaxKind.BarBarToken,
])
const ORDERING_OPERATORS: ReadonlySet<ts.SyntaxKind> = new Set([
  ts.SyntaxKind.LessThanToken,
  ts.SyntaxKind.LessThanEqualsToken,
  ts.SyntaxKind.GreaterThanToken,
  ts.SyntaxKind.GreaterThanEqualsToken,
])
const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))

export interface HostOrderReport {
  readonly ok: boolean
  readonly scannedFiles: number
  /** Raw completion-order / completion-rank / timestamp comparisons per file (non-zero files only). */
  readonly counts: Record<string, number>
  /** QA-08B119959: array-index orderings of one exchange array per file (non-zero files only). */
  readonly indexCounts: Record<string, number>
  readonly sites: HostOrderSite[]
  /** Ratchet failures (each fails the check). */
  readonly errors: string[]
}

interface Baseline {
  readonly version: 1
  readonly description: string
  readonly sites: Record<string, number>
  /** QA-08B119959 array-index ordering pins (absent = none). */
  readonly indexSites?: Record<string, number>
}

/**
 * A file's helper bodies (function declarations, `const f = () => ...`; the last declaration of a name wins) as the
 * pre-order identifier callees of each body, and those helpers whose body reads an order field directly.
 */
interface HelperBodies {
  readonly bodies: ReadonlyMap<string, readonly string[]>
  readonly direct: ReadonlyMap<string, OrderKind>
}

/**
 * One ordering-comparison operand, resolved as far as one file allows: an order-field read (direct, or the initializer
 * of the local it names), or a call of `helper` (direct, or the local's initializer) that orders only once the
 * cross-file helper set is linked. `null`: never an order operand.
 */
type Operand =
  | { readonly tag: 'read'; readonly read: OrderRead }
  | { readonly tag: 'call'; readonly helper: string; readonly what: string }
  | { readonly tag: 'prop'; readonly name: string; readonly what: string }
  | { readonly tag: 'agg'; readonly args: readonly Operand[]; readonly what: string }
  | null

interface OrderComparison {
  readonly line: number
  readonly op: string
  readonly left: Operand
  readonly right: Operand
}

/**
 * One file's syntax facts from ONE parse and ONE pre-order walk; no AST outlives `scanFile` (holding every parsed tree at
 * once made concurrent GC marking cost more CPU than the parse itself).
 */
interface FileFacts extends HelperLinks {
  /** Comparisons with at least one possible order operand (raw axis; judged once helpers are linked). */
  readonly comparisons: readonly OrderComparison[]
  /** QA-55351BC6B: object-literal properties bound to a possible order operand (`{ fl: flOf(ex) }`): order aliases. */
  readonly aliases: readonly { readonly name: string; readonly operand: Operand }[]
  /** Array-index orderings (index axis; fully decided in-file). */
  readonly indexSites: readonly HostOrderSite[]
  /** QA-B5CBADA71 legacy-order axis (`legacyOrderSite`; fully decided in-file). */
  readonly legacySites: readonly HostOrderSite[]
}

const parse = (file: string, text: string): ts.SourceFile =>
  ts.createSourceFile(
    file,
    text,
    { languageVersion: ts.ScriptTarget.Latest, jsDocParsingMode: ts.JSDocParsingMode.ParseNone },
    false,
    ts.ScriptKind.TS,
  )

/** The initializer of the identifier-named variable declaration `id` binds to, or null. */
function localInit(id: ts.Identifier, scopes: readonly ts.Node[]): ts.Expression | null {
  const decl = bindingOf(id, scopes)
  return decl !== null && ts.isVariableDeclaration(decl) && ts.isIdentifier(decl.name)
    ? (decl.initializer ?? null)
    : null
}

/** `f(...)` with an identifier callee as a pending helper-call operand, or null. */
function callOperand(e: ts.Expression, what: (callee: ts.Identifier) => string): Operand {
  return ts.isCallExpression(e) && ts.isIdentifier(e.expression)
    ? { tag: 'call', helper: e.expression.text, what: what(e.expression) }
    : null
}

function scanFile(file: string, text: string, scanned: ReadonlySet<string>): FileFacts {
  const sf = parse(file, text)
  /** A helper body: its first order-field read (pre-order) and its `[from, to)` slice of the walk's `calls`. */
  interface Body {
    direct: OrderKind | null
    from: number
    to: number
  }
  const [named, bodyAt, open] = [new Map<string, Body>(), new Map<ts.Node, Body>(), [] as Body[]]
  const declare = (name: string, node: ts.Node): void => {
    const body: Body = { direct: null, from: 0, to: 0 }
    bodyAt.set(node, body)
    named.set(name, body)
  }
  const calls: string[] = [] // every identifier callee inside some helper body, in pre-order
  const stack: ts.Node[] = [] // the walk's ancestor chain (outermost first): the scopes `bindingOf` searches
  /** `x` (unwrapped) as an order operand; `init` is the initializer of the local `x` names, when it names one. */
  const recvOf = (x: ts.Expression): string | null =>
    ts.isPropertyAccessExpression(x) || ts.isElementAccessExpression(x)
      ? x.expression.getText(sf)
      : null
  /** QA-55351BC6B: `Math.min` / `Math.max` over its value operands (`x ?? fallback` / `x || fallback`: the left side). */
  const inAggregate = new Set<ts.CallExpression>() // a self-referential `m = Math.min(m, x)` reads `m` once
  const aggregate = (c: ts.CallExpression, what: string): Operand => {
    if (inAggregate.has(c)) return null
    inAggregate.add(c)
    const args = c.arguments.map(a => {
      const x = unwrap(a)
      const or = ts.isBinaryExpression(x) && OR_OPERATORS.has(x.operatorToken.kind)
      return operands(or ? x.left : x)[0]
    })
    inAggregate.delete(c)
    return { tag: 'agg', what, args }
  }
  /** Locals assigned an aggregate (`m = Math.min(m, flOf(ex))`), by binding: the last assignment seen in the walk. */
  const assigned = new Map<Binding, ts.CallExpression>()
  const orderOperand = (x: ts.Expression, init: ts.Expression | null): Operand => {
    const read = orderFieldRead(x)
    if (read !== null) return { tag: 'read', read: { ...read, recv: recvOf(x) } }
    if (isAggregate(x)) return aggregate(x, x.getText(sf).split('(', 1)[0] + '(...)')
    if (ts.isCallExpression(x)) return callOperand(x, callee => `${callee.getText(sf)}(...)`)
    if (ts.isPropertyAccessExpression(x))
      return { tag: 'prop', name: x.name.text, what: `.${x.name.text}` }
    const set = ts.isIdentifier(x) ? bindingOf(x, stack) : null
    const agg = set === null ? undefined : assigned.get(set)
    if (agg !== undefined) return aggregate(agg, x.getText(sf))
    if (init === null) return null
    const bound = unwrap(init)
    const field = orderFieldRead(bound)
    if (field !== null)
      return { tag: 'read', read: { kind: field.kind, what: x.getText(sf), recv: recvOf(bound) } }
    if (isAggregate(bound)) return aggregate(bound, x.getText(sf))
    if (ts.isPropertyAccessExpression(bound))
      return { tag: 'prop', name: bound.name.text, what: x.getText(sf) }
    return callOperand(bound, () => x.getText(sf))
  }
  const indexOperand = (x: ts.Expression, init: ts.Expression | null): string | null =>
    indexRead(x, sf) ?? (init === null || indexValue(init, sf) === null ? null : x.getText(sf))
  const operands = (e: ts.Expression): readonly [Operand, string | null] => {
    const x = unwrap(e)
    const init = ts.isIdentifier(x) ? localInit(x, stack) : null
    return [orderOperand(x, init), indexOperand(x, init)]
  }
  interface Seen {
    readonly n: ts.BinaryExpression
    readonly op: string
    readonly order: readonly [Operand, Operand]
    readonly index: readonly [string | null, string | null]
  }
  const seen: Seen[] = []
  const legacy = legacyOrderScanner(file, sf)
  const lineOf = (n: ts.Node) => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
  const aliases: { name: string; operand: Operand }[] = []
  const visit = (n: ts.Node): void => {
    if (ts.isFunctionDeclaration(n) && n.name && n.body) declare(n.name.text, n.body)
    else if (
      ts.isVariableDeclaration(n) &&
      ts.isIdentifier(n.name) &&
      n.initializer &&
      (ts.isArrowFunction(n.initializer) || ts.isFunctionExpression(n.initializer))
    )
      declare(n.name.text, n.initializer.body)
    const body = bodyAt.get(n)
    if (body !== undefined) {
      body.from = calls.length
      open.push(body)
    }
    const inner = open.at(-1)
    if (inner !== undefined) {
      // An unread innermost body means some open body still lacks its first read; a set one means all are set. Only
      // READ_KINDS can read; another wrapper reads what its first visited child (the unwrapped operand) reads.
      const read =
        inner.direct === null && READ_KINDS.has(n.kind) ? orderFieldRead(n as ts.Expression) : null
      if (read !== null) for (const b of open) b.direct ??= read.kind
      if (ts.isCallExpression(n) && ts.isIdentifier(n.expression)) calls.push(n.expression.text)
    }
    legacy.visit(n, stack, () => lineOf(n))
    if (
      ts.isBinaryExpression(n) &&
      n.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
      ts.isIdentifier(n.left) &&
      isAggregate(unwrap(n.right))
    ) {
      const b = bindingOf(n.left, stack)
      if (b !== null) assigned.set(b, unwrap(n.right) as ts.CallExpression)
    }
    if (ts.isPropertyAssignment(n) && ts.isIdentifier(n.name)) {
      const x = unwrap(n.initializer)
      const or = ts.isBinaryExpression(x) && OR_OPERATORS.has(x.operatorToken.kind)
      aliases.push({ name: n.name.text, operand: operands(or ? x.left : x)[0] })
    } else if (ts.isShorthandPropertyAssignment(n))
      aliases.push({ name: n.name.text, operand: operands(n.name)[0] })
    if (ts.isBinaryExpression(n) && ORDERING_OPERATORS.has(n.operatorToken.kind)) {
      const op = ts.tokenToString(n.operatorToken.kind) ?? '?'
      const [[left, l], [right, r]] = [operands(n.left), operands(n.right)]
      seen.push({ n, op, order: [left, right], index: [l, r] })
    }
    stack.push(n)
    ts.forEachChild(n, visit)
    stack.pop()
    if (body !== undefined) {
      body.to = calls.length
      open.pop()
    }
  }
  visit(sf)
  const [bodies, direct] = [new Map<string, readonly string[]>(), new Map<string, OrderKind>()]
  for (const [name, b] of named) {
    bodies.set(name, [...new Set(calls.slice(b.from, b.to))])
    if (b.direct !== null) direct.set(name, b.direct)
  }
  const edges = moduleEdges(file, sf, scanned)
  // Helpers are only ever this file's bodies or its scanned imports: a call of anything else never orders.
  const callable = new Set([...named.keys(), ...edges.imports.map(e => e.local)])
  const live = (o: Operand): Operand => {
    if (o?.tag === 'call') return callable.has(o.helper) ? o : null
    if (o?.tag !== 'agg') return o
    const args = o.args.map(live)
    return args.some(a => a !== null) ? { ...o, args } : null
  }
  const [comparisons, indexSites] = [[] as OrderComparison[], [] as HostOrderSite[]]
  for (const { n, op, order: pair, index } of seen) {
    const [left, right] = [live(pair[0]), live(pair[1])]
    if (left !== null || right !== null) comparisons.push({ line: lineOf(n), op, left, right })
    const [l, r] = index
    if (l !== null && r !== null)
      indexSites.push({
        file,
        line: lineOf(n),
        detail: `raw array-index comparison '${l} ${op} ${r}'`,
      })
  }
  return {
    bodies,
    direct,
    ...edges,
    comparisons,
    indexSites,
    legacySites: legacy.sites(),
    // An alias of a property name itself (`{ fl: r.fl }`) adds nothing: only order-field reads, helper calls and aggregates
    // seed one.
    aliases: aliases.flatMap(a => {
      const operand = live(a.operand)
      return operand !== null && operand.tag !== 'prop' ? [{ name: a.name, operand }] : []
    }),
  }
}

/**
 * Helpers whose bodies read an order field, transitively, seeded with the `imported` order helpers the file names via a
 * relative import of another scanned file (see `linkOrderHelpers`).
 */
function orderHelpers(
  { bodies, direct }: HelperBodies,
  imported: ReadonlyMap<string, OrderKind>,
): ReadonlyMap<string, OrderKind> {
  const helpers = new Map<string, OrderKind>([...imported, ...direct])
  for (let grew = true; grew;) {
    grew = false
    for (const [name, calls] of bodies) {
      if (helpers.has(name)) continue
      const callee = calls.find(c => helpers.has(c))
      if (callee !== undefined) {
        helpers.set(name, helpers.get(callee)!)
        grew = true
      }
    }
  }
  return helpers
}

/**
 * QA-08B119959: every ordering comparison whose BOTH operands are array positions (a position read, or a local bound
 * to one). Comparisons against a literal / length are membership or bounds tests, never an order between two arms.
 */
export function findIndexOrderSites(file: string, text: string): HostOrderSite[] {
  return [...scanFile(file, text, new Set()).indexSites]
}

/**
 * Every raw completion-order / completion-rank / timestamp comparison in one source file (same-file helpers only; no
 * order-aliased property reads: plans/qa-s1-host-order-sweep.md R3, the membership-only obligation-IR guard's scope).
 */
export function findRawOrderSites(file: string, text: string): HostOrderSite[] {
  const facts = scanFile(file, text, new Set())
  return rawOrderSites(file, facts, orderHelpers(facts, new Map()), 'no_alias_reads')
}

function rawOrderSites(
  file: string,
  { comparisons, aliases }: FileFacts,
  helpers: ReadonlyMap<string, OrderKind>,
  aliasReads: 'alias_reads' | 'no_alias_reads',
): HostOrderSite[] {
  // QA-55351BC6B: a property bound to an order operand in this file (`{ fl: flOf(ex) }`) orders when read (`r.fl > fl`).
  const aliasKind = new Map<string, OrderKind>()
  const resolve = (o: Operand): OrderRead | null => {
    if (o === null) return null
    if (o.tag === 'read') return o.read
    if (o.tag === 'agg') {
      const r = o.args.map(resolve).find(a => a !== null)
      return r ? { kind: r.kind, what: o.what } : null
    }
    const kind = o.tag === 'call' ? helpers.get(o.helper) : aliasKind.get(o.name)
    return kind === undefined ? null : { kind, what: o.what }
  }
  for (const a of aliasReads === 'alias_reads' ? aliases : []) {
    const kind = resolve(a.operand)?.kind
    if (kind !== undefined && !aliasKind.has(a.name)) aliasKind.set(a.name, kind)
  }
  // A span bound orders two exchanges only against another exchange's bound (`a.hostOrder.done < b.hostOrder.sent`): a
  // single span's own bounds or an epoch constant check validates, never orders.
  const spanPair = (l: OrderRead | null, r: OrderRead | null) =>
    l?.kind === 'host-span' && r?.kind === 'host-span' && !!l.recv && !!r.recv && l.recv !== r.recv
  const sites: HostOrderSite[] = []
  for (const { line, op, left, right } of comparisons) {
    const [l, r] = [resolve(left), resolve(right)]
    const what = [l, r].find(x => x !== null && (x.kind !== 'host-span' || spanPair(l, r)))
    if (what) sites.push({ file, line, detail: `raw ${what.kind} comparison '${what.what} ${op}'` })
  }
  return sites
}

/** A named binding crossing a module edge (`import { name as local }`, `export { local as name } [from]`). */
interface NamedEdge {
  readonly target: string | null // scanned file it crosses to; null = this file's own binding
  readonly name: string
  readonly local: string
}

/** One file's import / export edges to other scanned files (computed once per scan). */
interface ModuleEdges {
  readonly imports: readonly NamedEdge[]
  readonly exports: readonly NamedEdge[]
  readonly stars: readonly string[] // `export * from` scanned targets
}

/** One file's helper bodies plus its module edges: everything `linkOrderHelpers` reads. */
interface HelperLinks extends HelperBodies, ModuleEdges {}

function moduleEdges(file: string, sf: ts.SourceFile, scanned: ReadonlySet<string>): ModuleEdges {
  const [imports, exports, stars] = [[] as NamedEdge[], [] as NamedEdge[], [] as string[]]
  const target = (n: ts.ImportDeclaration | ts.ExportDeclaration) => {
    const spec = specOf(n)
    return spec === null ? null : resolveScanned(file, spec, scanned)
  }
  const own = (name: string) => exports.push({ target: null, name, local: name })
  for (const st of sf.statements) {
    const bindings = ts.isImportDeclaration(st) ? st.importClause?.namedBindings : undefined
    if (ts.isImportDeclaration(st)) {
      const to = target(st)
      if (to === null || st.importClause?.isTypeOnly || !bindings || !ts.isNamedImports(bindings))
        continue
      for (const el of bindings.elements)
        if (!el.isTypeOnly)
          imports.push({ target: to, name: (el.propertyName ?? el.name).text, local: el.name.text })
    } else if (ts.isFunctionDeclaration(st) && st.name !== undefined && hasExport(st))
      own(st.name.text)
    else if (ts.isVariableStatement(st) && hasExport(st)) {
      for (const { name } of st.declarationList.declarations)
        if (ts.isIdentifier(name)) own(name.text)
    } else if (ts.isExportDeclaration(st) && !st.isTypeOnly) {
      const to = st.moduleSpecifier === undefined ? null : target(st)
      if (st.moduleSpecifier !== undefined && to === null) continue
      if (st.exportClause === undefined) stars.push(...(to === null ? [] : [to]))
      else if (ts.isNamedExports(st.exportClause))
        for (const el of st.exportClause.elements)
          exports.push({ target: to, name: el.name.text, local: (el.propertyName ?? el.name).text })
    }
  }
  return { imports, exports, stars }
}

/**
 * Every scanned file's order helpers, including helpers imported by name from another scanned file (aliases, named and
 * `export *` re-exports), to a fixpoint: a verbatim split moves `const tsOf = (e) => e.timestampMs` into one bucket and
 * its `tsOf(a) < tsOf(b)` callers into others, and same-file-only resolution would show conserved-mass pooling a fake
 * shrink. Worklist: a file is re-evaluated only when a file it imports from exports a new helper.
 */
function linkOrderHelpers(
  links: ReadonlyMap<string, HelperLinks>,
): Map<string, ReadonlyMap<string, OrderKind>> {
  const dependents = new Map<string, Set<string>>()
  for (const [f, l] of links)
    for (const to of [...l.imports, ...l.exports].flatMap(e => e.target ?? []).concat(l.stars))
      dependents.set(to, (dependents.get(to) ?? new Set()).add(f))
  const [helpersOf, exportsOf] = [
    new Map<string, ReadonlyMap<string, OrderKind>>(),
    new Map<string, Map<string, OrderKind>>(),
  ]
  const kindVia = (e: NamedEdge, helpers: ReadonlyMap<string, OrderKind>) =>
    e.target === null ? helpers.get(e.local) : exportsOf.get(e.target)?.get(e.local)
  const queue = new Set(links.keys())
  for (const file of queue) {
    queue.delete(file)
    const l = links.get(file)!
    const imported = new Map<string, OrderKind>()
    for (const e of l.imports) {
      const kind = exportsOf.get(e.target!)?.get(e.name)
      if (kind !== undefined) imported.set(e.local, kind)
    }
    const helpers = orderHelpers(l, imported)
    helpersOf.set(file, helpers)
    const exported = new Map<string, OrderKind>()
    for (const to of l.stars) for (const [n, k] of exportsOf.get(to) ?? []) exported.set(n, k)
    for (const e of l.exports) {
      const kind = kindVia(e, helpers)
      if (kind !== undefined) exported.set(e.name, kind)
    }
    if (exported.size > (exportsOf.get(file)?.size ?? 0))
      for (const d of dependents.get(file) ?? []) queue.add(d)
    exportsOf.set(file, exported)
  }
  return helpersOf
}

/** `SCAN_DIR`, every kernel-manifest `.ts` file and `SCAN_FILES`, each with its live-shim split targets. */
function listScanFiles(root: string, pooling: LiveShimPooling): string[] {
  const out: string[] = []
  const walk = (dir: string): void => {
    for (const ent of readdirSync(join(root, dir), { withFileTypes: true })) {
      const rel = `${dir}/${ent.name}`
      if (ent.isDirectory()) walk(rel)
      else if (ent.isFile() && rel.endsWith('.ts') && !rel.endsWith('.d.ts')) out.push(rel)
    }
  }
  if (existsSync(join(root, SCAN_DIR))) walk(SCAN_DIR)
  const manifest = [...loadKernelManifestStrict(root).files].filter(
    f => f.endsWith('.ts') && !f.endsWith('.d.ts'),
  )
  // A live-shim split's targets inherit the monolith's scan scope (the moved code is still its mass).
  for (const f of [...manifest, ...SCAN_FILES].flatMap(x => liveShimGroupFiles(x, pooling)))
    if (existsSync(join(root, f))) out.push(f)
  return [...new Set(out)].filter(f => !COMPARATOR_FILES.has(f)).sort()
}

const pinMap = (v: unknown): v is Record<string, number> =>
  !!v &&
  typeof v === 'object' &&
  Object.values(v).every(n => Number.isSafeInteger(n) && (n as number) > 0)

function readBaseline(root: string): Baseline {
  const path = join(root, BASELINE_FILE)
  if (!existsSync(path)) throw new Error(`${BASELINE_FILE} is missing`)
  const raw = JSON.parse(readFileSync(path, 'utf8')) as unknown
  const b = raw as Partial<Baseline>
  if (
    !raw ||
    typeof raw !== 'object' ||
    b.version !== 1 ||
    typeof b.description !== 'string' ||
    !b.sites ||
    typeof b.sites !== 'object' ||
    !pinMap(b.sites) ||
    (b.indexSites !== undefined && !pinMap(b.indexSites))
  )
    throw new Error(
      `${BASELINE_FILE}: expected { version: 1, description, sites: { <file>: <positive int> }, indexSites? }`,
    )
  for (const [name, pins] of [
    ['sites', b.sites],
    ['indexSites', b.indexSites ?? {}],
  ] as const) {
    const keys = Object.keys(pins)
    if (keys.join('\n') !== [...keys].sort().join('\n'))
      throw new Error(`${BASELINE_FILE}: ${name} are not sorted`)
  }
  return raw as Baseline
}

const countBy = (sites: readonly HostOrderSite[]): Record<string, number> => {
  const counts: Record<string, number> = {}
  for (const s of sites) counts[s.file] = (counts[s.file] ?? 0) + 1
  return counts
}

/** One axis's ratchet errors: a pooled group / file above its pin, or a stale pin (shrink-only). */
function judgeAxis(
  sites: readonly HostOrderSite[],
  counts: Record<string, number>,
  pins: Record<string, number>,
  pooling: LiveShimPooling,
  what: string,
  key: string,
  remedy: string,
): string[] {
  return comparePooledCounts(counts, pins, pooling).map(d => {
    const label = pooledGroupLabel(d)
    if (d.current < d.baseline)
      return `${label}: ${key} baseline ${d.baseline} is stale (now ${d.current}); prune with --write-baseline (shrink-only)`
    const where = sites
      .filter(s => d.files.includes(s.file))
      .map(s => `${s.file}:${s.line} ${s.detail}`)
    return `${label}: ${d.current} ${what} > baseline ${d.baseline}; ${remedy}:\n  ${where.join('\n  ')}`
  })
}

/** Scan `root` and judge it against its shrink-only baseline. */
export function checkHostOrderWindow(root: string): HostOrderReport {
  const pooling = loadLiveShimPooling(root)
  const files = listScanFiles(root, pooling)
  const scanned = new Set(files)
  const facts = new Map(
    files.map(f => [f, scanFile(f, readFileSync(join(root, f), 'utf8'), scanned)]),
  )
  const helpers = linkOrderHelpers(facts)
  const orderSites = files.flatMap(f =>
    rawOrderSites(f, facts.get(f)!, helpers.get(f)!, 'alias_reads'),
  )
  const indexSites = files.flatMap(f => facts.get(f)!.indexSites)
  const legacySites = files.flatMap(f => facts.get(f)!.legacySites)
  const [counts, indexCounts] = [countBy(orderSites), countBy(indexSites)]
  const base = readBaseline(root)
  const errors = [
    ...judgeAxis(
      orderSites,
      counts,
      base.sites,
      pooling,
      'raw completion-order / completion-rank / timestamp comparison(s)',
      'sites',
      'order through kernel/support/host-order.ts (strictlyBeforeByHostOrder / withinExclusiveHostWindow) or view.order',
    ),
    ...judgeAxis(
      indexSites,
      indexCounts,
      base.indexSites ?? {},
      pooling,
      'raw array-index ordering(s) of an exchange array',
      'indexSites',
      "order through kernel/support/host-order.ts (compareHostOrder / stepHostOrder; 'concurrent' vetoes)",
    ),
    ...judgeLegacy(legacySites, new Set(files)),
  ]
  return {
    ok: errors.length === 0,
    scannedFiles: files.length,
    counts,
    indexCounts,
    sites: [...orderSites, ...indexSites, ...legacySites],
    errors,
  }
}

/**
 * Next pins for one axis: a singleton file only ever lowers to its current count; a non-grown live-shim group is re-keyed
 * onto its members' current counts (group total never rises); a grown group keeps its old pins (reported as grown).
 */
const shrinkPins = (
  pins: Record<string, number>,
  counts: Record<string, number>,
  pooling: LiveShimPooling,
) => {
  const grown = new Set(
    comparePooledCounts(counts, pins, pooling)
      .filter(d => d.current > d.baseline)
      .flatMap(d => d.files),
  )
  const next: Record<string, number> = {}
  for (const f of [...new Set([...Object.keys(pins), ...Object.keys(counts)])].sort()) {
    const [pin, now] = [pins[f] ?? 0, counts[f] ?? 0]
    const n = !pooling.canonicalOf.has(f) ? Math.min(pin, now) : grown.has(f) ? pin : now
    if (n > 0) next[f] = n
  }
  return next
}

/** Grown pooled groups / files of one axis (never pinned by `--write-baseline`). */
const grownLabels = (
  pins: Record<string, number>,
  counts: Record<string, number>,
  pooling: LiveShimPooling,
) =>
  comparePooledCounts(counts, pins, pooling)
    .filter(d => d.current > d.baseline)
    .map(pooledGroupLabel)

/** Lower every pin to its current count (drop zeroed files); never raises a pin or a pooled group's total. */
export function shrinkBaseline(root: string): { readonly grown: string[] } {
  const base = readBaseline(root)
  const pooling = loadLiveShimPooling(root)
  const { counts, indexCounts } = checkHostOrderWindow(root)
  const grown = [
    ...grownLabels(base.sites, counts, pooling),
    ...grownLabels(base.indexSites ?? {}, indexCounts, pooling).map(f => `${f} (indexSites)`),
  ]
  const next: Baseline = {
    ...base,
    sites: shrinkPins(base.sites, counts, pooling),
    ...(base.indexSites === undefined
      ? {}
      : { indexSites: shrinkPins(base.indexSites, indexCounts, pooling) }),
  }
  writeFileSync(join(root, BASELINE_FILE), `${JSON.stringify(next, null, 2)}\n`)
  return { grown }
}

export function main(argv: readonly string[] = process.argv.slice(2)): number {
  let root = REPO_ROOT
  let json = false
  let write = false
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a === '--json') json = true
    else if (a === '--write-baseline') write = true
    else if (a === '--root' && argv[i + 1] !== undefined) root = resolve(argv[++i]!)
    else {
      process.stderr.write(`check-host-order-window: unknown argument ${a}\n`)
      return 2
    }
  }
  const t0 = performance.now()
  try {
    if (write) {
      const { grown } = shrinkBaseline(root)
      process.stdout.write(`check-host-order-window: pruned ${BASELINE_FILE} (shrink-only)\n`)
      if (grown.length > 0)
        process.stderr.write(
          `check-host-order-window: NOT pinned (new sites): ${grown.join(', ')}\n`,
        )
      return grown.length > 0 ? 1 : 0
    }
    const report = checkHostOrderWindow(root)
    const ms = Math.round(performance.now() - t0)
    if (json) process.stdout.write(`${JSON.stringify({ ...report, durationMs: ms })}\n`)
    else if (report.ok) {
      const sum = (c: Record<string, number>) => Object.values(c).reduce((s, n) => s + n, 0)
      process.stdout.write(
        `check-host-order-window PASS (${ms}ms): ${report.scannedFiles} files, ${sum(report.counts)} baselined legacy ` +
          `site(s), ${sum(report.indexCounts)} baselined array-index site(s)\n`,
      )
    } else
      process.stderr.write(
        `check-host-order-window FAIL (${ms}ms):\n${report.errors.map(e => `  - ${e}`).join('\n')}\n`,
      )
    return report.ok ? 0 : 1
  } catch (err) {
    process.stderr.write(`check-host-order-window: FAIL [config] ${(err as Error).message}\n`)
    return 2
  }
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) process.exit(main())
