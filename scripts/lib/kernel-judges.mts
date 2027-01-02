/**
 * Structural discovery of the kernel's readback judges, shared by the `write-held-one-predicate` and
 * `delete-held-one-predicate` static invariants. No list of files, judges or effect kinds: a judge is
 *   - a function `src/server/kernel/index.ts` imports or re-exports, and each function its `switch` dispatches to; or
 *   - an exported kernel function named by the caller's prefixes (`evaluate*`, `adapt*`, `assess*`, ..).
 * What a judge does is read off its own body and the same-file declarations it refers to. The walk stops at another
 * judge, which answers for itself; an `assess*` / `adapt*` stage that a same-file `evaluate*` judge runs is part of it.
 *
 * A judge evaluates a write between two readbacks when it holds one of the kernel's three round shapes:
 *   - protocol arms: a write-acceptance reading beside a `before<X>` / `after<X>` pair or a call that pairs two reads;
 *   - fact graph: a `baseline<X>` / `readback<X>` citation pair, the read / write split and the readback's JSON value;
 *   - obligation tree: an `evaluateObligationTree` call and an arms record with the roles `baseline`, `write` and `readback`.
 * `decodeReadArm` and `windowMutation` alone are no pair: a race or a login round reads one arm through them.
 *
 * {@link readbackCredits} needs no judge name at all: any exported kernel function credits a readback when its own code
 * reads what a write did or sent, orders exchanges, reads a served value, and names a read before the write beside one
 * after it (or an after-readback outright). A leaf helper with a name of its own is found that way.
 */
import { posix } from 'node:path'
import ts from 'typescript-v6'
import type { RepoInvariantContext } from '../check-repo-invariants.mts'

export const KERNEL = 'src/server/kernel'
const FACADE = `${KERNEL}/index.ts`
const ACCEPTANCE = ['sealedWriteAccepted', 'writeAccepted', 'isMutating', 'isWrite'] as const
const PAIRED_READS = ['readGroup', 'readGroupBinding', 'canaryReadbackDelta'] as const
const ROUND_ROLES = ['baseline', 'write', 'readback'] as const
const GONE_STATUSES: ReadonlySet<number> = new Set([404, 410])
/** Readings of a write itself: its acceptance, its kind, its members or the body it sent. */
const WRITE_READINGS = [
  ...ACCEPTANCE,
  'sealedWriteOk',
  'stepMutatesState',
  'stepRequestBody',
  'doses',
]
/** The kernel's readers of a served value. */
const VALUE_READERS = [
  'responseJson',
  'parseWireJsonText',
  'readStepJson',
  'containsToken',
  'flattenJson',
  'leafPathsEqual',
  'readCodecPath',
] as const

type Decl = ts.FunctionDeclaration | ts.VariableDeclaration
interface Module {
  readonly rel: string
  readonly sf: ts.SourceFile
  /** Top-level functions and constants by name. */
  readonly decls: ReadonlyMap<string, Decl>
  readonly exported: ReadonlySet<string>
  /** Value imports and re-exports by local name (a type-only one judges nothing). */
  readonly imports: ReadonlyMap<string, { readonly from: string; readonly name: string }>
  /** Files this module re-exports whole (`export * from`). */
  readonly stars: readonly string[]
}

export interface KernelJudge {
  readonly rel: string
  readonly name: string
  /** Whether it calls one of `names`, value-imported from `module`. */
  calls(module: string, names: ReadonlySet<string>): boolean
  /** It evaluates a write between a before and an after readback. */
  readonly creditsWindow: boolean
  /** It credits a value a readback after a write shows, whatever the function is called ({@link readbackCredits}). */
  readonly creditsReadback: boolean
  /** It reads an after-readback as gone (`404` / `410` / a typed not-found). */
  readonly readsAfterGone: boolean
}

function moduleOf(rel: string, sf: ts.SourceFile): Module {
  const decls = new Map<string, Decl>()
  const exported = new Set<string>()
  const imports = new Map<string, { from: string; name: string }>()
  const stars: string[] = []
  const target = (spec: ts.Expression | undefined): string | null =>
    spec && ts.isStringLiteral(spec) && spec.text.startsWith('.')
      ? posix.join(posix.dirname(rel), spec.text)
      : null
  const bind = (from: string, names: readonly (ts.ImportSpecifier | ts.ExportSpecifier)[]) => {
    for (const e of names)
      if (!e.isTypeOnly) imports.set(e.name.text, { from, name: (e.propertyName ?? e.name).text })
  }
  for (const s of sf.statements) {
    if (ts.isImportDeclaration(s)) {
      const [from, named] = [target(s.moduleSpecifier), s.importClause?.namedBindings]
      if (from && !s.importClause?.isTypeOnly && named && ts.isNamedImports(named))
        bind(from, named.elements)
    } else if (ts.isExportDeclaration(s)) {
      const from = target(s.moduleSpecifier)
      if (s.isTypeOnly) continue
      if (from && !s.exportClause) stars.push(from)
      if (!s.exportClause || !ts.isNamedExports(s.exportClause)) continue
      if (from) bind(from, s.exportClause.elements)
      else for (const e of s.exportClause.elements) exported.add((e.propertyName ?? e.name).text)
    } else if (ts.isFunctionDeclaration(s) || ts.isVariableStatement(s)) {
      const isExported = s.modifiers?.some(m => m.kind === ts.SyntaxKind.ExportKeyword) ?? false
      for (const d of ts.isFunctionDeclaration(s) ? [s] : s.declarationList.declarations) {
        if (!d.name || !ts.isIdentifier(d.name)) continue
        // An overload signature never replaces the body it declares.
        if (!ts.isFunctionDeclaration(d) || d.body) decls.set(d.name.text, d)
        if (isExported) exported.add(d.name.text)
      }
    }
  }
  return { rel, sf, decls, exported, imports, stars }
}

const isFunction = (d: Decl | undefined): boolean =>
  d !== undefined &&
  (ts.isFunctionDeclaration(d) ||
    (d.initializer !== undefined &&
      (ts.isArrowFunction(d.initializer) || ts.isFunctionExpression(d.initializer))))

/** The functions a `switch` of `root` returns a call of. */
function dispatched(root: ts.Node): readonly string[] {
  const out: string[] = []
  const visit = (n: ts.Node): void => {
    if (ts.isCaseOrDefaultClause(n))
      for (const s of n.statements)
        if (ts.isReturnStatement(s) && s.expression && ts.isCallExpression(s.expression))
          if (ts.isIdentifier(s.expression.expression)) out.push(s.expression.expression.text)
    ts.forEachChild(n, visit)
  }
  visit(root)
  return out
}

/** Whether `id` is a member or key name (`x.id`, `{ id: v }`), which refers to no top-level declaration. */
function isMemberName(id: ts.Identifier): boolean {
  const p = id.parent
  return (
    (ts.isPropertyAccessExpression(p) && p.name === id) ||
    (ts.isPropertyAssignment(p) && p.name === id) ||
    (ts.isBindingElement(p) && p.propertyName === id)
  )
}

const calleeName = (n: ts.CallExpression): string | null =>
  ts.isIdentifier(n.expression)
    ? n.expression.text
    : ts.isPropertyAccessExpression(n.expression)
      ? n.expression.name.text
      : null

/** Whether `terms` names both `<open><X>` and `<close><X>` for one non-empty `X` (`baselineReadId` cites a `baselineId`). */
function hasPair(terms: ReadonlySet<string>, open: string, close: string): boolean {
  for (const t of terms) {
    if (!t.startsWith(open)) continue
    const stem = t.slice(open.length)
    const cited = stem.startsWith('Read') ? stem.slice('Read'.length) : ''
    if (stem !== '' && terms.has(close + stem)) return true
    if (cited !== '' && terms.has(close + cited)) return true
  }
  return false
}

/** A comparison, a call or a `switch` that reads the gone literal `n`, or `null` for a table entry. */
function goneReading(n: ts.Node): ts.Node | null {
  for (let p = n.parent; p && !ts.isStatement(p); p = p.parent) {
    if (ts.isBinaryExpression(p) || ts.isCallExpression(p)) return p
    if (ts.isCaseClause(p)) return p.parent.parent.expression
  }
  return null
}

const AFTER = ['after', 'readback'] as const
/** A name whose words say it is the readback after the write (`after`, `ownerAfter`, `afterStateReadback`). */
const namesAfter = (name: string): boolean =>
  AFTER.some(w => name.startsWith(w) || name.includes(w.charAt(0).toUpperCase() + w.slice(1))) &&
  !name.startsWith('before')

/** Whether `root` names an after-readback, through the constants (`inits`) it is computed from. */
function readsAfter(root: ts.Node, inits: ReadonlyMap<string, ts.Expression>): boolean {
  let found = false
  const nodes = new Set<ts.Node>([root])
  const visit = (n: ts.Node): void => {
    if (ts.isIdentifier(n)) {
      if (namesAfter(n.text)) found = true
      const init = isMemberName(n) ? undefined : inits.get(n.text)
      if (init) nodes.add(init)
    }
    if (!found) ts.forEachChild(n, visit)
  }
  // A `Set` iterates over the nodes added while it is walked.
  for (const n of nodes) visit(n)
  return found
}

const wordsOf = (name: string): readonly string[] =>
  name
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .toLowerCase()
    .split(/[ _]/)
/** A call that orders exchanges: an obligation tree, or a callee whose words say so (`stepSpanBefore`, `hostOrderFor`). */
const ordersExchanges = (callee: string): boolean =>
  callee === 'evaluateObligationTree' ||
  wordsOf(callee).some(w => w === 'before' || w === 'order' || w === 'precedes')

function creditsReadback(terms: ReadonlySet<string>, called: ReadonlySet<string>): boolean {
  const names = [...terms].map(wordsOf)
  const before = names.some(([w]) => w === 'before' || w === 'baseline' || w === 'baselines')
  const after = names.some(ws => ws[0] === 'after' || ws.includes('readback'))
  const afterReadback = names.some(ws => ws[0] === 'after' && ws.includes('readback'))
  return (
    ((before && after) || afterReadback) &&
    WRITE_READINGS.some(t => terms.has(t)) &&
    VALUE_READERS.some(t => called.has(t)) &&
    [...called].some(ordersExchanges)
  )
}

function judgeOf(mod: Module, name: string, judges: ReadonlySet<string>): KernelJudge {
  const terms = new Set<string>()
  const locals = new Set<string>()
  const called = new Set<string>()
  let round = false
  let readsAfterGone = false
  const queued = new Set([name])
  const walk = (decl: Decl): void => {
    const inits = new Map<string, ts.Expression>()
    const gone: ts.Node[] = []
    const visit = (n: ts.Node): void => {
      if (ts.isTypeNode(n)) return
      if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer)
        inits.set(n.name.text, n.initializer)
      if (ts.isStringLiteralLike(n) && n.text === 'not_found') gone.push(n)
      if (ts.isNumericLiteral(n) && GONE_STATUSES.has(Number(n.text))) gone.push(n)
      if (ts.isCallExpression(n)) {
        const callee = calleeName(n)
        if (callee !== null) called.add(callee)
        if (ts.isIdentifier(n.expression)) locals.add(n.expression.text)
        if (callee === 'outcomeIsNotFound') gone.push(n.expression)
      }
      if (ts.isObjectLiteralExpression(n)) {
        const keys = new Set(
          n.properties.map(p => (p.name && ts.isIdentifier(p.name) ? p.name.text : '')),
        )
        round ||= ROUND_ROLES.every(role => keys.has(role))
      }
      if (ts.isIdentifier(n)) {
        terms.add(n.text)
        if (mod.decls.has(n.text) && !judges.has(n.text) && !isMemberName(n)) queued.add(n.text)
      }
      ts.forEachChild(n, visit)
    }
    visit(decl)
    readsAfterGone ||= gone.some(n => {
      const reading = goneReading(n)
      return reading !== null && readsAfter(reading, inits)
    })
  }
  for (const next of queued) walk(mod.decls.get(next)!)
  const arms =
    ACCEPTANCE.some(t => terms.has(t)) &&
    (hasPair(terms, 'before', 'after') || PAIRED_READS.some(t => called.has(t)))
  const facts =
    terms.has('isReadOperation') &&
    terms.has('responseJson') &&
    hasPair(terms, 'baseline', 'readback')
  return {
    rel: mod.rel,
    name,
    calls: (module, names) =>
      [...locals].some(local => {
        const from = mod.imports.get(local)
        return from !== undefined && from.from === module && names.has(from.name)
      }),
    creditsReadback: creditsReadback(terms, called),
    creditsWindow: arms || facts || (round && called.has('evaluateObligationTree')),
    readsAfterGone,
  }
}

const kernelModules = (
  ctx: RepoInvariantContext,
  skip: ReadonlySet<string>,
): ReadonlyMap<string, Module> => {
  const modules = new Map<string, Module>()
  for (const rel of ctx.files(KERNEL))
    if (rel.endsWith('.ts') && !skip.has(rel)) modules.set(rel, moduleOf(rel, ctx.sourceFile(rel)))
  return modules
}

/** Every exported kernel function, by any name, whose own code credits a readback after a write (see the module note). */
export function readbackCredits(
  ctx: RepoInvariantContext,
  skip: ReadonlySet<string>,
): readonly KernelJudge[] {
  return [...kernelModules(ctx, skip).values()].flatMap(mod =>
    [...mod.exported]
      .filter(name => isFunction(mod.decls.get(name)))
      .map(name => judgeOf(mod, name, new Set()))
      .filter(judge => judge.creditsReadback),
  )
}

/** Every judge of the kernel (see the module note), without the files of `skip` (the shared predicates themselves). */
export function kernelJudges(
  ctx: RepoInvariantContext,
  prefixes: readonly string[],
  skip: ReadonlySet<string>,
): readonly KernelJudge[] {
  const modules = kernelModules(ctx, skip)
  const judges = new Map([...modules.keys()].map(rel => [rel, new Set<string>()] as const))
  const add = (rel: string, name: string): ts.Node | null => {
    const decl = modules.get(rel)?.decls.get(name)
    if (!isFunction(decl)) return null
    judges.get(rel)!.add(name)
    return decl!
  }
  const facade = modules.get(FACADE)
  if (facade) {
    const roots = [...facade.imports.values()]
    for (const from of facade.stars)
      for (const name of modules.get(from)?.exported ?? []) roots.push({ from, name })
    for (const { from, name } of roots) {
      const root = add(from, name)
      for (const to of root ? dispatched(root) : []) {
        const hop = modules.get(from)!.imports.get(to)
        add(hop?.from ?? from, hop?.name ?? to)
      }
    }
  }
  for (const [rel, mod] of modules)
    for (const name of mod.exported) if (prefixes.some(p => name.startsWith(p))) add(rel, name)
  return [...modules.values()].flatMap(mod => {
    const own = judges.get(mod.rel)!
    // A stage a same-file `evaluate*` runs is that judge's own code, so its caller answers for it.
    const refs = new Set<string>()
    const visit = (n: ts.Node): void => {
      if (ts.isCallExpression(n) && ts.isIdentifier(n.expression)) refs.add(n.expression.text)
      ts.forEachChild(n, visit)
    }
    for (const name of own) if (name.startsWith('evaluate')) visit(mod.decls.get(name)!)
    for (const name of refs)
      if (name.startsWith('assess') || name.startsWith('adapt')) own.delete(name)
    return [...own].map(name => judgeOf(mod, name, own))
  })
}

/**
 * The shared predicate module `rel` exports `judge`, and each of its entries exists and calls it (one judge, never two
 * copies).
 */
export function predicateMisses(
  ctx: RepoInvariantContext,
  rel: string,
  judge: string,
  entries: readonly string[],
): string[] {
  if (!ctx.exists(rel)) return [`${rel} is missing: the one ${judge} predicate`]
  const { decls, exported } = moduleOf(rel, ctx.sourceFile(rel))
  const body = (name: string): Decl | null =>
    exported.has(name) && isFunction(decls.get(name)) ? decls.get(name)! : null
  if (!body(judge)) return [`${rel} must export function ${judge}`]
  return entries.flatMap(name => {
    const entry = body(name)
    if (!entry) return [`${rel} must export function ${name}`]
    let delegates = false
    const visit = (n: ts.Node): void => {
      if (ts.isCallExpression(n) && ts.isIdentifier(n.expression) && n.expression.text === judge)
        delegates = true
      ts.forEachChild(n, visit)
    }
    visit(entry)
    return delegates ? [] : [`${rel}: ${name} must delegate to ${judge}`]
  })
}
