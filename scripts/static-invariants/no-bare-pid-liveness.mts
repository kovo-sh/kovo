/**
 * A persisted pid is judged through its boot-safe owner identity, never a bare `kill(pid, 0)` (QA bug-hunt fdafcba4b,
 * recurring class): after a reboot or power cut the kernel recycles PIDs, so a lock / claim / ledger row whose holder
 * died keeps looking "alive" while an unrelated process carries its pid (a full sweep coalesced forever, parked
 * reservations never pruned, a dead dispatcher's park holding release slots). Records carry `owner: bootIdentity(pid)`
 * and liveness is `ownerAlive` / `sameOwner` (scripts/lib/boot-safe-lock.mts).
 *
 * Detector (parser-only, whole scripts/ tree, zero exempt files), keyed on the liveness READ, never on how the record
 * was written (a local atomic-write helper hides any write-side shape):
 *   - a record pid is a `pid` property read off a record (`rec.pid`, `meta?.pid`, `entry['pid']`; `process.pid` is the
 *     caller itself), a binding destructured off a record (`const { pid } = meta`, `({ pid: holder }) => …`,
 *     `for (const { pid } of rows)`), or a const initialised from such a read (`const pid = meta.pid`);
 *   - a probe is `process.kill(<x>, 0)` or `ownerAlive(<x>, null | undefined)` / `ownerAlive(<x>)` (no identity: it
 *     judges the PID alone, QA bug-hunt c5f18ef02). A probe wrapper is a function that probes one of its parameters,
 *     directly or through another probe wrapper, while judging nothing else (no other parameter of its own reaches its
 *     body). A two-parameter identity wrapper hands its identity parameter to the identity slot
 *     (`(pid, owner) => ownerAlive(pid, parseBootIdentity(owner))`): a probe whenever a caller leaves that slot absent
 *     or nullish (`isAlive(owner.pid)`), clean once it passes the record's identity. Wrappers are followed across files: an
 *     exported wrapper (`export function`, `export const`, `export { a as b }`, `export { a } from`) is a wrapper in
 *     every importer (named, renamed or namespace import), to a fixed point;
 *   - an injected probe is a parameter (positional, or a destructured option) whose value is a probe: its default
 *     (`isAlive = pidLive`, `{ isAlive = p => ownerAlive(p, null) }`) or what a caller hands in (`f(x, pidLive)`,
 *     `f({ isPidAlive: alive })`). A function that calls such a parameter with a record pid (`isAlive(h.pid)`), or hands
 *     it on to one that does, is a sink of that parameter, followed across files like wrappers;
 *   - a violation is a probe or wrapper call with a record pid in the probed slot (and no identity in an `ownerAlive`
 *     identity slot), or a probe reaching a sink (the injected `isAlive(h.pid, h.owner)` with `ownerAlive` is clean).
 * A legacy record that carries no owner identity at all keeps its PID probe only through a DIRECT call of
 * `legacyPidOnlyAlive` exported by scripts/lib/boot-safe-lock.mts; handed on as a value or wrapped, it is an ordinary
 * probe. A module-private function named `spawnedChildAlive` / `spawnedChildGroupAlive` is the same-boot probe of a
 * child THIS process spawned (a live `ChildProcess` handle, never a persisted record) and is no wrapper; exporting one
 * makes it an ordinary wrapper again, so the name never carries a record pid out of its module.
 */
import ts from 'typescript-v6'
import {
  type FunctionLike,
  type ParamRef,
  exportedFns,
  isFunctionLiteral,
  localExports,
  paramRef,
  resolveBinding,
} from '../lib/ts-lexical-binding.mts'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'
import type { FileScan, RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'

const SCRIPT_FILE = /\.(mjs|mts|js|ts)$/
const DECL_FILE = /\.d\.m?ts$/
/** Same-boot child probes: honoured only while module-private. */
const SPAWNED_CHILD_PROBES: ReadonlySet<string> = new Set([
  'spawnedChildAlive',
  'spawnedChildGroupAlive',
])
const BOOT_SAFE_LOCK = 'scripts/lib/boot-safe-lock.mts'
/** The one legacy owner-less PID probe, honoured only as a direct call of the boot-safe-lock export. */
const LEGACY_PID_PROBE = 'legacyPidOnlyAlive'

/** A probe's call shape: the slot it judges, and the identity slot that makes it no probe (null: always a probe). */
interface ProbeSig {
  readonly slot: number
  readonly identity: number | null
}
const KILL_PROBE: ProbeSig = { slot: 0, identity: null }
/** `ownerAlive(pid, id)`: a probe of `pid` only while `id` is absent. */
const OWNER_ALIVE: ProbeSig = { slot: 0, identity: 1 }

/** One call through a parameter-held function: what each argument is (`null` = absent / null / undefined). */
type ArgKind = 'record' | 'null' | 'other'
interface Sink {
  readonly index: number
  /** The destructured option / property of the parameter called (`{ isAlive }`, `o.isAlive`), or null. */
  readonly key: string | null
  readonly args: readonly ArgKind[]
  /** The record pid read it is called with (reported). */
  readonly read: string
}
/** What a file binds by name: probe wrappers, or sink functions. */
type Named<T> = Map<string, T>
interface Imported<T> {
  readonly named: Named<T>
  readonly namespaces: Map<string, Named<T>>
}
interface FileView {
  readonly local: Named<ProbeSig>
  readonly exported: Named<ProbeSig>
  readonly imported: Imported<ProbeSig>
  /** Local names (`x`, `ns.x`) bound to the boot-safe-lock legacy probe. */
  readonly legacy: ReadonlySet<string>
}
/** `process.kill(<x>, 0)`: the signal-0 existence probe. */
function isBareKillProbe(n: ts.CallExpression): boolean {
  const callee = unwrapExpression(n.expression)
  if (!ts.isPropertyAccessExpression(callee) || callee.name.text !== 'kill') return false
  const target = unwrapExpression(callee.expression)
  if (!ts.isIdentifier(target) || target.text !== 'process') return false
  const sig = n.arguments[1]
  return (
    n.arguments.length === 2 && sig !== undefined && ts.isNumericLiteral(sig) && sig.text === '0'
  )
}

const isProcess = (e: ts.Expression | undefined): boolean => {
  if (e === undefined) return false
  const n = unwrapExpression(e)
  return ts.isIdentifier(n) && n.text === 'process'
}

/** Absent, `null`, `undefined` or `void x`: no identity. */
function isNullish(e: ts.Expression | undefined): boolean {
  if (e === undefined) return true
  const n = unwrapExpression(e)
  return (
    n.kind === ts.SyntaxKind.NullKeyword ||
    (ts.isIdentifier(n) && n.text === 'undefined') ||
    ts.isVoidExpression(n)
  )
}

/** `rec.pid` / `rec?.pid` / `rec['pid']`, wrappers peeled; `process.pid` (the caller itself) is no record read. */
function isPidPropertyRead(n: ts.Expression): boolean {
  const named =
    (ts.isPropertyAccessExpression(n) && n.name.text === 'pid') ||
    (ts.isElementAccessExpression(n) &&
      ts.isStringLiteralLike(n.argumentExpression) &&
      n.argumentExpression.text === 'pid')
  return named && !isProcess(n.expression)
}

/** The record a destructured `pid` binding came off (`meta` in `const { pid } = meta`), or null when it is no such. */
function destructuredPidSource(binding: ts.Node, sf: ts.SourceFile): string | null {
  const el = binding.parent
  if (!el || !ts.isBindingElement(el) || !ts.isObjectBindingPattern(el.parent)) return null
  const key = el.propertyName ?? el.name
  if (!(ts.isIdentifier(key) || ts.isStringLiteralLike(key)) || key.text !== 'pid') return null
  let root: ts.Node = el.parent
  while (
    ts.isBindingElement(root.parent) ||
    ts.isObjectBindingPattern(root.parent) ||
    ts.isArrayBindingPattern(root.parent)
  )
    root = root.parent
  const holder = root.parent
  if (ts.isVariableDeclaration(holder)) {
    if (isProcess(holder.initializer)) return null
    return holder.initializer ? holder.initializer.getText(sf) : 'record'
  }
  return ts.isParameter(holder) ? 'record' : null
}

/** How `e` reads a record's pid (`meta.pid`), or null when it is no record pid read. */
function recordPidRead(e: ts.Expression | undefined, sf: ts.SourceFile): string | null {
  if (e === undefined) return null
  const n = unwrapExpression(e)
  if (isPidPropertyRead(n)) return n.getText(sf)
  if (!ts.isIdentifier(n)) return null
  const binding = resolveBinding(n)
  if (binding === null) return null
  const source = destructuredPidSource(binding, sf)
  if (source !== null) return `${source}.pid`
  const decl = binding.parent
  if (ts.isVariableDeclaration(decl) && decl.name === binding && decl.initializer) {
    const init = unwrapExpression(decl.initializer)
    return isPidPropertyRead(init) ? init.getText(sf) : null
  }
  return null
}

const argKind = (e: ts.Expression | undefined, sf: ts.SourceFile): ArgKind =>
  recordPidRead(e, sf) !== null ? 'record' : isNullish(e) ? 'null' : 'other'

/** Does a call shaped `args` through `sig` probe a record pid bare? */
const bareRecordProbe = (args: readonly ArgKind[], sig: ProbeSig): boolean =>
  args[sig.slot] === 'record' &&
  (sig.identity === null || (args[sig.identity] ?? 'null') === 'null')

/** The wrapper a call goes through by name (`alive(x)`, `ns.alive(x)`), or undefined. */
function namedSig(callee: ts.Expression, local: Named<ProbeSig>, imported: Imported<ProbeSig>) {
  const n = unwrapExpression(callee)
  if (ts.isIdentifier(n)) return local.get(n.text) ?? imported.named.get(n.text)
  if (ts.isPropertyAccessExpression(n) && ts.isIdentifier(n.expression))
    return imported.namespaces.get(n.expression.text)?.get(n.name.text)
  return undefined
}

/**
 * The probe `fn` is over its own parameters, or null: it probes parameter `slot` bare (directly, or through a wrapper
 * while judging nothing else), or hands parameter `slot` to a probe whose identity is built from parameter `identity`
 * alone (`(pid, owner) => ownerAlive(pid, parseBootIdentity(owner))`: bare whenever a caller omits `owner`).
 */
function probedParam(
  fn: FunctionLike,
  wrappers: Named<ProbeSig>,
  imported: Imported<ProbeSig>,
): ProbeSig | null {
  const names = fn.parameters.map(p => (ts.isIdentifier(p.name) ? p.name.text : null))
  const used = new Set<string>()
  let direct = -1
  let derived = null as ProbeSig | null
  const paramAt = (e: ts.Expression | undefined): number => {
    const t = e === undefined ? undefined : unwrapExpression(e)
    return t !== undefined && ts.isIdentifier(t) ? names.indexOf(t.text) : -1
  }
  /** The one own parameter an identity expression is built from (`parseBootIdentity(owner)`), or -1. */
  const identityParam = (e: ts.Expression): number => {
    const refs = new Set<number>()
    const scan = (n: ts.Node): void => {
      if (ts.isIdentifier(n) && names.includes(n.text)) refs.add(names.indexOf(n.text))
      ts.forEachChild(n, scan)
    }
    scan(e)
    return refs.size === 1 ? [...refs][0]! : -1
  }
  const visit = (n: ts.Node): void => {
    if (ts.isIdentifier(n) && names.includes(n.text)) used.add(n.text)
    if (ts.isCallExpression(n)) {
      if (isBareKillProbe(n)) direct = direct >= 0 ? direct : paramAt(n.arguments[0])
      const sig = namedSig(n.expression, wrappers, imported)
      const slot = sig === undefined ? -1 : paramAt(n.arguments[sig.slot])
      const idArg =
        sig === undefined || sig.identity === null ? undefined : n.arguments[sig.identity]
      if (sig !== undefined && derived === null && slot >= 0)
        if (sig.identity === null || isNullish(idArg)) derived = { slot, identity: null }
        else {
          const identity = identityParam(idArg!)
          if (identity >= 0 && identity !== slot) derived = { slot, identity }
        }
    }
    ts.forEachChild(n, visit)
  }
  if (fn.body) visit(fn.body)
  if (direct >= 0) return { slot: direct, identity: null }
  if (derived === null) return null
  const judged = [derived.slot, derived.identity].flatMap(i => (i === null ? [] : [names[i]]))
  return [...used].every(u => judged.includes(u)) ? derived : null
}

/** Wrapper functions and aliases of `sf` (to a same-file fixed point) and the names it exports them under. */
function fileWrappers(
  rel: string,
  sf: ts.SourceFile,
  imported: Imported<ProbeSig>,
  reexported: Named<ProbeSig>,
): { local: Named<ProbeSig>; exported: Named<ProbeSig> } {
  // boot-safe-lock's `ownerAlive` is a probe whenever its identity is absent.
  const local: Named<ProbeSig> = new Map(
    rel === BOOT_SAFE_LOCK ? [['ownerAlive', OWNER_ALIVE]] : [],
  )
  const exportAs = localExports(sf)
  const exportedLocals = new Set(exportAs.values())
  const candidates: Array<{ name: string; fn: FunctionLike | null; alias: string | null }> = []
  const visit = (n: ts.Node): void => {
    if (ts.isFunctionDeclaration(n) && n.name)
      candidates.push({ name: n.name.text, fn: n, alias: null })
    else if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer) {
      const init = unwrapExpression(n.initializer)
      if (isFunctionLiteral(init)) candidates.push({ name: n.name.text, fn: init, alias: null })
      else if (ts.isIdentifier(init))
        candidates.push({ name: n.name.text, fn: null, alias: init.text })
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  let grew = true
  while (grew) {
    grew = false
    for (const c of candidates) {
      if (local.has(c.name)) continue
      if (SPAWNED_CHILD_PROBES.has(c.name) && !exportedLocals.has(c.name)) continue
      const sig =
        c.fn !== null
          ? probedParam(c.fn, local, imported)
          : (local.get(c.alias!) ?? imported.named.get(c.alias!))
      if (sig !== undefined && sig !== null) {
        local.set(c.name, sig)
        grew = true
      }
    }
  }
  const exported: Named<ProbeSig> = new Map(reexported)
  for (const [as, name] of exportAs) {
    const sig = local.get(name) ?? imported.named.get(name)
    if (sig !== undefined) exported.set(as, sig)
  }
  return { local, exported }
}

/** One name a file binds by an import or hands on by a re-export, as written (`from` is the specifier). */
type ModuleBinding =
  | { readonly kind: 'namespace'; readonly from: string; readonly local: string }
  | {
      readonly kind: 'import' | 'reexport'
      readonly from: string
      readonly name: string
      readonly local: string
    }

const moduleBindings: FileScan<ModuleBinding[]> = (_rel, _text, sourceFile) =>
  sourceFile().statements.flatMap((s): ModuleBinding[] => {
    if (ts.isImportDeclaration(s) && s.importClause && !s.importClause.isTypeOnly) {
      const bindings = s.importClause.namedBindings
      if (!bindings || !ts.isStringLiteralLike(s.moduleSpecifier)) return []
      const from = s.moduleSpecifier.text
      if (ts.isNamespaceImport(bindings))
        return [{ kind: 'namespace', from, local: bindings.name.text }]
      return bindings.elements
        .filter(el => !el.isTypeOnly)
        .map(el => ({
          kind: 'import',
          from,
          name: (el.propertyName ?? el.name).text,
          local: el.name.text,
        }))
    }
    if (
      ts.isExportDeclaration(s) &&
      s.moduleSpecifier &&
      ts.isStringLiteralLike(s.moduleSpecifier) &&
      s.exportClause &&
      ts.isNamedExports(s.exportClause)
    ) {
      const from = s.moduleSpecifier.text
      return s.exportClause.elements.map(el => ({
        kind: 'reexport',
        from,
        name: (el.propertyName ?? el.name).text,
        local: el.name.text,
      }))
    }
    return []
  })

/** What a file takes from the modules it imports: all a scan of it reads of other files, as JSON for the scan's id. */
interface ImportFacts<T> {
  readonly named: readonly (readonly [string, T])[]
  readonly namespaces: readonly (readonly [string, readonly (readonly [string, T])[]])[]
  readonly reexported: readonly (readonly [string, T])[]
  readonly legacy: readonly string[]
}
const NO_IMPORTS: ImportFacts<never> = { named: [], namespaces: [], reexported: [], legacy: [] }
const importedOf = <T,>({ named, namespaces }: ImportFacts<T>): Imported<T> => ({
  named: new Map(named),
  namespaces: new Map(namespaces.map(([name, mod]) => [name, new Map(mod)])),
})

/** Import bindings of `rel` naming an export of the module they come from (`exportsOf`), and its re-exports. */
function importedFrom<T>(
  ctx: RepoInvariantContext,
  rel: string,
  exportsOf: ReadonlyMap<string, Named<T>>,
): ImportFacts<T> {
  const named = new Map<string, T>()
  const namespaces = new Map<string, readonly (readonly [string, T])[]>()
  const reexported = new Map<string, T>()
  const legacy = new Set<string>()
  const bindings = ctx.scan(import.meta.url, 'bindings', rel, moduleBindings)
  const resolved = new Map(
    bindings.length === 0 ? [] : ctx.imports(rel).map(e => [e.specifier, e.resolved]),
  )
  for (const b of bindings) {
    const to = resolved.get(b.from) ?? null
    if (to === null) continue
    const mod = exportsOf.get(to)
    if (b.kind === 'namespace') {
      if (mod) namespaces.set(b.local, [...mod])
      if (to === BOOT_SAFE_LOCK) legacy.add(`${b.local}.${LEGACY_PID_PROBE}`)
      continue
    }
    const v = mod?.get(b.name)
    if (b.kind === 'reexport') {
      if (v !== undefined) reexported.set(b.local, v)
      continue
    }
    if (to === BOOT_SAFE_LOCK && b.name === LEGACY_PID_PROBE) legacy.add(b.local)
    if (v !== undefined) named.set(b.local, v)
  }
  return {
    named: [...named],
    namespaces: [...namespaces],
    reexported: [...reexported],
    legacy: [...legacy],
  }
}

function sameMap<T>(a: Named<T> | undefined, b: Named<T>, eq: (x: T, y: T) => boolean): boolean {
  return (
    (a?.size ?? 0) === b.size && [...b].every(([k, v]) => a?.has(k) === true && eq(a.get(k)!, v))
  )
}
const sameSig = (x: ProbeSig, y: ProbeSig) => x.slot === y.slot && x.identity === y.identity
const sinkId = (s: Sink) => `${s.index}|${s.key ?? ''}|${s.args.join(',')}`
const sameSinks = (x: readonly Sink[], y: readonly Sink[]) =>
  x.length === y.length && x.every((s, i) => sinkId(s) === sinkId(y[i]!))

/** The probe a value expression is (a wrapper, an inline probe function, `ownerAlive`, a probe default), or null. */
function probeOf(
  e: ts.Expression | undefined,
  v: FileView,
  seen = new Set<ts.Node>(),
): ProbeSig | null {
  if (e === undefined) return null
  const n = unwrapExpression(e)
  if (seen.has(n)) return null
  seen.add(n)
  if (isFunctionLiteral(n)) return probedParam(n, v.local, v.imported)
  if (ts.isConditionalExpression(n))
    return probeOf(n.whenTrue, v, seen) ?? probeOf(n.whenFalse, v, seen)
  if (ts.isBinaryExpression(n)) {
    const op = n.operatorToken.kind
    if (op !== ts.SyntaxKind.QuestionQuestionToken && op !== ts.SyntaxKind.BarBarToken) return null
    return probeOf(n.left, v, seen) ?? probeOf(n.right, v, seen)
  }
  const named = namedSig(n, v.local, v.imported)
  if (named !== undefined || !ts.isIdentifier(n)) return named ?? null
  // A parameter / option default, or a const alias (`const isAlive = o.isAlive ?? alive`).
  const b = resolveBinding(n)
  const holder = b?.parent
  if (holder === undefined || !('name' in holder) || holder.name !== b) return null
  if (ts.isParameter(holder) || ts.isBindingElement(holder))
    return probeOf(holder.initializer, v, seen)
  if (
    ts.isVariableDeclaration(holder) &&
    holder.initializer &&
    !isFunctionLiteral(holder.initializer)
  )
    return probeOf(holder.initializer, v, seen)
  return null
}

/** The value a call hands to a sink's parameter (`f(x, alive)`, `f({ isAlive: alive })`, `f(deps)`), or undefined. */
function injectedAt(call: ts.CallExpression, s: Sink): ts.Expression | undefined {
  const arg = call.arguments[s.index]
  if (arg === undefined || s.key === null) return arg
  let obj = unwrapExpression(arg)
  if (ts.isIdentifier(obj)) {
    const holder = resolveBinding(obj)?.parent
    if (holder && ts.isVariableDeclaration(holder) && holder.initializer)
      obj = unwrapExpression(holder.initializer)
  }
  if (!ts.isObjectLiteralExpression(obj)) return undefined
  for (const p of obj.properties) {
    if (ts.isShorthandPropertyAssignment(p) && p.name.text === s.key) return p.name
    if (
      ts.isPropertyAssignment(p) &&
      (ts.isIdentifier(p.name) || ts.isStringLiteralLike(p.name)) &&
      p.name.text === s.key
    )
      return p.initializer
  }
  return undefined
}

/** Sinks of the function a call goes through: same-file (any scope) by binding, else imported by name. */
function calleeSinks(
  call: ts.CallExpression,
  byFn: ReadonlyMap<FunctionLike, readonly Sink[]>,
  imported: Imported<readonly Sink[]>,
): readonly Sink[] {
  const callee = unwrapExpression(call.expression)
  if (ts.isPropertyAccessExpression(callee) && ts.isIdentifier(callee.expression))
    return imported.namespaces.get(callee.expression.text)?.get(callee.name.text) ?? []
  if (!ts.isIdentifier(callee)) return []
  const holder = resolveBinding(callee)?.parent
  if (holder === undefined) return imported.named.get(callee.text) ?? []
  if (ts.isFunctionDeclaration(holder)) return byFn.get(holder) ?? []
  if (ts.isVariableDeclaration(holder) && holder.initializer) {
    const init = unwrapExpression(holder.initializer)
    return isFunctionLiteral(init) ? (byFn.get(init) ?? []) : []
  }
  return []
}

/** Every function of `sf` that calls a parameter with a record pid, or hands one on to a sink (same-file fixed point). */
function fileSinks(
  sf: ts.SourceFile,
  imported: Imported<readonly Sink[]>,
): Map<FunctionLike, Sink[]> {
  const byFn = new Map<FunctionLike, Sink[]>()
  let grew = true
  const add = (ref: ParamRef | null, s: Omit<Sink, 'index' | 'key'>): void => {
    if (ref === null) return
    const sink: Sink = { ...s, index: ref.index, key: ref.key }
    const list = byFn.get(ref.fn) ?? []
    if (list.some(x => sinkId(x) === sinkId(sink))) return
    byFn.set(ref.fn, [...list, sink])
    grew = true
  }
  const visit = (n: ts.Node): void => {
    if (ts.isCallExpression(n)) {
      const args = n.arguments.map(a => argKind(a, sf))
      const at = args.indexOf('record')
      if (at >= 0) add(paramRef(n.expression), { args, read: recordPidRead(n.arguments[at], sf)! })
      for (const s of calleeSinks(n, byFn, imported)) {
        const value = injectedAt(n, s)
        if (value !== undefined) add(paramRef(value), s)
        else if (s.key !== null && n.arguments[s.index] !== undefined) {
          // The whole options object is a parameter: its option is that parameter's option.
          const whole = paramRef(n.arguments[s.index]!)
          if (whole !== null && whole.key === null) add({ ...whole, key: s.key }, s)
        }
      }
    }
    ts.forEachChild(n, visit)
  }
  while (grew) {
    grew = false
    visit(sf)
  }
  return byFn
}

/** Fixed point over the import graph: a file is re-judged once a module it imports gains an export of interest. */
function crossFile<T>(
  files: readonly string[],
  relevant: (src: string, names: ReadonlySet<string>) => boolean,
  ctx: RepoInvariantContext,
  judge: (rel: string, from: ImportFacts<T>) => Named<T>,
  same: (a: Named<T> | undefined, b: Named<T>) => boolean,
): Map<string, Named<T>> {
  const exportsOf = new Map<string, Named<T>>()
  let changed = true
  while (changed) {
    changed = false
    const names = new Set([...exportsOf.values()].flatMap(m => [...m.keys()]))
    for (const rel of files) {
      if (!relevant(ctx.read(rel), names)) continue
      const exported = judge(rel, importedFrom(ctx, rel, exportsOf))
      if (!same(exportsOf.get(rel), exported)) {
        exportsOf.set(rel, exported)
        changed = true
      }
    }
  }
  return exportsOf
}

const mentions = (src: string, names: ReadonlySet<string>) => [...names].some(n => src.includes(n))

/** The functions `rel` exports that are sinks, by exported name. */
function exportedSinks(
  sf: ts.SourceFile,
  from: ImportFacts<readonly Sink[]>,
): [string, readonly Sink[]][] {
  const byFn = fileSinks(sf, importedOf(from))
  const exported: Named<readonly Sink[]> = new Map(from.reexported)
  for (const [as, fn] of exportedFns(sf)) {
    const list = byFn.get(fn)
    if (list) exported.set(as, list)
  }
  return [...exported]
}

/** The violations of one file; `probes` / `sinks` are what it imports (`null`: it can hold none of that kind). */
function judgeFile(
  rel: string,
  sf: ts.SourceFile,
  probes: ImportFacts<ProbeSig> | null,
  sinks: ImportFacts<readonly Sink[]> | null,
): string[] {
  const out: string[] = []
  const imported = importedOf(probes ?? NO_IMPORTS)
  const view: FileView = {
    ...(probes === null
      ? { local: new Map(), exported: new Map() }
      : fileWrappers(rel, sf, imported, new Map(probes.reexported))),
    imported,
    legacy: new Set(probes?.legacy),
  }
  const sinkImports = importedOf(sinks ?? NO_IMPORTS)
  const own = sinks === null ? null : { byFn: fileSinks(sf, sinkImports), imported: sinkImports }
  const at = (n: ts.Node, what: string) => {
    const line = sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
    out.push(`${rel}:${line}: ${n.getText(sf)} ${what}`)
  }
  const visit = (n: ts.Node): void => {
    if (ts.isCallExpression(n)) {
      const sig = isBareKillProbe(n) ? KILL_PROBE : probeOf(n.expression, view)
      const args = n.arguments.map(a => argKind(a, sf))
      if (sig !== null && bareRecordProbe(args, sig) && !view.legacy.has(n.expression.getText(sf)))
        at(
          n,
          `[pid read: ${recordPidRead(n.arguments[sig.slot], sf)}] (a persisted pid judged by a bare PID probe: record owner: bootIdentity(pid) and judge it with ownerAlive(pid, owner))`,
        )
      for (const s of own ? calleeSinks(n, own.byFn, own.imported) : []) {
        const value = injectedAt(n, s)
        const injected = probeOf(value, view)
        if (injected !== null && bareRecordProbe(s.args, injected))
          at(
            n,
            `[injected probe: ${value!.getText(sf)} -> pid read: ${s.read}] (a PID-only probe handed in where a record pid is judged: inject ownerAlive and pass the record's owner identity)`,
          )
      }
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

function violations(ctx: RepoInvariantContext): string[] {
  const files = ctx.files('scripts').filter(rel => SCRIPT_FILE.test(rel) && !DECL_FILE.test(rel))
  const probes = new Map<string, ImportFacts<ProbeSig>>()
  crossFile<ProbeSig>(
    files,
    (src, names) => src.includes('process.kill(') || mentions(src, names),
    ctx,
    (rel, from) => {
      probes.set(rel, from)
      const id = `wrappers:${JSON.stringify(from)}`
      return new Map(
        ctx.scan(import.meta.url, id, rel, (_rel, _text, sf) => [
          ...fileWrappers(rel, sf(), importedOf(from), new Map(from.reexported)).exported,
        ]),
      )
    },
    (a, b) => sameMap(a, b, sameSig),
  )
  const sinks = new Map<string, ImportFacts<readonly Sink[]>>()
  crossFile<readonly Sink[]>(
    files,
    (src, names) => src.includes('pid') || mentions(src, names),
    ctx,
    (rel, from) => {
      sinks.set(rel, from)
      const id = `sinks:${JSON.stringify(from)}`
      return new Map(
        ctx.scan(import.meta.url, id, rel, (_rel, _text, sf) => exportedSinks(sf(), from)),
      )
    },
    (a, b) => sameMap(a, b, sameSinks),
  )
  return [...new Set([...probes.keys(), ...sinks.keys()])].flatMap(rel => {
    const from = [probes.get(rel) ?? null, sinks.get(rel) ?? null] as const
    return ctx.scan(import.meta.url, `judge:${JSON.stringify(from)}`, rel, (_rel, _text, sf) =>
      judgeFile(rel, sf(), ...from),
    )
  })
}

export const invariant: RepoInvariant = {
  id: 'no-bare-pid-liveness',
  description:
    'a pid read off a record is judged by its boot-safe owner identity (ownerAlive), never a bare PID probe',
  check: violations,
  fixtures: {
    clean: {
      'scripts/lib/holder.mts': `import { writeFileSync } from 'node:fs'
import { bootIdentity, ownerAlive, parseBootIdentity } from './boot-safe-lock.mts'
export function claim(file) {
  writeFileSync(file, JSON.stringify({ pid: process.pid, owner: bootIdentity(process.pid) }))
}
export function holderAlive(rec) {
  const { pid, owner } = rec
  return ownerAlive(rec.pid, parseBootIdentity(rec.owner)) && ownerAlive(pid, parseBootIdentity(owner))
}
`,
      'scripts/lib/signal.mts': `export function stop(pid) {
  process.kill(pid, 'SIGTERM')
}
export function probe(pid) {
  try {
    process.kill(pid, 0)
    return true
  } catch {
    return false
  }
}
export function selfAlive() {
  const { pid } = process
  return probe(process.pid) && probe(pid)
}
export function childAlive(pid) {
  return probe(pid)
}
`,
      'scripts/lib/runner.mts': `import { spawn } from 'node:child_process'
import { probe } from './signal.mts'
const spawnedChildAlive = pid => {
  try {
    process.kill(pid, 0)
    return true
  } catch {
    return false
  }
}
export function run(cmd) {
  const child = spawn(cmd)
  return spawnedChildAlive(child.pid) && probe(process.pid)
}
`,
      'scripts/lib/boot-safe-lock.mts': `function signalable(pid) {
  try {
    process.kill(pid, 0)
    return true
  } catch {
    return false
  }
}
export function sameOwner(pid, id) {
  return id === null || id.pid === pid
}
export function parseBootIdentity(v) {
  return v ?? null
}
export function bootIdentity(pid) {
  return { pid }
}
export function ownerAlive(pid, id) {
  return signalable(pid) && sameOwner(pid, id)
}
export function legacyPidOnlyAlive(pid) {
  return ownerAlive(pid, null)
}
`,
      'scripts/lib/pid-holder.mts': `import { readFileSync } from 'node:fs'
import { legacyPidOnlyAlive, ownerAlive, parseBootIdentity } from './boot-safe-lock.mts'
const holderLive = (h, isAlive) => isAlive(h.pid, parseBootIdentity(h.owner))
export function readHolder(file, { isAlive = ownerAlive } = {}) {
  const h = JSON.parse(readFileSync(file, 'utf8'))
  return h.owner === undefined ? legacyPidOnlyAlive(h.pid) : holderLive(h, isAlive)
}
export const holderAlive = file => readHolder(file, { isAlive: ownerAlive })
`,
      'scripts/lib/queue-owner.mts': `import { readFileSync } from 'node:fs'
import { ownerAlive, parseBootIdentity } from './boot-safe-lock.mts'
const ownerLive = (pid, owner) => ownerAlive(pid, parseBootIdentity(owner))
export function holdsToken(file, nonce, { isAlive = ownerLive } = {}) {
  const owner = JSON.parse(readFileSync(file, 'utf8'))
  return owner.nonce === nonce && isAlive(owner.pid, owner.owner) && ownerLive(owner.pid, owner)
}
`,
    },
    violating: {
      'scripts/lib/run-meta.mts': `import { readFileSync, renameSync, writeFileSync } from 'node:fs'
function writeJsonAtomic(path, value) {
  writeFileSync(path + '.tmp', JSON.stringify(value))
  renameSync(path + '.tmp', path)
}
export function open(file) {
  writeJsonAtomic(file, { version: 1, pid: process.pid })
}
const pidAlive = pid => {
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    return err.code === 'EPERM'
  }
}
export function runLive(file) {
  const meta = JSON.parse(readFileSync(file, 'utf8'))
  return pidAlive(meta.pid)
}
`,
      'scripts/lib/holder.mts': `import { writeFileSync } from 'node:fs'
export function claim(file) {
  writeFileSync(file, JSON.stringify({ pid: process.pid }))
}
export function holderAlive(rec) {
  try {
    process.kill(rec.pid, 0)
    return true
  } catch (err) {
    return err.code === 'EPERM'
  }
}
`,
      'scripts/lib/lease-reader.mts': `import { readFileSync } from 'node:fs'
import { childAlive as alive } from './signal.mts'
export function leaseLive(file) {
  const lease = JSON.parse(readFileSync(file, 'utf8'))
  return alive(lease.pid)
}
`,
      'scripts/lib/claim-reader.mts': `import { readFileSync } from 'node:fs'
export function claimLive(file) {
  const meta = JSON.parse(readFileSync(file, 'utf8'))
  const { pid } = meta
  try {
    process.kill(pid, 0)
    return true
  } catch {
    return false
  }
}
`,
      'scripts/lib/child-export.mts': `import { readFileSync } from 'node:fs'
export const spawnedChildAlive = pid => {
  try {
    process.kill(pid, 0)
    return true
  } catch {
    return false
  }
}
export function holderLive(file) {
  return spawnedChildAlive(JSON.parse(readFileSync(file, 'utf8')).pid)
}
`,
      'scripts/lib/null-owner.mts': `import { readFileSync } from 'node:fs'
import { ownerAlive } from './boot-safe-lock.mts'
export function runLive(file) {
  const meta = JSON.parse(readFileSync(file, 'utf8'))
  return ownerAlive(meta.pid, null)
}
`,
      'scripts/lib/null-owner-default.mts': `import { readFileSync } from 'node:fs'
import { ownerAlive, sameOwner } from './boot-safe-lock.mts'
const pidLive = pid => ownerAlive(pid)
const claimLive = (h, isAlive) => isAlive(h.pid) && sameOwner(h.pid, h.owner)
export function readClaim(file, isAlive = pidLive) {
  return claimLive(JSON.parse(readFileSync(file, 'utf8')), isAlive)
}
`,
      'scripts/lib/injected-option.mts': `import { ownerAlive } from './boot-safe-lock.mts'
import { readHolder } from './pid-holder.mts'
export const holderLive = file => readHolder(file, { isAlive: pid => ownerAlive(pid, undefined) })
`,
      'scripts/lib/identity-wrapper.mts': `import { readFileSync } from 'node:fs'
import { ownerAlive, parseBootIdentity } from './boot-safe-lock.mts'
const ownerLive = (pid, owner) => ownerAlive(pid, parseBootIdentity(owner))
export function holdsToken(file, nonce, { isAlive = ownerLive } = {}) {
  const owner = JSON.parse(readFileSync(file, 'utf8'))
  return owner.nonce === nonce && isAlive(owner.pid)
}
`,
      'scripts/lib/identity-wrapper-null.mts': `import { readFileSync } from 'node:fs'
import { ownerAlive, parseBootIdentity } from './boot-safe-lock.mts'
const ownerLive = (pid, owner) => ownerAlive(pid, parseBootIdentity(owner))
export const holderLive = file => ownerLive(JSON.parse(readFileSync(file, 'utf8')).pid, null)
`,
      'scripts/lib/legacy-injected.mts': `import { legacyPidOnlyAlive } from './boot-safe-lock.mts'
import { readHolder } from './pid-holder.mts'
export const holderLive = file => readHolder(file, { isAlive: legacyPidOnlyAlive })
`,
    },
  },
}
