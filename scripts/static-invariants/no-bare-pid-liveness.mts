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
 *   - a probe wrapper is a function that hands one of its parameters to `process.kill(<param>, 0)`, or that hands it to
 *     another probe wrapper while judging nothing else (no other parameter of its own reaches its body: `ownerAlive(pid,
 *     id)` judges `id` too, so it is no bare wrapper). Wrappers are followed across files: an exported wrapper
 *     (`export function`, `export const`, `export { a as b }`, `export { a } from`) is a wrapper in every importer
 *     (named, renamed or namespace import), to a fixed point;
 *   - a violation is `process.kill(<record pid>, 0)` or a wrapper call with a record pid in the probed slot.
 * A module-private function named `spawnedChildAlive` / `spawnedChildGroupAlive` is the same-boot probe of a child
 * THIS process spawned (a live `ChildProcess` handle, never a persisted record) and is no wrapper; exporting one makes
 * it an ordinary wrapper again, so the name never carries a record pid out of its module.
 */
import ts from 'typescript-v6'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'

const SCRIPT_FILE = /\.(mjs|mts|js|ts)$/
const DECL_FILE = /\.d\.m?ts$/
/** Same-boot child probes: honoured only while module-private. */
const SPAWNED_CHILD_PROBES: ReadonlySet<string> = new Set([
  'spawnedChildAlive',
  'spawnedChildGroupAlive',
])

/** Probed parameter index per wrapper name. */
type Wrappers = Map<string, number>
/** What a file imports: local binding -> wrapper slot, namespace binding -> the module's exported wrappers. */
interface ImportedWrappers {
  readonly named: Wrappers
  readonly namespaces: Map<string, Wrappers>
}
interface FileView {
  readonly local: Wrappers
  readonly exported: Wrappers
}
type FunctionLike = ts.FunctionDeclaration | ts.FunctionExpression | ts.ArrowFunction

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

/** `rec.pid` / `rec?.pid` / `rec['pid']`, wrappers peeled; `process.pid` (the caller itself) is no record read. */
function isPidPropertyRead(n: ts.Expression): boolean {
  const named =
    (ts.isPropertyAccessExpression(n) && n.name.text === 'pid') ||
    (ts.isElementAccessExpression(n) &&
      ts.isStringLiteralLike(n.argumentExpression) &&
      n.argumentExpression.text === 'pid')
  return named && !isProcess(n.expression)
}

function bindingNames(name: ts.BindingName, out: ts.Identifier[]): void {
  if (ts.isIdentifier(name)) out.push(name)
  else for (const el of name.elements) if (!ts.isOmittedExpression(el)) bindingNames(el.name, out)
}

function declaredIn(decls: readonly ts.VariableDeclaration[], text: string): ts.Identifier | null {
  for (const d of decls) {
    const ids: ts.Identifier[] = []
    bindingNames(d.name, ids)
    const hit = ids.find(id => id.text === text)
    if (hit) return hit
  }
  return null
}

function declaredInStatements(stmts: readonly ts.Statement[], text: string): ts.Node | null {
  for (const s of stmts) {
    if (ts.isVariableStatement(s)) {
      const hit = declaredIn(s.declarationList.declarations, text)
      if (hit) return hit
    } else if ((ts.isFunctionDeclaration(s) || ts.isClassDeclaration(s)) && s.name?.text === text)
      return s.name
  }
  return null
}

/** The binding identifier `id` refers to: the nearest enclosing declaration of its name (lexical walk). */
function resolveBinding(id: ts.Identifier): ts.Node | null {
  for (let at: ts.Node | undefined = id.parent; at !== undefined; at = at.parent) {
    let hit: ts.Node | null = null
    if (ts.isFunctionLike(at)) {
      for (const p of at.parameters) {
        const ids: ts.Identifier[] = []
        bindingNames(p.name, ids)
        hit ??= ids.find(n => n.text === id.text) ?? null
      }
    } else if (
      ts.isBlock(at) ||
      ts.isSourceFile(at) ||
      ts.isModuleBlock(at) ||
      ts.isCaseClause(at)
    ) {
      hit = declaredInStatements(at.statements, id.text)
    } else if (
      (ts.isForStatement(at) || ts.isForOfStatement(at) || ts.isForInStatement(at)) &&
      at.initializer &&
      ts.isVariableDeclarationList(at.initializer)
    ) {
      hit = declaredIn(at.initializer.declarations, id.text)
    } else if (ts.isCatchClause(at) && at.variableDeclaration) {
      hit = declaredIn([at.variableDeclaration], id.text)
    }
    if (hit) return hit
  }
  return null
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

/** The probed slot of a call through a known wrapper (`alive(x)`, `ns.alive(x)`), or undefined. */
function wrapperSlot(call: ts.CallExpression, wrappers: Wrappers, imported: ImportedWrappers) {
  const callee = unwrapExpression(call.expression)
  if (ts.isIdentifier(callee)) return wrappers.get(callee.text) ?? imported.named.get(callee.text)
  if (ts.isPropertyAccessExpression(callee) && ts.isIdentifier(callee.expression))
    return imported.namespaces.get(callee.expression.text)?.get(callee.name.text)
  return undefined
}

/** Index of the parameter `fn` probes bare (directly, or through a wrapper while judging nothing else), or -1. */
function probedParamIndex(
  fn: FunctionLike,
  wrappers: Wrappers,
  imported: ImportedWrappers,
): number {
  const names = fn.parameters.map(p => (ts.isIdentifier(p.name) ? p.name.text : null))
  const used = new Set<string>()
  let direct = -1
  let derived = -1
  const paramAt = (e: ts.Expression | undefined): number => {
    const t = e === undefined ? undefined : unwrapExpression(e)
    return t !== undefined && ts.isIdentifier(t) ? names.indexOf(t.text) : -1
  }
  const visit = (n: ts.Node): void => {
    if (ts.isIdentifier(n) && names.includes(n.text)) used.add(n.text)
    if (ts.isCallExpression(n)) {
      if (isBareKillProbe(n)) direct = direct >= 0 ? direct : paramAt(n.arguments[0])
      const slot = wrapperSlot(n, wrappers, imported)
      if (slot !== undefined && derived < 0) derived = paramAt(n.arguments[slot])
    }
    ts.forEachChild(n, visit)
  }
  if (fn.body) visit(fn.body)
  if (direct >= 0) return direct
  return derived >= 0 && used.size === 1 ? derived : -1
}

const hasExportModifier = (n: ts.Node): boolean =>
  ts.canHaveModifiers(n) &&
  (ts.getModifiers(n) ?? []).some(m => m.kind === ts.SyntaxKind.ExportKeyword)

/** Wrapper functions and aliases of `sf` (to a same-file fixed point) and the names it exports them under. */
function fileWrappers(
  sf: ts.SourceFile,
  imported: ImportedWrappers,
  reexported: Wrappers,
): FileView {
  const local: Wrappers = new Map()
  const exportedLocals = new Set<string>()
  const candidates: Array<{ name: string; fn: FunctionLike | null; alias: string | null }> = []
  const visit = (n: ts.Node): void => {
    if (ts.isFunctionDeclaration(n) && n.name) {
      candidates.push({ name: n.name.text, fn: n, alias: null })
      if (hasExportModifier(n)) exportedLocals.add(n.name.text)
    } else if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer) {
      const init = unwrapExpression(n.initializer)
      const exported = hasExportModifier(n.parent.parent)
      if (exported) exportedLocals.add(n.name.text)
      if (ts.isArrowFunction(init) || ts.isFunctionExpression(init))
        candidates.push({ name: n.name.text, fn: init, alias: null })
      else if (ts.isIdentifier(init))
        candidates.push({ name: n.name.text, fn: null, alias: init.text })
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  const exportAs = new Map<string, string>()
  for (const s of sf.statements) {
    if (
      !ts.isExportDeclaration(s) ||
      s.moduleSpecifier ||
      !s.exportClause ||
      !ts.isNamedExports(s.exportClause)
    )
      continue
    for (const el of s.exportClause.elements)
      exportAs.set(el.name.text, (el.propertyName ?? el.name).text)
  }
  for (const name of exportAs.values()) exportedLocals.add(name)
  let grew = true
  while (grew) {
    grew = false
    for (const c of candidates) {
      if (local.has(c.name)) continue
      if (SPAWNED_CHILD_PROBES.has(c.name) && !exportedLocals.has(c.name)) continue
      const index =
        c.fn !== null
          ? probedParamIndex(c.fn, local, imported)
          : (local.get(c.alias!) ?? imported.named.get(c.alias!) ?? -1)
      if (index >= 0) {
        local.set(c.name, index)
        grew = true
      }
    }
  }
  const exported: Wrappers = new Map(reexported)
  const slotOf = (name: string) => local.get(name) ?? imported.named.get(name)
  for (const name of exportedLocals) {
    const slot = exportAs.has(name) ? undefined : slotOf(name)
    if (slot !== undefined) exported.set(name, slot)
  }
  for (const [as, name] of exportAs) {
    const slot = slotOf(name)
    if (slot !== undefined) exported.set(as, slot)
  }
  return { local, exported }
}

/** Import bindings of `rel` that name an exported wrapper of the module they come from. */
function importedWrappers(
  ctx: RepoInvariantContext,
  rel: string,
  exportsOf: ReadonlyMap<string, Wrappers>,
): { imported: ImportedWrappers; reexported: Wrappers } {
  const imported: ImportedWrappers = { named: new Map(), namespaces: new Map() }
  const reexported: Wrappers = new Map()
  const sf = ctx.sourceFile(rel)
  let resolvedBySpec: Map<string, string | null> | null = null
  const target = (spec: ts.Expression): Wrappers | undefined => {
    if (!ts.isStringLiteralLike(spec)) return undefined
    resolvedBySpec ??= new Map(ctx.imports(rel).map(e => [e.specifier, e.resolved]))
    const to = resolvedBySpec.get(spec.text)
    return to ? exportsOf.get(to) : undefined
  }
  for (const s of sf.statements) {
    if (ts.isImportDeclaration(s) && s.importClause && !s.importClause.isTypeOnly) {
      const bindings = s.importClause.namedBindings
      if (!bindings) continue
      const mod = target(s.moduleSpecifier)
      if (!mod) continue
      if (ts.isNamespaceImport(bindings)) imported.namespaces.set(bindings.name.text, mod)
      else
        for (const el of bindings.elements) {
          const slot = mod.get((el.propertyName ?? el.name).text)
          if (slot !== undefined && !el.isTypeOnly) imported.named.set(el.name.text, slot)
        }
    } else if (
      ts.isExportDeclaration(s) &&
      s.moduleSpecifier &&
      s.exportClause &&
      ts.isNamedExports(s.exportClause)
    ) {
      const mod = target(s.moduleSpecifier)
      if (!mod) continue
      for (const el of s.exportClause.elements) {
        const slot = mod.get((el.propertyName ?? el.name).text)
        if (slot !== undefined) reexported.set(el.name.text, slot)
      }
    }
  }
  return { imported, reexported }
}

const sameWrappers = (a: Wrappers | undefined, b: Wrappers): boolean =>
  (a?.size ?? 0) === b.size && [...b].every(([k, v]) => a?.get(k) === v)

/** `line: text [pid read]` of each bare liveness probe of a record's pid in `sf`. */
function recordPidProbes(
  sf: ts.SourceFile,
  wrappers: Wrappers,
  imported: ImportedWrappers,
): string[] {
  const probes: string[] = []
  const visit = (n: ts.Node): void => {
    if (ts.isCallExpression(n)) {
      const slot = wrapperSlot(n, wrappers, imported)
      const read =
        (isBareKillProbe(n) ? recordPidRead(n.arguments[0], sf) : null) ??
        (slot !== undefined ? recordPidRead(n.arguments[slot], sf) : null)
      if (read !== null) {
        const line = sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
        probes.push(`${line}: ${n.getText(sf)} [pid read: ${read}]`)
      }
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return probes
}

function violations(ctx: RepoInvariantContext): string[] {
  const files = ctx.files('scripts').filter(rel => SCRIPT_FILE.test(rel) && !DECL_FILE.test(rel))
  const none: ImportedWrappers = { named: new Map(), namespaces: new Map() }
  const views = new Map<string, FileView & { imported: ImportedWrappers }>()
  const exportsOf = new Map<string, Wrappers>()
  // Fixed point over the import graph: a file is re-judged once a module it imports gains an exported wrapper.
  let changed = true
  while (changed) {
    changed = false
    const names = new Set([...exportsOf.values()].flatMap(m => [...m.keys()]))
    for (const rel of files) {
      const src = ctx.read(rel)
      const importsWrapper = [...names].some(name => src.includes(name))
      if (!src.includes('process.kill(') && !importsWrapper) continue
      const { imported, reexported } = importsWrapper
        ? importedWrappers(ctx, rel, exportsOf)
        : { imported: none, reexported: new Map<string, number>() }
      const view = fileWrappers(ctx.sourceFile(rel), imported, reexported)
      views.set(rel, { ...view, imported })
      if (!sameWrappers(exportsOf.get(rel), view.exported)) {
        exportsOf.set(rel, view.exported)
        changed = true
      }
    }
  }
  const out: string[] = []
  for (const [rel, view] of views) {
    if (!ctx.read(rel).includes('pid')) continue
    for (const hit of recordPidProbes(ctx.sourceFile(rel), view.local, view.imported))
      out.push(
        `${rel}:${hit} (a persisted pid judged by a bare kill(pid, 0): record owner: bootIdentity(pid) and judge it with ownerAlive)`,
      )
  }
  return out
}

export const invariant: RepoInvariant = {
  id: 'no-bare-pid-liveness',
  description:
    'a pid read off a record is judged by its boot-safe owner identity (ownerAlive), never a bare kill(pid, 0)',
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
    },
  },
}
