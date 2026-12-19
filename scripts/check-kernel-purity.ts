#!/usr/bin/env node
/**
 * Confirmation-Kernel Purity Ratchet (W0-B; locked decisions D1=A, D6=B).
 *
 * Reads `scripts/kernel-manifest.json` fail-closed (single membership source) and scans every
 * kernel file with the TypeScript compiler API for purity violations in distinct categories:
 *
 *   - `disallowed-node-import`      value import/re-export/dynamic import/require of a Node
 *                                   built-in other than `node:crypto` (type-only imports ignored);
 *   - `external-value-import`       value import of a module outside the kernel manifest that is not
 *                                   `zod` / `node:crypto` (I/O layer: store, schema, broker, ...);
 *   - `module-level-mutable-state`  module-level `let`/`var`, module-level mutable collections
 *                                   (`new Map/Set/WeakMap/WeakSet` not typed `Readonly*` or frozen, or any
 *                                   module-level array/object/collection mutated anywhere in the file),
 *                                   and module-init side-effect statements;
 *   - `nondeterministic-call`       `Date.now`, zero-arg `new Date()` / `Date()`, `Math.random`,
 *                                   `performance.now`, `process.env`;
 *   - `async-in-verdict-core`       async / Promise-returning functions in verdict-core files (D6=B:
 *                                   must reach zero — verdicts are pure functions of observations);
 *   - `async-in-runner`             the same, tracked separately for ObservationPort-eligible
 *                                   prove/replay/verify runner files (`KERNEL_RUNNER_FILES`).
 *
 * Zero tolerance: every manifest file must have zero violations in every category (the former
 * per-file baseline ratchet was all-zero and has been retired, so there is no waiver file).
 * Conserved live-shim import mass: a validated `liveShimUntil` split's pure re-export `from` shim (e.g. a monolith the
 * kernel manifest drops once split) stays a kernel import target iff EVERY one of its split targets AND every specifier the
 * shim actually re-exports on disk is a manifest file; a shim forwarding to any non-kernel module (an extra non-ledger
 * specifier, a package, a node built-in), or a split that does not validate, is still an external import.
 *
 * Usage:
 *   node scripts/check-kernel-purity.ts [--strict | --strict-verdict-core] [--json] [--root <dir>] [--manifest <path>]
 *     (`--strict` / `--strict-verdict-core` are kept as equivalent labels for the gate `--require` strings)
 */
import { builtinModules } from 'node:module'
import { existsSync, readFileSync } from 'node:fs'
import { join, posix, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript-v6'
import { unwrapExpression } from './lib/ts-unwrap-expression.mts'
import { KernelManifestError, loadKernelManifestStrict } from './gen-kernel-manifest.ts'
import { inspectReexportShim, liveShimSplits, loadLiveShimPooling, loadRepoMoveLedger } from './lib/path-aliases.ts'

export const PURITY_CATEGORIES = [
  'disallowed-node-import',
  'external-value-import',
  'module-level-mutable-state',
  'nondeterministic-call',
  'async-in-verdict-core',
  'async-in-runner',
] as const

export type PurityCategory = (typeof PURITY_CATEGORIES)[number]
export type KernelFileRole = 'verdict-core' | 'runner'

/**
 * D6=B: ObservationPort-eligible runner files. They own async prove/replay/verify orchestration
 * (HTTP replays, RPC transport, child-process re-runs, OOB waits) and will consume an
 * `ObservationPort` in Wave 4. EVERY other manifest file — including any newly added one — is
 * classified `verdict-core` and must reach zero async.
 */
export const KERNEL_RUNNER_FILES: ReadonlySet<string> = new Set([
  // Cut C2: all async runners (the since-deleted `verify-fix-predicate.ts` / `verify-prove-handlers.ts`, plus W4-A3 runners)
  // have been ejected from the confirmation kernel. Every manifest file is pure synchronous `verdict-core`.
])

export const ALLOWED_VALUE_PACKAGES: ReadonlySet<string> = new Set(['zod', 'node:crypto', 'crypto'])
/** Browser-safe pure shared data modules (`layer: shared`, zero Node/I/O/mutable state) permitted in kernel value imports. */
export const ALLOWED_PURE_SHARED_MODULES: ReadonlySet<string> = new Set(['src/vuln-taxonomy.ts'])

export interface PurityViolation {
  file: string
  category: PurityCategory
  line: number
  detail: string
}

export type PurityCounts = Record<string, Partial<Record<PurityCategory, number>>>

/** Echoed label only: both modes are the same zero-tolerance check. */
export type PurityMode = 'strict' | 'strict-verdict-core'

export interface PurityReport {
  ok: boolean
  mode: PurityMode
  manifestPath: string
  kernelFileCount: number
  roles: Record<string, KernelFileRole>
  violations: PurityViolation[]
  counts: PurityCounts
  totals: Record<PurityCategory, number>
  total: number
  /** Every nonzero file/category count (the implicit allowance is zero). */
  regressions: Array<{ file: string; category: PurityCategory; current: number }>
  error: string | null
}

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const NODE_BUILTINS: ReadonlySet<string> = new Set(builtinModules.flatMap(m => [m, `node:${m}`]))
const MUTATING_METHODS: ReadonlySet<string> = new Set([
  'push', 'pop', 'shift', 'unshift', 'splice', 'sort', 'reverse', 'fill', 'copyWithin',
  'set', 'delete', 'clear', 'add',
])
const MUTABLE_COLLECTION_CTORS: ReadonlySet<string> = new Set(['Map', 'Set', 'WeakMap', 'WeakSet', 'Array'])
const READONLY_TYPE_RE = /^(?:Readonly(?:Map|Set|Array)?|ReadonlyArray)$/

export function classifyKernelFile(rel: string): KernelFileRole {
  return KERNEL_RUNNER_FILES.has(rel) ? 'runner' : 'verdict-core'
}

function emptyTotals(): Record<PurityCategory, number> {
  return Object.fromEntries(PURITY_CATEGORIES.map(c => [c, 0])) as Record<PurityCategory, number>
}

function isNodeBuiltin(spec: string): boolean {
  return spec.startsWith('node:') || NODE_BUILTINS.has(spec) || NODE_BUILTINS.has(spec.split('/')[0] ?? '')
}

function importCandidates(fromFile: string, spec: string): string[] {
  const target = posix.normalize(posix.join(posix.dirname(fromFile), spec))
  const stem = target.replace(/\.(?:ts|tsx|js|mjs|cjs|mts|cts)$/, '')
  return [`${stem}.ts`, `${stem}.tsx`, `${stem}/index.ts`, target]
}

function resolveKernelImport(fromFile: string, spec: string, kernelFiles: ReadonlySet<string>): boolean {
  return importCandidates(fromFile, spec).some(c => kernelFiles.has(c) || ALLOWED_PURE_SHARED_MODULES.has(c))
}

function hasModifier(node: ts.Node, kind: ts.SyntaxKind): boolean {
  const mods = ts.canHaveModifiers(node) ? ts.getModifiers(node) : undefined
  return mods?.some(m => m.kind === kind) ?? false
}

function typeMentionsPromise(type: ts.TypeNode | undefined): boolean {
  if (!type) return false
  let hit = false
  const visit = (n: ts.Node): void => {
    if (hit) return
    if (ts.isTypeReferenceNode(n)) {
      const name = ts.isIdentifier(n.typeName) ? n.typeName.text : n.typeName.right.text
      if (name === 'Promise' || name === 'PromiseLike') { hit = true; return }
    }
    ts.forEachChild(n, visit)
  }
  visit(type)
  return hit
}

function isReadonlyTyped(decl: ts.VariableDeclaration): boolean {
  const t = decl.type
  if (!t) return false
  if (ts.isTypeOperatorNode(t) && t.operator === ts.SyntaxKind.ReadonlyKeyword) return true
  if (ts.isTypeReferenceNode(t)) {
    const name = ts.isIdentifier(t.typeName) ? t.typeName.text : t.typeName.right.text
    return READONLY_TYPE_RE.test(name)
  }
  return false
}

function isFrozenCall(expr: ts.Expression): boolean {
  const e = unwrapExpression(expr)
  return ts.isCallExpression(e) && ts.isPropertyAccessExpression(e.expression) && ts.isIdentifier(e.expression.expression) &&
    e.expression.expression.text === 'Object' && e.expression.name.text === 'freeze'
}

function collectionKind(expr: ts.Expression | undefined): 'new-collection' | 'literal' | null {
  if (!expr) return null
  const e = unwrapExpression(expr)
  if (ts.isNewExpression(e) && ts.isIdentifier(e.expression) && MUTABLE_COLLECTION_CTORS.has(e.expression.text)) return 'new-collection'
  if (ts.isArrayLiteralExpression(e) || ts.isObjectLiteralExpression(e)) return 'literal'
  return null
}

function bindingNameList(name: ts.BindingName, out: Set<string>): void {
  if (ts.isIdentifier(name)) { out.add(name.text); return }
  for (const el of name.elements) if (ts.isBindingElement(el)) bindingNameList(el.name, out)
}

/** Names declared by an inner (non-module) scope node: params, block-scoped locals, loop/catch vars. */
function innerScopeNames(scope: ts.Node): Set<string> {
  const out = new Set<string>()
  if (ts.isFunctionLike(scope)) {
    for (const prm of scope.parameters) bindingNameList(prm.name, out)
    if (ts.isFunctionExpression(scope) && scope.name) out.add(scope.name.text)
  } else if (ts.isBlock(scope) || ts.isCaseClause(scope) || ts.isDefaultClause(scope) || ts.isModuleBlock(scope)) {
    for (const st of scope.statements) {
      if (ts.isVariableStatement(st)) for (const d of st.declarationList.declarations) bindingNameList(d.name, out)
      else if ((ts.isFunctionDeclaration(st) || ts.isClassDeclaration(st)) && st.name) out.add(st.name.text)
    }
  } else if ((ts.isForStatement(scope) || ts.isForInStatement(scope) || ts.isForOfStatement(scope)) && scope.initializer && ts.isVariableDeclarationList(scope.initializer)) {
    for (const d of scope.initializer.declarations) bindingNameList(d.name, out)
  } else if (ts.isCatchClause(scope) && scope.variableDeclaration) {
    bindingNameList(scope.variableDeclaration.name, out)
  }
  return out
}

const OBJECT_MUTATORS: ReadonlySet<string> = new Set(['assign', 'defineProperty', 'defineProperties', 'setPrototypeOf'])
const REFLECT_MUTATORS: ReadonlySet<string> = new Set(['set', 'deleteProperty', 'defineProperty', 'setPrototypeOf'])
const PROMISE_STATIC_METHODS: ReadonlySet<string> = new Set(['resolve', 'reject', 'all', 'race', 'allSettled', 'any', 'withResolvers'])

function getRootObjectName(expr: ts.Expression): string | null {
  const e = unwrapExpression(expr)
  if (ts.isIdentifier(e)) return e.text
  if (ts.isPropertyAccessExpression(e) && ts.isIdentifier(e.expression) && e.expression.text === 'globalThis') {
    return e.name.text
  }
  return null
}

function getMemberName(node: ts.PropertyAccessExpression | ts.ElementAccessExpression): string | null {
  if (ts.isPropertyAccessExpression(node)) return node.name.text
  const arg = unwrapExpression(node.argumentExpression)
  if (ts.isStringLiteral(arg) || ts.isNoSubstitutionTemplateLiteral(arg)) return arg.text
  return null
}

function hasNestedMutableCollection(expr: ts.Expression): boolean {
  let found = false
  const walk = (n: ts.Node): void => {
    if (found) return
    if (ts.isFunctionLike(n) || ts.isClassLike(n)) return
    if (ts.isExpression(n) && collectionKind(n) === 'new-collection' && !isFrozenCall(n)) {
      found = true
      return
    }
    ts.forEachChild(n, walk)
  }
  walk(expr)
  return found
}

function getParseDiagnostics(sf: ts.SourceFile): readonly ts.Diagnostic[] {
  return (sf as ts.SourceFile & { parseDiagnostics?: readonly ts.Diagnostic[] }).parseDiagnostics ?? []
}

/**
 * Module-scope identifiers mutated anywhere in the file (`x.push(..)`, `x.set(..)`, `x[k] = v`,
 * `x.p += 1`, `delete x.p`, `x.p++`, `Object.assign(x, ...)`, `Reflect.set(x, ...)`), ignoring
 * mutations of inner-scope locals that shadow them.
 */
function collectMutatedModuleIdentifiers(sf: ts.SourceFile): Set<string> {
  const out = new Set<string>()
  const scopeNames = new WeakMap<ts.Node, Set<string>>()
  const isShadowed = (id: ts.Identifier): boolean => {
    for (let cur: ts.Node | undefined = id.parent; cur && !ts.isSourceFile(cur); cur = cur.parent) {
      let names = scopeNames.get(cur)
      if (!names) { names = innerScopeNames(cur); scopeNames.set(cur, names) }
      if (names.has(id.text)) return true
    }
    return false
  }
  const record = (expr: ts.Expression): void => {
    let cur = unwrapExpression(expr)
    while (ts.isPropertyAccessExpression(cur) || ts.isElementAccessExpression(cur)) cur = unwrapExpression(cur.expression)
    if (ts.isIdentifier(cur) && !isShadowed(cur)) out.add(cur.text)
  }
  const visit = (n: ts.Node): void => {
    if (ts.isCallExpression(n)) {
      if (ts.isPropertyAccessExpression(n.expression) && MUTATING_METHODS.has(n.expression.name.text)) {
        record(n.expression.expression)
      }
      if ((ts.isPropertyAccessExpression(n.expression) || ts.isElementAccessExpression(n.expression)) && n.arguments.length >= 1) {
        const root = getRootObjectName(n.expression.expression)
        const prop = getMemberName(n.expression)
        const firstArg = n.arguments[0]!
        if (
          !ts.isSpreadElement(firstArg) &&
          ((root === 'Object' && prop !== null && OBJECT_MUTATORS.has(prop)) ||
            (root === 'Reflect' && prop !== null && REFLECT_MUTATORS.has(prop)))
        ) {
          record(firstArg)
        }
      }
    } else if (ts.isBinaryExpression(n) && n.operatorToken.kind >= ts.SyntaxKind.FirstAssignment && n.operatorToken.kind <= ts.SyntaxKind.LastAssignment) {
      const left = unwrapExpression(n.left)
      if (ts.isPropertyAccessExpression(left) || ts.isElementAccessExpression(left)) record(left)
    } else if (ts.isDeleteExpression(n)) {
      record(n.expression)
    } else if ((ts.isPrefixUnaryExpression(n) || ts.isPostfixUnaryExpression(n)) &&
      (n.operator === ts.SyntaxKind.PlusPlusToken || n.operator === ts.SyntaxKind.MinusMinusToken)) {
      const target = unwrapExpression(n.operand)
      if (ts.isPropertyAccessExpression(target) || ts.isElementAccessExpression(target)) record(target)
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

function isDirective(stmt: ts.Statement): boolean {
  return ts.isExpressionStatement(stmt) && ts.isStringLiteral(stmt.expression)
}

/** Scan one kernel file's source for purity violations (AST-based). */
export function scanKernelFilePurity(
  rel: string,
  source: string,
  kernelFiles: ReadonlySet<string>,
  role: KernelFileRole = classifyKernelFile(rel),
): PurityViolation[] {
  const sf = ts.createSourceFile(rel, source, ts.ScriptTarget.Latest, true, rel.endsWith('.tsx') ? ts.ScriptKind.TSX : ts.ScriptKind.TS)
  const out: PurityViolation[] = []
  const lineOf = (n: ts.Node): number => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
  const add = (category: PurityCategory, node: ts.Node, detail: string): void => {
    out.push({ file: rel, category, line: lineOf(node), detail })
  }
  const checkModule = (spec: string, node: ts.Node, how: string): void => {
    if (ALLOWED_VALUE_PACKAGES.has(spec)) return
    if (isNodeBuiltin(spec)) {
      add('disallowed-node-import', node, `${how} of Node built-in "${spec}" (only node:crypto is allowed in the kernel)`)
      return
    }
    if (spec.startsWith('.') && resolveKernelImport(rel, spec, kernelFiles)) return
    add('external-value-import', node, `${how} of non-kernel module "${spec}"`)
  }

  // Imports / re-exports (value only).
  for (const stmt of sf.statements) {
    if (ts.isImportDeclaration(stmt) && ts.isStringLiteral(stmt.moduleSpecifier)) {
      const clause = stmt.importClause
      if (clause?.isTypeOnly) continue
      if (clause) {
        const named = clause.namedBindings
        const hasValue = Boolean(clause.name) ||
          (named !== undefined && (ts.isNamespaceImport(named) || named.elements.some(el => !el.isTypeOnly)))
        if (!hasValue) continue
      }
      checkModule(stmt.moduleSpecifier.text, stmt, clause ? 'value import' : 'side-effect import')
    } else if (ts.isExportDeclaration(stmt) && stmt.moduleSpecifier && ts.isStringLiteral(stmt.moduleSpecifier) && !stmt.isTypeOnly) {
      const clause = stmt.exportClause
      if (clause && ts.isNamedExports(clause) && clause.elements.every(el => el.isTypeOnly)) continue
      checkModule(stmt.moduleSpecifier.text, stmt, 'value re-export')
    } else if (ts.isImportEqualsDeclaration(stmt) && !stmt.isTypeOnly && ts.isExternalModuleReference(stmt.moduleReference) &&
      ts.isStringLiteral(stmt.moduleReference.expression)) {
      checkModule(stmt.moduleReference.expression.text, stmt, 'import-equals require')
    }
  }

  // Module-level mutable state + module-init side effects.
  const mutated = collectMutatedModuleIdentifiers(sf)
  for (const stmt of sf.statements) {
    if (ts.isVariableStatement(stmt)) {
      const isConst = (stmt.declarationList.flags & ts.NodeFlags.Const) !== 0
      for (const decl of stmt.declarationList.declarations) {
        const name = ts.isIdentifier(decl.name) ? decl.name.text : decl.name.getText(sf)
        if (!isConst) {
          add('module-level-mutable-state', decl, `module-level ${stmt.declarationList.flags & ts.NodeFlags.Let ? 'let' : 'var'} "${name}"`)
          continue
        }
        if (!ts.isIdentifier(decl.name)) {
          const boundNames = new Set<string>()
          bindingNameList(decl.name, boundNames)
          const mutatedBound = [...boundNames].find(n => mutated.has(n))
          if (mutatedBound) {
            add('module-level-mutable-state', decl, `destructured module-level binding "${mutatedBound}" is mutated`)
          } else if (decl.initializer && hasNestedMutableCollection(decl.initializer)) {
            add('module-level-mutable-state', decl, `destructured module-level mutable collection "${name}"`)
          }
          continue
        }
        const kind = collectionKind(decl.initializer)
        if (mutated.has(name)) {
          add('module-level-mutable-state', decl, `module-level binding "${name}" is mutated (${kind ?? 'value'})`)
        } else if (kind === 'new-collection' && !isReadonlyTyped(decl) && !(decl.initializer && isFrozenCall(decl.initializer))) {
          add('module-level-mutable-state', decl, `module-level mutable collection "${name}" (type it Readonly* or freeze it, or move it into run-scoped state)`)
        }
      }
    } else if (
      ts.isExpressionStatement(stmt) && !isDirective(stmt) ||
      ts.isIfStatement(stmt) || ts.isForStatement(stmt) || ts.isForInStatement(stmt) || ts.isForOfStatement(stmt) ||
      ts.isWhileStatement(stmt) || ts.isDoStatement(stmt) || ts.isTryStatement(stmt) || ts.isSwitchStatement(stmt) ||
      ts.isBlock(stmt) || ts.isLabeledStatement(stmt) || ts.isThrowStatement(stmt)
    ) {
      add('module-level-mutable-state', stmt, `module-init side effect (${ts.SyntaxKind[stmt.kind]})`)
    } else if (ts.isClassDeclaration(stmt)) {
      for (const member of stmt.members) {
        if (ts.isPropertyDeclaration(member) && hasModifier(member, ts.SyntaxKind.StaticKeyword)) {
          if (!hasModifier(member, ts.SyntaxKind.ReadonlyKeyword)) {
            add('module-level-mutable-state', member, `mutable static class field "${member.name.getText(sf)}"`)
          } else if (
            collectionKind(member.initializer) === 'new-collection' &&
            !(member.type && ts.isTypeReferenceNode(member.type) && READONLY_TYPE_RE.test(ts.isIdentifier(member.type.typeName) ? member.type.typeName.text : member.type.typeName.right.text)) &&
            !(member.initializer && isFrozenCall(member.initializer))
          ) {
            add('module-level-mutable-state', member, `mutable static readonly collection "${member.name.getText(sf)}"`)
          }
        } else if (ts.isClassStaticBlockDeclaration(member)) {
          add('module-level-mutable-state', member, 'static initialization block (module-init side effect)')
        }
      }
    }
  }

  // Nondeterminism, dynamic imports/requires/getBuiltinModule, async.
  const asyncCategory: PurityCategory = role === 'runner' ? 'async-in-runner' : 'async-in-verdict-core'
  const visit = (n: ts.Node, inCountedAsyncFn: boolean): void => {
    if (ts.isPropertyAccessExpression(n) || ts.isElementAccessExpression(n)) {
      const obj = getRootObjectName(n.expression)
      const prop = getMemberName(n)
      if (
        (obj === 'Date' && prop === 'now') ||
        (obj === 'Math' && prop === 'random') ||
        (obj === 'performance' && prop === 'now') ||
        (obj === 'process' && prop === 'env')
      ) {
        add('nondeterministic-call', n, `${obj}.${prop}`)
      }
    } else if (ts.isNewExpression(n)) {
      const ctor = getRootObjectName(n.expression)
      if (ctor === 'Date' && (n.arguments?.length ?? 0) === 0) {
        add('nondeterministic-call', n, 'new Date() (wall clock)')
      } else if (ctor === 'Promise' && !inCountedAsyncFn) {
        add(asyncCategory, n, 'implicit new Promise() outside async/Promise-typed function')
      }
    } else if (ts.isCallExpression(n)) {
      if (getRootObjectName(n.expression) === 'Date' && n.arguments.length === 0) {
        add('nondeterministic-call', n, 'Date() (wall clock)')
      }
      if (ts.isPropertyAccessExpression(n.expression) || ts.isElementAccessExpression(n.expression)) {
        const obj = getRootObjectName(n.expression.expression)
        const prop = getMemberName(n.expression)
        if (obj === 'process' && prop === 'getBuiltinModule') {
          const arg = n.arguments[0]
          if (arg && (ts.isStringLiteral(arg) || ts.isNoSubstitutionTemplateLiteral(arg))) {
            if (!ALLOWED_VALUE_PACKAGES.has(arg.text)) {
              add('disallowed-node-import', n, `process.getBuiltinModule("${arg.text}") (only node:crypto is allowed in the kernel)`)
            }
          } else {
            add('disallowed-node-import', n, 'process.getBuiltinModule() with non-literal specifier')
          }
        } else if (obj === 'Promise' && prop !== null && PROMISE_STATIC_METHODS.has(prop) && !inCountedAsyncFn) {
          add(asyncCategory, n, `implicit Promise.${prop}() outside async/Promise-typed function`)
        }
      }
      const isDynamicImport = n.expression.kind === ts.SyntaxKind.ImportKeyword
      const isRequire = ts.isIdentifier(n.expression) && n.expression.text === 'require'
      if (isDynamicImport || isRequire) {
        const arg = n.arguments[0]
        if (arg && (ts.isStringLiteral(arg) || ts.isNoSubstitutionTemplateLiteral(arg))) {
          checkModule(arg.text, n, isDynamicImport ? 'dynamic import()' : 'require()')
        } else {
          add('external-value-import', n, `${isDynamicImport ? 'dynamic import()' : 'require()'} with a non-literal specifier`)
        }
      }
    }
    let nextInCountedAsync = inCountedAsyncFn
    if (ts.isFunctionLike(n) && !ts.isFunctionTypeNode(n) && !ts.isConstructorTypeNode(n) && !ts.isMethodSignature(n) &&
      !ts.isCallSignatureDeclaration(n) && !ts.isConstructSignatureDeclaration(n) && !ts.isIndexSignatureDeclaration(n)) {
      const fn = n as ts.SignatureDeclaration
      const isAsync = hasModifier(fn, ts.SyntaxKind.AsyncKeyword)
      const isDeclaredOnly = (ts.isFunctionDeclaration(fn) || ts.isMethodDeclaration(fn)) && !fn.body
      if (!isDeclaredOnly && (isAsync || typeMentionsPromise(fn.type))) {
        nextInCountedAsync = true
        const name = fn.name && (ts.isIdentifier(fn.name) || ts.isStringLiteral(fn.name) || ts.isPrivateIdentifier(fn.name))
          ? fn.name.text
          : ts.isVariableDeclaration(fn.parent) && ts.isIdentifier(fn.parent.name)
            ? fn.parent.name.text
            : ts.isPropertyAssignment(fn.parent) && (ts.isIdentifier(fn.parent.name) || ts.isStringLiteral(fn.parent.name))
              ? fn.parent.name.text
              : '<anonymous>'
        add(asyncCategory, fn, `${isAsync ? 'async' : 'Promise-returning'} function ${name}`)
      } else if (!isDeclaredOnly) {
        nextInCountedAsync = false
      }
    }
    ts.forEachChild(n, child => visit(child, nextInCountedAsync))
  }
  visit(sf, false)
  return out
}

function countViolations(violations: readonly PurityViolation[]): { counts: PurityCounts; totals: Record<PurityCategory, number>; total: number } {
  const counts: PurityCounts = {}
  const totals = emptyTotals()
  for (const v of violations) {
    const fileCounts = (counts[v.file] ??= {})
    fileCounts[v.category] = (fileCounts[v.category] ?? 0) + 1
    totals[v.category] += 1
  }
  return { counts, totals, total: violations.length }
}

export interface RunKernelPurityOptions {
  rootDir?: string
  manifestPath?: string | null
  mode?: PurityMode
  /** In-memory source overrides (repo-relative path -> text), e.g. for hermetic tests. */
  sourceOverrides?: ReadonlyMap<string, string>
  /** Override kernel membership (skips manifest load). */
  kernelFiles?: ReadonlySet<string>
}

/**
 * True iff the on-disk shim `from` is a pure re-export file whose EVERY forwarded specifier is relative and resolves to a
 * manifest file. The ledger targets alone are not enough: pooling validation only needs ONE specifier in the lineage.
 */
function shimForwardsOnlyToKernel(rootDir: string, from: string, kernelFiles: ReadonlySet<string>): boolean {
  const shim = inspectReexportShim(join(rootDir, from))
  return shim.ok && shim.specifiers.every(s => s.startsWith('.') && importCandidates(from, s).some(c => kernelFiles.has(c)))
}

/** Kernel files plus every validated live-shim `from` whose split targets AND actual forwards are ALL kernel files. */
function withLiveShimImportTargets(rootDir: string, kernelFiles: ReadonlySet<string>): ReadonlySet<string> {
  const ledger = loadRepoMoveLedger(rootDir)
  const pooling = loadLiveShimPooling(rootDir, ledger)
  const shims = [...liveShimSplits(ledger)].filter(
    ([from, targets]) =>
      pooling.canonicalOf.has(from)
      && targets.every(t => kernelFiles.has(t))
      && shimForwardsOnlyToKernel(rootDir, from, kernelFiles),
  )
  return shims.length === 0 ? kernelFiles : new Set([...kernelFiles, ...shims.map(([from]) => from)])
}

/** Scan the kernel and evaluate it against the requested mode. Never throws: errors fail closed in `error`. */
export function runKernelPurity(opts: RunKernelPurityOptions = {}): PurityReport {
  const rootDir = resolve(opts.rootDir ?? REPO_ROOT)
  const mode = opts.mode ?? 'strict'
  const base: PurityReport = {
    ok: false,
    mode,
    manifestPath: '',
    kernelFileCount: 0,
    roles: {},
    violations: [],
    counts: {},
    totals: emptyTotals(),
    total: 0,
    regressions: [],
    error: null,
  }
  let kernelFiles: ReadonlySet<string>
  let importable: ReadonlySet<string>
  try {
    if (opts.kernelFiles) {
      kernelFiles = opts.kernelFiles
      base.manifestPath = '(override)'
    } else {
      const loaded = loadKernelManifestStrict(rootDir, { manifestPath: opts.manifestPath ?? null })
      kernelFiles = loaded.files
      base.manifestPath = loaded.manifestPath
    }
    importable = withLiveShimImportTargets(rootDir, kernelFiles)
  } catch (err) {
    return { ...base, error: err instanceof Error ? err.message : String(err) }
  }

  const violations: PurityViolation[] = []
  const roles: Record<string, KernelFileRole> = {}
  for (const file of [...kernelFiles].sort()) {
    roles[file] = classifyKernelFile(file)
    const override = opts.sourceOverrides?.get(file)
    const abs = join(rootDir, file)
    if (override === undefined && !existsSync(abs)) {
      return { ...base, kernelFileCount: kernelFiles.size, roles, error: `kernel-purity: FAIL-CLOSED: manifest file ${file} does not exist` }
    }
    const source = override ?? readFileSync(abs, 'utf8')
    const checkSf = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, false, file.endsWith('.tsx') ? ts.ScriptKind.TSX : ts.ScriptKind.TS)
    const parseDiags = getParseDiagnostics(checkSf)
    if (parseDiags.length > 0) {
      return { ...base, kernelFileCount: kernelFiles.size, roles, error: `kernel-purity: FAIL-CLOSED: ${file} failed TypeScript parse (${parseDiags.length} diagnostic(s))` }
    }
    violations.push(...scanKernelFilePurity(file, source, importable, roles[file]))
  }
  const { counts, totals, total } = countViolations(violations)
  const regressions: PurityReport['regressions'] = []
  for (const file of Object.keys(counts).sort()) {
    for (const category of PURITY_CATEGORIES) {
      const current = counts[file]?.[category] ?? 0
      if (current > 0) regressions.push({ file, category, current })
    }
  }
  return { ...base, ok: total === 0, kernelFileCount: kernelFiles.size, roles, violations, counts, totals, total, regressions }
}

export function formatPurityReport(report: PurityReport): string {
  const lines: string[] = []
  if (report.error) {
    lines.push(`check-kernel-purity: FAIL ${report.error}`)
    return lines.join('\n')
  }
  const status = report.ok ? 'PASS' : 'FAIL'
  lines.push(`check-kernel-purity [${report.mode}]: ${status} (${report.kernelFileCount} kernel files; ${report.total} purity violations)`)
  const width = Math.max(...PURITY_CATEGORIES.map(c => c.length))
  for (const cat of PURITY_CATEGORIES) lines.push(`  ${cat.padEnd(width)}  ${String(report.totals[cat]).padStart(5)}`)
  lines.push(`  ${'total'.padEnd(width)}  ${String(report.total).padStart(5)}`)
  for (const v of report.violations.slice(0, 40)) lines.push(`  - ${v.file}:${v.line} [${v.category}] ${v.detail}`)
  if (report.violations.length > 40) lines.push(`  ... ${report.violations.length - 40} more (use --json for the full list)`)
  return lines.join('\n')
}

const usage = `Kovo Confirmation-Kernel Purity Ratchet (W0-B; D1=A, D6=B)

Usage:
  node scripts/check-kernel-purity.ts [--strict | --strict-verdict-core] [--json]
                                      [--root <dir>] [--manifest <path>]
`

export function main(argv: string[] = process.argv.slice(2)): number {
  let rootDir = REPO_ROOT
  let mode: PurityMode = 'strict'
  let json = false
  let manifestPath: string | null = null
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!
    if (arg === '-h' || arg === '--help') { process.stdout.write(usage); return 0 }
    if (arg === '--json') { json = true; continue }
    if (arg === '--strict') { mode = 'strict'; continue }
    if (arg === '--strict-verdict-core') { mode = 'strict-verdict-core'; continue }
    if (arg === '--root' || arg === '--manifest') {
      const next = argv[i + 1]
      if (!next) { process.stderr.write(`error: ${arg} requires a value\n`); return 2 }
      if (arg === '--root') rootDir = resolve(next)
      else manifestPath = next
      i += 1
      continue
    }
    process.stderr.write(`error: unknown argument '${arg}'\n`)
    return 2
  }
  const report = runKernelPurity({ rootDir, mode, manifestPath })
  if (json) {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`)
  } else {
    const text = `${formatPurityReport(report)}\n`
    if (report.ok && !report.error) process.stdout.write(text)
    else process.stderr.write(text)
  }
  return report.ok && !report.error ? 0 : 1
}

export { KernelManifestError }

const isMain = process.argv[1] ? import.meta.url === pathToFileURL(resolve(process.argv[1])).href : false
if (isMain) {
  process.exit(main())
}
