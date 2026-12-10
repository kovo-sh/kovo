/**
 * Verdict tripwires (W0-B) for `scripts/gen-kernel-manifest.ts --check`: verdict producers must live
 * inside the kernel manifest.
 */
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import ts from 'typescript'
import {
  KERNEL_EXPORT_RE,
  loadKernelManifestStrict,
  normalizeRelPath,
  REPO_ROOT,
} from './kernel-manifest-membership.ts'

export type VerdictTripwireRule =
  | 'kernel-export-name'
  | 'confirmed-true-literal'
  | 'verdict-return-type'

export interface VerdictTripwireHit {
  file: string
  rule: VerdictTripwireRule
  /** `>`-joined chain of enclosing named declarations (line-number independent). */
  context: string
  line: number
}

export interface VerdictTripwireAllowEntry {
  file: string
  rule: VerdictTripwireRule
  context: string
  /** Maximum number of hits admitted at this exact file/rule/context. */
  maxHits: number
  justification: string
}

/**
 * Tight, per-site allowlist of non-kernel tripwire hits on `main`. Each entry is a RELAY or a
 * display/probe-side value, never an independent verdict producer. Adding an entry requires the
 * same independent kernel review as a kernel diff (this file is governance tooling).
 */
export const VERDICT_TRIPWIRE_ALLOWLIST: readonly VerdictTripwireAllowEntry[] = Object.freeze([
  {
    file: 'src/components/run/model.ts',
    rule: 'verdict-return-type',
    context: 'buildVerdict',
    maxHits: 1,
    justification:
      'UI run-summary view model (`Verdict` = page headline state); browser-only, never feeds confirmation.',
  },
  {
    file: 'src/components/run/data.tsx',
    rule: 'verdict-return-type',
    context: 'useVerdict',
    maxHits: 1,
    justification:
      'React hook memoizing the UI run-summary `buildVerdict` view model; browser-only.',
  },
  {
    file: 'src/server/orchestration/assignments/exec-dispatch.ts',
    rule: 'verdict-return-type',
    context: 'ReinvestigationGuard>record',
    maxHits: 1,
    justification:
      'Scheduler re-investigation cap bookkeeping (`ReinvestigationVerdict` = allowed/capped counter); decides whether to queue work, never whether a finding is confirmed.',
  },
  {
    file: 'src/server/verify/script/verify-runner.ts',
    rule: 'verdict-return-type',
    context: 'verifyScript',
    maxHits: 1,
    justification:
      'W4-A3 demoted I/O runner (layer `verify`): runs the isolated script attempts and returns the kernel `evaluateScriptReplayVerdict` (`src/server/kernel/receipts/script-replay.ts`) result verbatim; relay, never a producer.',
  },
  {
    file: 'src/server/retest-health.ts',
    rule: 'kernel-export-name',
    context: 'assessRetestHealth',
    maxHits: 1,
    justification:
      'Cut C2 ejected advisor: classifies patch-retest drift vs fix from already-computed kernel results; zero confirmation verdicts, zero kernel callers.',
  },
])

export interface VerdictTripwireResult {
  ok: boolean
  scannedFiles: number
  hits: VerdictTripwireHit[]
  violations: VerdictTripwireHit[]
  allowlisted: VerdictTripwireHit[]
  /** Allowlist entries with fewer live hits than `maxHits` (warn: prune them). */
  staleAllowlist: VerdictTripwireAllowEntry[]
}

const VERDICT_TYPE_NAME_RE = /Verdict$/
/**
 * Sound text prefilter: every tripwire rule needs one of these in the file — a `confirmed`
 * identifier/property (catching `{ confirmed: true }`, `{ confirmed: Boolean(1) }`, `{ confirmed }`
 * shorthand, computed `['confirmed']`, etc.), a `*Verdict` type name, or a `KERNEL_EXPORT_RE` name
 * — so files without any of them are skipped before parsing.
 */
const TRIPWIRE_PREFILTER_RE =
  /\bconfirmed\b|Verdict|assess[A-Z]|verify[A-Za-z0-9_]*Receipt|evaluate[A-Za-z0-9_]*Oracle|evaluateClaims|handleProve[A-Z]/
const TRIPWIRE_SOURCE_RE = /\.(?:ts|tsx|mts|cts)$/
const TRIPWIRE_SKIP_RE = /(?:\.test|\.spec)\.[^./\\]+$|\.d\.ts$/

function hasExportModifier(node: ts.Node): boolean {
  const mods = ts.canHaveModifiers(node) ? ts.getModifiers(node) : undefined
  return mods?.some(m => m.kind === ts.SyntaxKind.ExportKeyword) ?? false
}

function declarationContextName(node: ts.Node): string | null {
  if (
    (ts.isFunctionDeclaration(node) ||
      ts.isClassDeclaration(node) ||
      ts.isMethodDeclaration(node) ||
      ts.isPropertyDeclaration(node) ||
      ts.isPropertyAssignment(node) ||
      ts.isGetAccessorDeclaration(node) ||
      ts.isSetAccessorDeclaration(node) ||
      ts.isVariableDeclaration(node) ||
      ts.isFunctionExpression(node) ||
      ts.isClassExpression(node)) &&
    node.name &&
    (ts.isIdentifier(node.name) ||
      ts.isStringLiteral(node.name) ||
      ts.isPrivateIdentifier(node.name))
  ) {
    return node.name.text
  }
  if (ts.isConstructorDeclaration(node)) return 'constructor'
  return null
}

function tripwireContext(node: ts.Node, includeSelf: boolean): string {
  const names: string[] = []
  let cur: ts.Node | undefined = includeSelf ? node : node.parent
  while (cur && !ts.isSourceFile(cur)) {
    const name = declarationContextName(cur)
    if (name && names[names.length - 1] !== name) names.push(name)
    cur = cur.parent
  }
  return names.reverse().join('>') || '<module>'
}

function unwrapTripwireExpr(expr: ts.Expression): ts.Expression {
  let cur = expr
  while (
    ts.isParenthesizedExpression(cur) ||
    ts.isAsExpression(cur) ||
    ts.isSatisfiesExpression(cur) ||
    ts.isTypeAssertionExpression(cur) ||
    ts.isNonNullExpression(cur)
  ) {
    cur = cur.expression
  }
  return cur
}

function evalConstantTruthy(expr: ts.Expression): boolean | null {
  const e = unwrapTripwireExpr(expr)
  if (e.kind === ts.SyntaxKind.TrueKeyword) return true
  if (e.kind === ts.SyntaxKind.FalseKeyword || e.kind === ts.SyntaxKind.NullKeyword) return false
  if (ts.isIdentifier(e) && e.text === 'undefined') return false
  if (ts.isNumericLiteral(e)) {
    const n = Number(e.text)
    return Number.isNaN(n) ? null : n !== 0
  }
  if (ts.isStringLiteral(e) || ts.isNoSubstitutionTemplateLiteral(e)) return e.text.length > 0
  if (ts.isPrefixUnaryExpression(e) && e.operator === ts.SyntaxKind.ExclamationToken) {
    const inner = evalConstantTruthy(e.operand)
    return inner === null ? null : !inner
  }
  if (
    ts.isCallExpression(e) &&
    ts.isIdentifier(e.expression) &&
    e.expression.text === 'Boolean' &&
    e.arguments.length === 1
  ) {
    const arg = e.arguments[0]!
    if (!ts.isSpreadElement(arg)) return evalConstantTruthy(arg)
  }
  return null
}

/** True only for statically-constant boolean `true` expressions (`true`, `!0`, `!false`, `!!1`, `Boolean(1)`, etc.), NOT string/number map entries like `{ confirmed: 'Confirmed by replay' }`. */
function isConstantBooleanTrue(expr: ts.Expression): boolean {
  const e = unwrapTripwireExpr(expr)
  if (e.kind === ts.SyntaxKind.TrueKeyword) return true
  if (ts.isPrefixUnaryExpression(e) && e.operator === ts.SyntaxKind.ExclamationToken) {
    return evalConstantTruthy(e.operand) === false
  }
  if (
    ts.isCallExpression(e) &&
    ts.isIdentifier(e.expression) &&
    e.expression.text === 'Boolean' &&
    e.arguments.length === 1
  ) {
    const arg = e.arguments[0]!
    return !ts.isSpreadElement(arg) && evalConstantTruthy(arg) === true
  }
  return false
}

function isConfirmedPropertyName(name: ts.PropertyName): boolean {
  if (
    ts.isIdentifier(name) ||
    ts.isStringLiteral(name) ||
    ts.isNoSubstitutionTemplateLiteral(name)
  ) {
    return name.text === 'confirmed'
  }
  if (ts.isComputedPropertyName(name)) {
    const inner = unwrapTripwireExpr(name.expression)
    return (
      (ts.isStringLiteral(inner) || ts.isNoSubstitutionTemplateLiteral(inner)) &&
      inner.text === 'confirmed'
    )
  }
  return false
}

function isShorthandConfirmedConstTrue(node: ts.ShorthandPropertyAssignment): boolean {
  if (node.name.text !== 'confirmed') return false
  const pos = node.getStart()
  let cur: ts.Node | undefined = node.parent
  while (cur) {
    if (ts.isFunctionLike(cur)) {
      for (const prm of cur.parameters) {
        if (ts.isIdentifier(prm.name) && prm.name.text === 'confirmed') return false
      }
    }
    if (
      ts.isBlock(cur) ||
      ts.isSourceFile(cur) ||
      ts.isModuleBlock(cur) ||
      ts.isCaseClause(cur) ||
      ts.isDefaultClause(cur)
    ) {
      let found: 'true' | 'other' | null = null
      for (const stmt of cur.statements) {
        if (stmt.getStart() >= pos) break
        if (!ts.isVariableStatement(stmt)) continue
        for (const decl of stmt.declarationList.declarations) {
          if (!ts.isIdentifier(decl.name) || decl.name.text !== 'confirmed') continue
          found = decl.initializer && isConstantBooleanTrue(decl.initializer) ? 'true' : 'other'
        }
      }
      if (found === 'true') return true
      if (found === 'other') return false
    }
    cur = cur.parent
  }
  return false
}

function collectVerdictTypeAliases(sf: ts.SourceFile): Set<string> {
  const aliases = new Set<string>()
  const typeAliasDecls: ts.TypeAliasDeclaration[] = []
  for (const stmt of sf.statements) {
    if (
      ts.isImportDeclaration(stmt) &&
      stmt.importClause?.namedBindings &&
      ts.isNamedImports(stmt.importClause.namedBindings)
    ) {
      for (const el of stmt.importClause.namedBindings.elements) {
        const imported = (el.propertyName ?? el.name).text
        if (VERDICT_TYPE_NAME_RE.test(imported)) aliases.add(el.name.text)
      }
    } else if (ts.isTypeAliasDeclaration(stmt)) {
      typeAliasDecls.push(stmt)
    }
  }
  let changed = true
  while (changed) {
    changed = false
    for (const decl of typeAliasDecls) {
      if (aliases.has(decl.name.text)) continue
      if (typeReferencesVerdict(decl.type, aliases)) {
        aliases.add(decl.name.text)
        changed = true
      }
    }
  }
  return aliases
}

function typeReferencesVerdict(
  typeNode: ts.TypeNode | undefined,
  verdictAliases?: ReadonlySet<string>,
): boolean {
  if (!typeNode) return false
  let hit = false
  const visit = (n: ts.Node): void => {
    if (hit) return
    if (ts.isTypeReferenceNode(n)) {
      const name = ts.isIdentifier(n.typeName) ? n.typeName.text : n.typeName.right.text
      if (VERDICT_TYPE_NAME_RE.test(name) || verdictAliases?.has(name)) {
        hit = true
        return
      }
    } else if (ts.isImportTypeNode(n) && n.qualifier) {
      const name = ts.isIdentifier(n.qualifier) ? n.qualifier.text : n.qualifier.right.text
      if (VERDICT_TYPE_NAME_RE.test(name)) {
        hit = true
        return
      }
    }
    ts.forEachChild(n, visit)
  }
  visit(typeNode)
  return hit
}

function functionLikeReturnType(node: ts.Node | undefined): ts.TypeNode | undefined {
  if (!node) return undefined
  if (ts.isParenthesizedExpression(node)) return functionLikeReturnType(node.expression)
  if (ts.isAsExpression(node) || ts.isSatisfiesExpression(node))
    return functionLikeReturnType(node.expression)
  if (ts.isArrowFunction(node) || ts.isFunctionExpression(node)) return node.type
  return undefined
}

/** Parse-only verdict tripwire scan of one source file (`rel` is repo-relative). */
export function scanSourceForVerdictTripwires(
  rel: string,
  sourceText: string,
): VerdictTripwireHit[] {
  const kind = rel.endsWith('.tsx') ? ts.ScriptKind.TSX : ts.ScriptKind.TS
  const sf = ts.createSourceFile(rel, sourceText, ts.ScriptTarget.Latest, true, kind)
  const hits: VerdictTripwireHit[] = []
  const lineOf = (n: ts.Node): number => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
  const push = (rule: VerdictTripwireRule, node: ts.Node, context: string): void => {
    hits.push({ file: rel, rule, context, line: lineOf(node) })
  }
  const verdictAliases = collectVerdictTypeAliases(sf)

  // Local export lists (`export { foo, bar as assessX }`) mark local functions/names as exported.
  const exportedLocals = new Map<string, string[]>()
  for (const stmt of sf.statements) {
    if (
      ts.isExportDeclaration(stmt) &&
      !stmt.moduleSpecifier &&
      stmt.exportClause &&
      ts.isNamedExports(stmt.exportClause)
    ) {
      for (const spec of stmt.exportClause.elements) {
        const local = (spec.propertyName ?? spec.name).text
        const list = exportedLocals.get(local) ?? []
        list.push(spec.name.text)
        exportedLocals.set(local, list)
      }
    }
  }

  for (const stmt of sf.statements) {
    // Rule 1: kernel-shaped export names (also via `export { x as assessY }` / `export { y } from`).
    if (
      ts.isExportDeclaration(stmt) &&
      !stmt.isTypeOnly &&
      stmt.exportClause &&
      ts.isNamedExports(stmt.exportClause)
    ) {
      for (const spec of stmt.exportClause.elements) {
        if (!spec.isTypeOnly && KERNEL_EXPORT_RE.test(spec.name.text))
          push('kernel-export-name', spec, spec.name.text)
      }
    }
    const exported = hasExportModifier(stmt)
    if (ts.isFunctionDeclaration(stmt) && stmt.name) {
      const isExp = exported || exportedLocals.has(stmt.name.text)
      const names = exported ? [stmt.name.text] : (exportedLocals.get(stmt.name.text) ?? [])
      if (isExp) {
        for (const n of names) if (KERNEL_EXPORT_RE.test(n)) push('kernel-export-name', stmt, n)
        if (typeReferencesVerdict(stmt.type, verdictAliases))
          push('verdict-return-type', stmt, stmt.name.text)
      }
    } else if (ts.isVariableStatement(stmt)) {
      for (const decl of stmt.declarationList.declarations) {
        if (!ts.isIdentifier(decl.name)) continue
        const local = decl.name.text
        const isExp = exported || exportedLocals.has(local)
        if (!isExp) continue
        const names = exported ? [local] : (exportedLocals.get(local) ?? [])
        for (const n of names) if (KERNEL_EXPORT_RE.test(n)) push('kernel-export-name', decl, n)
        const annotated = decl.type && ts.isFunctionTypeNode(decl.type) ? decl.type.type : undefined
        const aliasReturnType =
          decl.type && !annotated && ts.isTypeReferenceNode(decl.type) ? decl.type : undefined
        if (
          typeReferencesVerdict(functionLikeReturnType(decl.initializer), verdictAliases) ||
          typeReferencesVerdict(annotated, verdictAliases) ||
          (aliasReturnType &&
            verdictAliases.has(
              ts.isIdentifier(aliasReturnType.typeName)
                ? aliasReturnType.typeName.text
                : aliasReturnType.typeName.right.text,
            ))
        ) {
          push('verdict-return-type', decl, local)
        }
      }
    } else if (
      ts.isClassDeclaration(stmt) &&
      stmt.name &&
      (exported || exportedLocals.has(stmt.name.text))
    ) {
      for (const n of exported ? [stmt.name.text] : (exportedLocals.get(stmt.name.text) ?? [])) {
        if (KERNEL_EXPORT_RE.test(n)) push('kernel-export-name', stmt, n)
      }
      for (const member of stmt.members) {
        const mods = ts.canHaveModifiers(member) ? ts.getModifiers(member) : undefined
        const hidden =
          mods?.some(
            m =>
              m.kind === ts.SyntaxKind.PrivateKeyword || m.kind === ts.SyntaxKind.ProtectedKeyword,
          ) ?? false
        if (hidden || (member.name && ts.isPrivateIdentifier(member.name))) continue
        if (ts.isMethodDeclaration(member) && typeReferencesVerdict(member.type, verdictAliases)) {
          push('verdict-return-type', member, tripwireContext(member, true))
        } else if (
          ts.isPropertyDeclaration(member) &&
          typeReferencesVerdict(functionLikeReturnType(member.initializer), verdictAliases)
        ) {
          push('verdict-return-type', member, tripwireContext(member, true))
        }
      }
    } else if (
      ts.isExportAssignment(stmt) &&
      typeReferencesVerdict(functionLikeReturnType(stmt.expression), verdictAliases)
    ) {
      push('verdict-return-type', stmt, 'default')
    }
  }

  // Rule 2: `{ confirmed: <constant-truthy> }` / `{ ['confirmed']: true }` / `{ confirmed }` (bound to constant true) anywhere in the file.
  const visit = (n: ts.Node): void => {
    if (
      ts.isPropertyAssignment(n) &&
      ts.isObjectLiteralExpression(n.parent) &&
      isConfirmedPropertyName(n.name) &&
      isConstantBooleanTrue(n.initializer)
    ) {
      push('confirmed-true-literal', n, tripwireContext(n, false))
    } else if (
      ts.isShorthandPropertyAssignment(n) &&
      ts.isObjectLiteralExpression(n.parent) &&
      isShorthandConfirmedConstTrue(n)
    ) {
      push('confirmed-true-literal', n, tripwireContext(n, false))
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return hits
}

function listTripwireSourceFiles(absRoot: string): string[] {
  const srcDir = join(absRoot, 'src')
  if (!existsSync(srcDir)) return []
  const out: string[] = []
  const walk = (dir: string): void => {
    const entries = readdirSync(dir, { withFileTypes: true })
    entries.sort((a, b) => a.name.localeCompare(b.name))
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue
      const full = join(dir, entry.name)
      if (entry.isDirectory()) walk(full)
      else if (
        entry.isFile() &&
        TRIPWIRE_SOURCE_RE.test(entry.name) &&
        !TRIPWIRE_SKIP_RE.test(entry.name)
      )
        out.push(full)
    }
  }
  walk(srcDir)
  return out
}

/**
 * Run all verdict tripwires over `src/**` (non-test TS/TSX) outside the kernel manifest.
 * `kernelFiles` defaults to the strict manifest for `rootDir` (fail-closed).
 */
export function runVerdictTripwire(
  rootDir: string = REPO_ROOT,
  opts: {
    kernelFiles?: ReadonlySet<string>
    allowlist?: readonly VerdictTripwireAllowEntry[]
  } = {},
): VerdictTripwireResult {
  const absRoot = resolve(rootDir)
  const kernelFiles = opts.kernelFiles ?? loadKernelManifestStrict(absRoot).files
  const allowlist = opts.allowlist ?? VERDICT_TRIPWIRE_ALLOWLIST
  const hits: VerdictTripwireHit[] = []
  let scannedFiles = 0
  for (const abs of listTripwireSourceFiles(absRoot)) {
    const rel = normalizeRelPath(absRoot, abs)
    if (kernelFiles.has(rel)) continue
    scannedFiles += 1
    const text = readFileSync(abs, 'utf8')
    if (!TRIPWIRE_PREFILTER_RE.test(text)) continue
    hits.push(...scanSourceForVerdictTripwires(rel, text))
  }
  const remaining = new Map<VerdictTripwireAllowEntry, number>(allowlist.map(e => [e, e.maxHits]))
  const violations: VerdictTripwireHit[] = []
  const allowlisted: VerdictTripwireHit[] = []
  for (const hit of hits) {
    const entry = allowlist.find(
      e => e.file === hit.file && e.rule === hit.rule && e.context === hit.context,
    )
    const left = entry ? (remaining.get(entry) ?? 0) : 0
    if (entry && left > 0) {
      remaining.set(entry, left - 1)
      allowlisted.push(hit)
    } else {
      violations.push(hit)
    }
  }
  const staleAllowlist = allowlist.filter(e => (remaining.get(e) ?? 0) > 0)
  return {
    ok: violations.length === 0,
    scannedFiles,
    hits,
    violations,
    allowlisted,
    staleAllowlist,
  }
}

export function formatVerdictTripwireViolation(hit: VerdictTripwireHit): string {
  const what =
    hit.rule === 'kernel-export-name'
      ? `exports kernel-shaped name "${hit.context}" (KERNEL_EXPORT_RE)`
      : hit.rule === 'confirmed-true-literal'
        ? `builds a { confirmed: true } object literal in ${hit.context}`
        : `exports ${hit.context}() with an explicit *Verdict return type`
  return `${hit.file}:${hit.line} ${what} outside scripts/kernel-manifest.json — move it into the kernel (or add a justified VERDICT_TRIPWIRE_ALLOWLIST entry under independent kernel review)`
}
