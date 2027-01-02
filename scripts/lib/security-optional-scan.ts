/**
 * The pure per-file scans of `scripts/check-security-optional.ts`: their results depend only on the file's path and text.
 * They are a module of their own so the per-file findings cache can pin every line they run; the check's ratchet
 * imports cannot be pinned.
 */
import ts from 'typescript-v6'
import { unwrapExpression } from './ts-unwrap-expression.mts'

/** The rule module the findings cache digests. */
export const SECURITY_OPTIONAL_SCAN_MODULE_URL = import.meta.url

/**
 * Security-critical parameter/option names governed by R3-08.
 * Adding an optional (`?:`) or fail-open declaration for any of these in `src/server/**`
 * is rejected unless pre-existing in the removal-only baseline.
 */
export const SECURITY_OPTION_REGISTRY: ReadonlySet<string> = new Set([
  // Browser-session & scope guards
  'scopePolicy',
  'modifiedPaths',
  // Egress, sandbox & kill-switch guards
  'egressGuard',
  'egressPolicy',
  'killSwitch',
  // Approval judge guard
  'judge',
  // Host-minted oracle / stamp / challenge inputs
  'hostMintedOracle',
  'stampedChallenge',
  'hostBooleanPair',
  'hostExpressionChallenge',
  'hostTimingChallenge',
  'hostRedirectCanaryHost',
  // Secret-needle / scrubbing inputs
  'secretNeedles',
  'personaSecretNeedles',
])

/**
 * Zero-tolerance test-seam / safety-circumvention flag names that may NEVER exist in `src/server/**`.
 */
export const FORBIDDEN_TEST_SEAM_RE =
  /^(?:allowUnscoped\w*|bypass(?:Scope|Approval|Egress|Auth|Guard|Security)\w*|skip(?:Scope|Approval|Egress|Auth|Guard|Security)\w*|disable(?:Scope|Approval|Egress|Auth|Guard|Security)\w*|unsafeSkip\w*|insecureSkip\w*|requireScopePolicy|verifyPathModifiedByRun|\w+(?:Refresh|Scope|Guard|Check|Policy|Auth)ForTest)$/i

/**
 * General permissive skip/circumvent parameter/property names tracked under the removal-only baseline.
 */
export const PERMISSIVE_FLAG_RE = /^(?:skip\w*Check|bypass\w+)$/i

export type SecurityOptionalHitKind =
  | 'optional_security_input'
  | 'permissive_flag'
  | 'forbidden_test_seam'
  | 'fail_open_early_return'
  | 'test_helper_import_in_src'
  | 'missing_entry_guard_test'

export interface SecurityOptionalHit {
  key: string
  file: string
  line: number
  kind: SecurityOptionalHitKind
  name: string
  container: string
  detail: string
}

function propNameText(name: ts.PropertyName | ts.BindingName): string | null {
  if (
    ts.isIdentifier(name) ||
    ts.isStringLiteral(name) ||
    ts.isNoSubstitutionTemplateLiteral(name)
  ) {
    return name.text
  }
  return null
}

function describeEnclosingContainer(node: ts.Node): string {
  const parts: string[] = []
  let curr: ts.Node | undefined = node.parent
  while (curr) {
    if (ts.isInterfaceDeclaration(curr)) {
      parts.push(curr.name.text)
    } else if (ts.isTypeAliasDeclaration(curr)) {
      parts.push(curr.name.text)
    } else if (ts.isClassDeclaration(curr) && curr.name) {
      parts.push(curr.name.text)
    } else if (ts.isFunctionDeclaration(curr) && curr.name) {
      parts.push(curr.name.text)
    } else if (ts.isMethodDeclaration(curr) || ts.isMethodSignature(curr)) {
      const m = propNameText(curr.name)
      if (m) parts.push(m)
    } else if (ts.isConstructorDeclaration(curr)) {
      parts.push('constructor')
    } else if (ts.isVariableDeclaration(curr) && ts.isIdentifier(curr.name)) {
      parts.push(curr.name.text)
    } else if (ts.isPropertySignature(curr) || ts.isPropertyAssignment(curr)) {
      const p = propNameText(curr.name)
      if (p) parts.push(p)
    } else if (ts.isParameter(curr) && ts.isIdentifier(curr.name)) {
      parts.push(`param:${curr.name.text}`)
    }
    curr = curr.parent
  }
  if (parts.length === 0) return '<module>'
  return parts.reverse().join('.')
}

function isPermissiveDefaultInitializer(init: ts.Expression | undefined): boolean {
  if (!init) return false
  if (init.kind === ts.SyntaxKind.UndefinedKeyword || init.kind === ts.SyntaxKind.NullKeyword)
    return true
  if (init.kind === ts.SyntaxKind.FalseKeyword) return true
  if (ts.isIdentifier(init) && init.text === 'undefined') return true
  if (ts.isArrayLiteralExpression(init) && init.elements.length === 0) return true
  return false
}

function extractNegatedSecurityIdentifier(expr: ts.Expression): string | null {
  const inner = unwrapExpression(expr)

  // `!x` or `!obj.x`
  if (ts.isPrefixUnaryExpression(inner) && inner.operator === ts.SyntaxKind.ExclamationToken) {
    const operand = inner.operand
    if (ts.isIdentifier(operand) && SECURITY_OPTION_REGISTRY.has(operand.text)) return operand.text
    if (ts.isPropertyAccessExpression(operand) && SECURITY_OPTION_REGISTRY.has(operand.name.text))
      return operand.name.text
    return null
  }

  // `x == null` / `x === undefined` / `obj.x == null`
  if (
    ts.isBinaryExpression(inner) &&
    (inner.operatorToken.kind === ts.SyntaxKind.EqualsEqualsToken ||
      inner.operatorToken.kind === ts.SyntaxKind.EqualsEqualsEqualsToken)
  ) {
    const checkPair = (lhs: ts.Expression, rhs: ts.Expression): string | null => {
      const rhsIsNullish =
        rhs.kind === ts.SyntaxKind.NullKeyword || (ts.isIdentifier(rhs) && rhs.text === 'undefined')
      if (!rhsIsNullish) return null
      if (ts.isIdentifier(lhs) && SECURITY_OPTION_REGISTRY.has(lhs.text)) return lhs.text
      if (ts.isPropertyAccessExpression(lhs) && SECURITY_OPTION_REGISTRY.has(lhs.name.text))
        return lhs.name.text
      return null
    }
    return checkPair(inner.left, inner.right) ?? checkPair(inner.right, inner.left)
  }

  return null
}

function isFailOpenReturnStatement(stmt: ts.Statement): string | null {
  let target: ts.Statement | undefined = stmt
  if (ts.isBlock(stmt)) {
    if (stmt.statements.length !== 1) return null
    target = stmt.statements[0]
  }
  if (!target || !ts.isReturnStatement(target) || !target.expression) return null
  const expr = target.expression
  if (expr.kind === ts.SyntaxKind.FalseKeyword) return 'return false'
  if (expr.kind === ts.SyntaxKind.TrueKeyword) return 'return true'
  if (ts.isObjectLiteralExpression(expr)) {
    for (const prop of expr.properties) {
      if (!ts.isPropertyAssignment(prop)) continue
      const key = propNameText(prop.name)
      if (
        (key === 'allowed' || key === 'ok' || key === 'approved') &&
        prop.initializer.kind === ts.SyntaxKind.TrueKeyword
      ) {
        return `return { ${key}: true }`
      }
    }
  }
  return null
}

/** Optional security inputs, permissive flags, test seams and fail-open early returns of one `src/server` file. */
export function scanSecurityInputs(rel: string, text: string): SecurityOptionalHit[] {
  const hits: SecurityOptionalHit[] = []
  const sf = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true)

  // Deduplicate identical keys in a single file with an occurrence suffix if a function overload repeats.
  const seenKeyCounts = new Map<string, number>()
  const makeKey = (container: string, name: string, kind: SecurityOptionalHitKind): string => {
    const base = `${rel}::${container}::${name}${kind === 'fail_open_early_return' ? '::early_return' : ''}`
    const n = (seenKeyCounts.get(base) ?? 0) + 1
    seenKeyCounts.set(base, n)
    return n === 1 ? base : `${base}#${n}`
  }

  const visit = (node: ts.Node) => {
    if (ts.isPropertySignature(node) || ts.isPropertyDeclaration(node) || ts.isParameter(node)) {
      const name = propNameText(node.name)
      if (name) {
        const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
        const container = describeEnclosingContainer(node)
        if (FORBIDDEN_TEST_SEAM_RE.test(name)) {
          hits.push({
            key: makeKey(container, name, 'forbidden_test_seam'),
            file: rel,
            line,
            kind: 'forbidden_test_seam',
            name,
            container,
            detail: `Forbidden test-seam / safety-bypass flag "${name}" in ${rel}:${line} (${container}).`,
          })
        } else if (PERMISSIVE_FLAG_RE.test(name)) {
          hits.push({
            key: makeKey(container, name, 'permissive_flag'),
            file: rel,
            line,
            kind: 'permissive_flag',
            name,
            container,
            detail: `Permissive skip/bypass flag "${name}" in ${rel}:${line} (${container}).`,
          })
        } else if (SECURITY_OPTION_REGISTRY.has(name)) {
          const isOptional = Boolean(node.questionToken)
          const hasPermissiveDefault =
            ts.isParameter(node) && isPermissiveDefaultInitializer(node.initializer)
          if (isOptional || hasPermissiveDefault) {
            hits.push({
              key: makeKey(container, name, 'optional_security_input'),
              file: rel,
              line,
              kind: 'optional_security_input',
              name,
              container,
              detail: `Optional/default-permissive security input "${name}" in ${rel}:${line} (${container}).`,
            })
          }
        }
      }
    } else if (ts.isIfStatement(node)) {
      const secName = extractNegatedSecurityIdentifier(node.expression)
      if (secName) {
        const earlyReturnDesc = isFailOpenReturnStatement(node.thenStatement)
        if (earlyReturnDesc) {
          const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
          const container = describeEnclosingContainer(node)
          hits.push({
            key: makeKey(container, secName, 'fail_open_early_return'),
            file: rel,
            line,
            kind: 'fail_open_early_return',
            name: secName,
            container,
            detail: `Fail-open early return on missing "${secName}" (${earlyReturnDesc}) in ${rel}:${line} (${container}).`,
          })
        }
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return hits
}

/** Every relative `import` / `export ... from` / `import(...)` / `require(...)` specifier of one file, in visit order. */
export function scanRelativeImports(rel: string, text: string): { spec: string; line: number }[] {
  const sf = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true)
  const out: { spec: string; line: number }[] = []
  const record = (spec: string, node: ts.Node) => {
    if (spec.startsWith('.'))
      out.push({ spec, line: sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1 })
  }
  const visit = (node: ts.Node) => {
    if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier)) {
      record(node.moduleSpecifier.text, node)
    } else if (
      ts.isExportDeclaration(node) &&
      node.moduleSpecifier &&
      ts.isStringLiteral(node.moduleSpecifier)
    ) {
      record(node.moduleSpecifier.text, node)
    } else if (
      ts.isCallExpression(node) &&
      node.arguments.length > 0 &&
      ts.isStringLiteral(node.arguments[0]!)
    ) {
      const isDynImport = node.expression.kind === ts.SyntaxKind.ImportKeyword
      const isRequire = ts.isIdentifier(node.expression) && node.expression.text === 'require'
      if (isDynImport || isRequire) record(node.arguments[0]!.text, node)
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return out
}
