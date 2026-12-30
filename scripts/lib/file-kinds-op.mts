/**
 * What an over-long file mostly holds: pure literal data or code (single-read-diet-gate.mjs `kind`). Run through
 * pool-op.mts, so a host without a parser gets the answer of a pool node.
 */
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import ts from 'typescript-v6'
import { poolOpMain } from './pool-op-main.mts'
import { isTransparentExpressionWrapper, unwrapExpression } from './ts-unwrap-expression.mts'

export type FileKind = 'data-table' | 'code-module'
const DATA_TABLE_COVERAGE = 0.5

const isDataLeaf = (n: ts.Node): boolean =>
  ts.isStringLiteral(n) ||
  ts.isNoSubstitutionTemplateLiteral(n) ||
  ts.isNumericLiteral(n) ||
  n.kind === ts.SyntaxKind.TrueKeyword ||
  n.kind === ts.SyntaxKind.FalseKeyword ||
  n.kind === ts.SyntaxKind.NullKeyword ||
  (ts.isPrefixUnaryExpression(n) && ts.isNumericLiteral(n.operand))

/** True when `n` is pure literal data (leaves, arrays/objects of literals, `as const` / parenthesized wrappers). */
function isPureData(n: ts.Node): boolean {
  if (isDataLeaf(n)) return true
  if (isTransparentExpressionWrapper(n)) return isPureData(unwrapExpression(n))
  if (ts.isArrayLiteralExpression(n)) return n.elements.every(isPureData)
  if (ts.isObjectLiteralExpression(n)) {
    return n.properties.every(
      p =>
        ts.isPropertyAssignment(p) &&
        !ts.isComputedPropertyName(p.name) &&
        isPureData(p.initializer),
    )
  }
  return false
}

/** `data-table` when maximal pure-literal data nodes cover >= DATA_TABLE_COVERAGE of the file's characters. */
function classifyKind(file: string, text: string): FileKind {
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, false)
  let covered = 0
  const visit = (n: ts.Node): void => {
    if (
      (ts.isArrayLiteralExpression(n) || ts.isObjectLiteralExpression(n) || isDataLeaf(n)) &&
      isPureData(n)
    ) {
      covered += n.getEnd() - n.getStart(sf)
      return
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return text.length && covered / text.length >= DATA_TABLE_COVERAGE ? 'data-table' : 'code-module'
}

export const classifyFiles = (root: string, files: readonly string[]) =>
  files.map(file => classifyKind(file, readFileSync(join(root, file), 'utf8')))

poolOpMain(import.meta.url, classifyFiles)
