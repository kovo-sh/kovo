/**
 * Proof-round-only script contracts of the `--prove` preflight (`layer: verify`): misuse the explore round accepts
 * but a proof round's host refuses at dispatch, caught on the shared `roundScriptSourceOf` parse before Round 1
 * opens (0 requests sent) instead of failing mid-round.
 *   - `proofRedirectFindings`: a literal `followRedirects: true` option of a direct `kovo.http` / `kovo.<verb>`
 *     request (`prove-host-dispatch.ts` throws "followRedirects is explore-only": a proof exchange pairs one request
 *     with its own response).
 * Conservative like every script-text lint: only a literal `true` in the call's own options object literal, outside
 * any `try` block, with `kovo` the SDK global (the caller skips scripts that rebind `kovo`); a computed value is never
 * guessed.
 */
import ts from 'typescript-v6'
import {
  HTTP_REQUEST_MEMBER,
  insideTryBlock,
  type ScopeLintFinding,
  scriptPositionOf,
} from './prove-script-scope-lint.ts'

const FOLLOW_REDIRECTS_KEY = 'followRedirects'

const skipParens = (e: ts.Expression): ts.Expression =>
  ts.isParenthesizedExpression(e) ? skipParens(e.expression) : e

/** The `followRedirects: true` property of one request call's options object literal, if any. */
function literalFollowRedirects(call: ts.CallExpression): ts.PropertyAssignment | undefined {
  for (const arg of call.arguments) {
    const obj = skipParens(arg)
    if (!ts.isObjectLiteralExpression(obj)) continue
    for (const p of obj.properties) {
      if (!ts.isPropertyAssignment(p)) continue
      const key = ts.isIdentifier(p.name) || ts.isStringLiteral(p.name) ? p.name.text : null
      if (
        key === FOLLOW_REDIRECTS_KEY &&
        skipParens(p.initializer).kind === ts.SyntaxKind.TrueKeyword
      )
        return p
    }
  }
  return undefined
}

/** Every literal `followRedirects: true` of a direct `kovo` request call (proof rounds refuse it at dispatch). */
export function proofRedirectFindings(sf: ts.SourceFile): ScopeLintFinding[] {
  const out: ScopeLintFinding[] = []
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node) && !node.questionDotToken && !insideTryBlock(node)) {
      const c = node.expression
      const member =
        ts.isPropertyAccessExpression(c) &&
        !c.questionDotToken &&
        ts.isIdentifier(c.expression) &&
        c.expression.text === 'kovo'
          ? c.name.text
          : null
      const prop = member === HTTP_REQUEST_MEMBER ? literalFollowRedirects(node) : undefined
      if (prop !== undefined)
        out.push({
          code: 'sandbox_api_misuse',
          ...scriptPositionOf(sf, prop.name.getStart(sf)),
          message: `kovo.${member} followRedirects is explore-only (a proof round would throw sandbox_api_misuse)`,
          fix: `drop followRedirects; follow the redirect with a second kovo.${member} on the response's location`,
        })
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return out
}
