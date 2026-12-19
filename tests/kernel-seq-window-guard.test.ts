/**
 * BH94 static guard: no kernel-manifest file decides "inside the window" by completion-ordered `seq` alone.
 *
 * Kernel `seq` is stamped when a response lands, so `open.seq < x.seq < close.seq` misses an exchange that commits
 * inside a window but responds after it (BH83, BH94). Windows and chronology route through the shared host event-order
 * primitive (`src/server/kernel/support/host-window.ts`: `mayLieInWindow` / `precedes`). AST rule: a placed exchange
 * (a parameter or `for..of` variable) whose `.seq` is relationally compared within one top-level function against a
 * lower AND an upper bound, or against two distinct bounds, is a seq-only window. Numeric-literal bounds (range
 * validation) are not window arms. `scripts/kernel-seq-window-baseline.json` lists the exact ticketed residuals
 * (`file:function`); a new site fails, and a migrated site fails until its stale entry is removed.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript-v6'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const PRIMITIVE = 'src/server/kernel/support/host-window.ts'
const K = ts.SyntaxKind
const LOWER = new Set([K.LessThanToken, K.LessThanEqualsToken])
const UPPER = new Set([K.GreaterThanToken, K.GreaterThanEqualsToken])

const unwrap = (e: ts.Expression): ts.Expression =>
  ts.isNonNullExpression(e) || ts.isParenthesizedExpression(e) ? unwrap(e.expression) : e
/** `x.seq` (also `x!.seq`, `(x).seq!`) -> `x`. */
function seqSubject(e: ts.Expression): ts.Identifier | null {
  const u = unwrap(e)
  if (!ts.isPropertyAccessExpression(u) || u.name.text !== 'seq') return null
  const obj = unwrap(u.expression)
  return ts.isIdentifier(obj) ? obj : null
}
/** The parameter / `for..of` binding an identifier resolves to (nearest scope), else `null` (cited local arm). */
function placedBinding(id: ts.Identifier): ts.Node | null {
  for (let p: ts.Node | undefined = id.parent; p; p = p.parent) {
    if (ts.isFunctionLike(p)) {
      const q = p.parameters.find(d => ts.isIdentifier(d.name) && d.name.text === id.text)
      if (q) return q
    }
    if (ts.isForOfStatement(p) && ts.isVariableDeclarationList(p.initializer)) {
      const d = p.initializer.declarations.find(
        v => ts.isIdentifier(v.name) && v.name.text === id.text,
      )
      if (d) return d
    }
  }
  return null
}
function mentions(e: ts.Node, name: string): boolean {
  if (ts.isIdentifier(e) && e.text === name) return true
  return ts.forEachChild(e, c => mentions(c, name) || undefined) === true
}
function topLevelName(n: ts.Node, sf: ts.SourceFile): string {
  let top = n
  while (top.parent && top.parent !== sf) top = top.parent
  if (ts.isFunctionDeclaration(top) && top.name) return top.name.text
  if (ts.isVariableStatement(top)) return top.declarationList.declarations[0]!.name.getText(sf)
  if (ts.isClassDeclaration(top) && top.name) return top.name.text
  return '<module>'
}

/** `file:function` keys holding a seq-only window. */
export function seqOnlyWindows(file: string, text: string): string[] {
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true)
  type Placed = { fn: string; below: boolean; above: boolean; bounds: Set<string> }
  const placed = new Map<ts.Node, Placed>()
  const visit = (n: ts.Node): void => {
    if (
      ts.isBinaryExpression(n) &&
      (LOWER.has(n.operatorToken.kind) || UPPER.has(n.operatorToken.kind))
    ) {
      const sides: [ts.Expression, ts.Expression, boolean][] = [
        [n.left, n.right, true],
        [n.right, n.left, false],
      ]
      for (const [s, other, left] of sides) {
        const id = seqSubject(s)
        const bound = unwrap(other)
        if (!id || ts.isNumericLiteral(bound) || mentions(bound, id.text)) continue
        const at = placedBinding(id)
        if (!at) continue
        const e = placed.get(at) ?? {
          fn: topLevelName(n, sf),
          below: false,
          above: false,
          bounds: new Set(),
        }
        // subject on the left of `<` (or right of `>`) sits below the bound.
        if (LOWER.has(n.operatorToken.kind) === left) e.below = true
        else e.above = true
        e.bounds.add(bound.getText(sf).replace(/!/g, ''))
        placed.set(at, e)
      }
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  const out = new Set<string>()
  for (const e of placed.values())
    if ((e.below && e.above) || e.bounds.size >= 2) out.add(`${file}:${e.fn}`)
  return [...out]
}

const manifest = JSON.parse(readFileSync(join(ROOT, 'scripts/kernel-manifest.json'), 'utf8')) as {
  files: string[]
}
const baseline = JSON.parse(
  readFileSync(join(ROOT, 'scripts/kernel-seq-window-baseline.json'), 'utf8'),
) as {
  residuals: Record<string, string>
}

describe('kernel windows compare host event order, never completion-ordered seq alone (BH94)', () => {
  it('detector flags seq-only windows and accepts the host-window primitive', () => {
    const flagged = (body: string) => seqOnlyWindows('k.ts', body)
    // Two-sided scan window, half-open + early-return window, two distinct bounds, chronology chain of cited params.
    assert.deepEqual(
      flagged('function w(xs, a, b) { return xs.some(x => a.seq < x.seq && x.seq < b.seq) }'),
      ['k.ts:w'],
    )
    assert.deepEqual(
      flagged(
        'function g(ex, w) { if (ex.seq! > w.end.seq!) return false; const a = w.anchor.seq; return ex.seq >= a }',
      ),
      ['k.ts:g'],
    )
    assert.deepEqual(flagged('const f = (b, r, rp) => b.seq < r.seq && r.seq < rp.seq'), ['k.ts:f'])
    assert.deepEqual(
      flagged('function v(xs) { for (const x of xs) if (x.seq < 0 || x.seq > 1e9) return 1 }'),
      [],
    )
    assert.deepEqual(flagged('function o(f, r) { return f.seq < r.seq }'), [])
    assert.deepEqual(
      flagged(
        'function h(xs, c, r) { return xs.some(x => mayLieInWindow(x, c, r) && precedes(c, x)) }',
      ),
      [],
    )
  })

  it('every kernel-manifest seq-only window is an exact ticketed residual', () => {
    const files = manifest.files.filter(f => f.endsWith('.ts') && f !== PRIMITIVE)
    assert.ok(files.length > 50, 'kernel manifest lists its files')
    const found = new Set(
      files.flatMap(f => seqOnlyWindows(f, readFileSync(join(ROOT, f), 'utf8'))),
    )
    const listed = new Set(Object.keys(baseline.residuals))
    const added = [...found].filter(k => !listed.has(k)).sort()
    const stale = [...listed].filter(k => !found.has(k)).sort()
    assert.deepEqual(
      added,
      [],
      `seq-only kernel window(s): route through mayLieInWindow / precedes (${PRIMITIVE})`,
    )
    assert.deepEqual(
      stale,
      [],
      'migrated site(s): delete the stale entry from scripts/kernel-seq-window-baseline.json',
    )
    for (const [k, why] of Object.entries(baseline.residuals))
      assert.ok(/^BH\d+\b/.test(why), `${k}: residual must cite its ticket`)
  })
})
