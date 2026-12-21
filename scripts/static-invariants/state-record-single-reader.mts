/**
 * One owner-judging reader for every owner-stamped JSON state record (QA bug-hunt 36a0da537; widens
 * dag-run-single-reader.mts): a record that names its writer by `pid` is parsed ONLY through `readStateRecord` /
 * `judgeUnreadableOwner` in `scripts/lib/state-record-read.mts`, which turn a torn or zero-length record into a typed
 * `unreadable` read judged by its writer (dead: prune or rewrite, live: hold, none: fail closed). Four readers (the
 * queue claims, the subsystem lock, housekeeping's dispatch-job holders, the fast-lane wait marker) each parsed bare:
 * one torn record threw before the owner check, nothing ever pruned it, and the reader wedged for good.
 *
 * Outside the reader module, under `scripts/`, `src/` and `worker/`: no `JSON.parse(...)` of a file read outside a
 * `try` block of its own function whose parsed value's `pid` that function reads. A file read is text from a `read*`
 * call (`readFileSync`, a local `readText` helper), passed directly or through a local binding of the same function
 * (`const text = readText(f)`); a pid read is `JSON.parse(t).pid`, `const { pid } = JSON.parse(t)`, or a binding
 * `r = JSON.parse(t)` read as `r.pid` / `r?.pid` / `r['pid']` / `const { pid } = r`. A parse inside a `try` already
 * handles the unreadable case itself; a parse of a token handed in (a parameter, an env value) reads no file.
 */
import ts from 'typescript-v6'
import type { RepoInvariant } from '../check-repo-invariants.mts'

const ROOTS = ['scripts', 'src', 'worker'] as const
const READER = 'scripts/lib/state-record-read.mts'
const PID = 'pid'
const SOURCE = /\.(?:m?ts|m?js)$/

const isScanned = (rel: string): boolean =>
  SOURCE.test(rel) &&
  !rel.endsWith('.d.ts') &&
  rel !== READER &&
  !rel.startsWith('scripts/static-invariants/')

const isJsonParse = (n: ts.Node): n is ts.CallExpression =>
  ts.isCallExpression(n) &&
  ts.isPropertyAccessExpression(n.expression) &&
  ts.isIdentifier(n.expression.expression) &&
  n.expression.expression.text === 'JSON' &&
  n.expression.name.text === 'parse'

const isWrapper = (n: ts.Node): n is ts.Expression & { readonly expression: ts.Expression } =>
  ts.isAsExpression(n) ||
  ts.isParenthesizedExpression(n) ||
  ts.isNonNullExpression(n) ||
  ts.isSatisfiesExpression(n) ||
  ts.isTypeAssertionExpression(n)

/** `n` with `as` / parentheses / `!` / `satisfies` peeled off. */
function unwrap(n: ts.Expression): ts.Expression {
  let e = n
  while (isWrapper(e)) e = e.expression
  return e
}

/** The outermost wrapper around `n` (`(JSON.parse(t) as R)` for `JSON.parse(t)`). */
function outermost(n: ts.Node): ts.Node {
  let e = n
  while (e.parent !== undefined && isWrapper(e.parent)) e = e.parent
  return e
}

const bindsPid = (b: ts.BindingName): boolean =>
  ts.isObjectBindingPattern(b) &&
  b.elements.some(e => {
    const key = e.propertyName ?? e.name
    return (ts.isIdentifier(key) || ts.isStringLiteral(key)) && key.text === PID
  })

/** `x.pid`, `x?.pid` or `x['pid']`, with `x` the expression read. */
function pidReadOf(n: ts.Node): ts.Expression | null {
  if (ts.isPropertyAccessExpression(n) && n.name.text === PID) return n.expression
  if (
    ts.isElementAccessExpression(n) &&
    ts.isStringLiteralLike(n.argumentExpression) &&
    n.argumentExpression.text === PID
  )
    return n.expression
  return null
}

/** The innermost function-like node (or the file) containing `n`, and whether a `try` block lies between them. */
function scopeOf(n: ts.Node): { scope: ts.Node; inTry: boolean } {
  let inTry = false
  let child: ts.Node = n
  for (let p = n.parent; p !== undefined; child = p, p = p.parent) {
    if (ts.isTryStatement(p) && p.tryBlock === child) inTry = true
    if (ts.isFunctionLike(p) || ts.isSourceFile(p)) return { scope: p, inTry }
  }
  return { scope: n.getSourceFile(), inTry }
}

/** Does `scope` read the `pid` of the local binding `name`? */
function readsPidOf(scope: ts.Node, name: string): boolean {
  let found = false
  const visit = (n: ts.Node): void => {
    if (found) return
    const base = pidReadOf(n)
    if (base !== null) {
      const e = unwrap(base)
      if (ts.isIdentifier(e) && e.text === name) found = true
    }
    if (ts.isVariableDeclaration(n) && n.initializer !== undefined && bindsPid(n.name)) {
      const e = unwrap(n.initializer)
      if (ts.isIdentifier(e) && e.text === name) found = true
    }
    ts.forEachChild(n, visit)
  }
  visit(scope)
  return found
}

/** A call of a `read*` function (`readFileSync(...)`, `fs.readFileSync(...)`, `readText(...)`). */
function isReadCall(n: ts.Expression): boolean {
  const e = unwrap(n)
  if (!ts.isCallExpression(e)) return false
  const callee = e.expression
  const name = ts.isIdentifier(callee)
    ? callee.text
    : ts.isPropertyAccessExpression(callee)
      ? callee.name.text
      : ''
  return name.startsWith('read')
}

/** Is `arg` file text: a `read*` call, or a local of `scope` declared or assigned from one? */
function isFileText(arg: ts.Expression, scope: ts.Node): boolean {
  if (isReadCall(arg)) return true
  const e = unwrap(arg)
  if (!ts.isIdentifier(e)) return false
  let found = false
  const visit = (n: ts.Node): void => {
    if (found) return
    if (
      ts.isVariableDeclaration(n) &&
      ts.isIdentifier(n.name) &&
      n.name.text === e.text &&
      n.initializer !== undefined
    )
      found = isReadCall(n.initializer)
    else if (
      ts.isBinaryExpression(n) &&
      n.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
      ts.isIdentifier(n.left) &&
      n.left.text === e.text
    )
      found = isReadCall(n.right)
    ts.forEachChild(n, visit)
  }
  visit(scope)
  return found
}

/** Is the value of this `JSON.parse` call read for its `pid` in `scope`? */
function parsesOwnerRecord(call: ts.CallExpression, scope: ts.Node): boolean {
  const top = outermost(call)
  const parent = top.parent
  if (pidReadOf(parent) !== null) return true
  if (ts.isVariableDeclaration(parent) && parent.initializer === top) {
    if (bindsPid(parent.name)) return true
    return ts.isIdentifier(parent.name) && readsPidOf(scope, parent.name.text)
  }
  if (
    ts.isBinaryExpression(parent) &&
    parent.right === top &&
    parent.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
    ts.isIdentifier(parent.left)
  )
    return readsPidOf(scope, parent.left.text)
  return false
}

/** `line: rule` for every bare owner-record parse of one parsed source file. */
function violations(sf: ts.SourceFile): string[] {
  const out: string[] = []
  const visit = (n: ts.Node): void => {
    if (isJsonParse(n)) {
      const { scope, inTry } = scopeOf(n)
      const [arg] = n.arguments
      if (!inTry && arg !== undefined && isFileText(arg, scope) && parsesOwnerRecord(n, scope)) {
        const line = sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
        out.push(
          `${line}: bare JSON.parse of an owner-stamped record (its pid is read) outside ${READER} ` +
            '(use readStateRecord + judgeUnreadableOwner)',
        )
      }
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

const READER_OK = `export function readStateRecord(path, decode) {
  const text = readFileSync(path, 'utf8')
  const v = JSON.parse(text)
  return { kind: 'parsed', value: decode(v), pid: v.pid }
}
`

export const invariant: RepoInvariant = {
  id: 'state-record-single-reader',
  description: `owner-stamped JSON state records are parsed only through readStateRecord (${READER})`,
  check(ctx) {
    const out: string[] = []
    for (const root of ROOTS) {
      if (!ctx.exists(root)) continue
      for (const rel of ctx.files(root)) {
        if (!isScanned(rel)) continue
        const text = ctx.read(rel)
        if (!text.includes('JSON.parse') || !text.includes(PID)) continue
        for (const v of violations(ctx.sourceFile(rel))) out.push(`${rel}:${v}`)
      }
    }
    return out
  },
  fixtures: {
    clean: {
      [READER]: READER_OK,
      'scripts/lib/claims.mts':
        "import { readStateRecord } from './state-record-read.mts'\n" +
        'const read = readStateRecord(file, decodeReservation)\n' +
        "if (read.kind === 'parsed') use(read.value.pid)\n",
      'scripts/lib/lock.mts':
        'function readOwner(file) {\n' +
        "  try { const o = JSON.parse(readFileSync(file, 'utf8')); return o.pid } catch { return null }\n" +
        '}\n',
      'scripts/report.mts': "const doc = JSON.parse(readFileSync(path, 'utf8'))\nuse(doc.rows)\n",
      'scripts/lib/merge-lock.mjs':
        'export function holdsToken(lockDir, encoded) {\n' +
        '  const token = JSON.parse(encoded)\n' +
        '  return token.pid === readOwner(lockDir).pid\n' +
        '}\n',
    },
    violating: {
      [READER]: READER_OK,
      'scripts/lib/claims.mts':
        'function readReservation(file) {\n' +
        "  const r = JSON.parse(readFileSync(file, 'utf8')) as Partial<Stored>\n" +
        '  if (!Number.isInteger(r?.pid)) throw new Error(file)\n' +
        '  return r\n' +
        '}\n',
      'scripts/housekeeping.mts':
        "const { pid, owner } = JSON.parse(readFileSync(join(dir, name), 'utf8'))\n",
      'scripts/lib/wait.mts':
        "const text = readIfPresent(file)\nlet raw\nraw = JSON.parse(text)\nif (raw['pid'] > 0) use(raw)\n",
    },
  },
}
