/**
 * One reading of the wire (`council-wire-semantics` M5). Two shapes bring a second reading back:
 *  - `second-declaration`: a function named like a canonical reader ({@link HOMES}) declared outside its home module,
 *    anywhere under `src/server` (kernel and host) or `worker`. The kernel's four older readers that share a name but
 *    answer another question are listed in {@link DISTINCT} (shrink-only: a stale row fails); the two sealed
 *    `writeAccepted` readers among them must still call `exchangeIsPostRedirectGet`, the canonical PRG reading.
 *  - `raw-status-class`: a hand-rolled HTTP status class in the migrated host files ({@link inScope}): a status compared
 *    with a status literal, a `case 401:`, `[401, 403].includes(s)` / `new Set([401, 403])`, or `status / 100`. A bare
 *    number misses a login redirect, a `207`, and a refusal inside a `200` envelope; `protocol/wire-outcome.ts` reads all
 *    three. `===` / `!==` with one status of {@link EXACT_STATUSES} names one wire shape, never a class, and stays legal.
 *
 * Residual heuristic (debt): it recognizes a status by its spelling (`s`, `st`, `*status`, `*statusCode`), because recorded
 * DTOs persist a bare number. Delete `raw-status-class` once those DTOs carry a wire observation instead.
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'

const SERVER = 'src/server'
const OUTCOME = `${SERVER}/protocol/wire-outcome.ts`
const FIRST_SIGHT = `${SERVER}/kernel/support/first-sight.ts`
/** Each canonical reader and the one module that declares it. */
const HOMES: ReadonlyMap<string, string> = new Map([
  ['foldOutcome', OUTCOME],
  ['writeAccepted', OUTCOME],
  ['authDenialOf', OUTCOME],
  ['requestPayloadOf', `${SERVER}/protocol/wire-payload.ts`],
  ['canonicalRouteKeyOf', `${SERVER}/core/url/lead-operation-key.ts`],
  ['namesHandle', FIRST_SIGHT],
])

/** A kernel reader that shares a canonical name; `delegate`: the canonical reading it must still call. */
interface DistinctReader {
  readonly file: string
  readonly name: string
  readonly rests:
    | { readonly kind: 'delegates'; readonly to: string }
    | { readonly kind: 'typed_leaf' }
}
const PRG = { kind: 'delegates', to: 'exchangeIsPostRedirectGet' } as const
const TYPED_LEAF = { kind: 'typed_leaf' } as const
const DISTINCT: readonly DistinctReader[] = [
  // Sealed write acceptance: the canonical PRG reading over custody arms.
  { file: `${SERVER}/kernel/causal/principal-echo.ts`, name: 'writeAccepted', rests: PRG },
  {
    file: `${SERVER}/kernel/oracles/protocol-state-readback.ts`,
    name: 'writeAccepted',
    rests: PRG,
  },
  // Whole-leaf equality of one decoded codec value, never a scan of a text plane.
  {
    file: `${SERVER}/kernel/causal/rehome-collection-value.ts`,
    name: 'namesHandle',
    rests: TYPED_LEAF,
  },
  { file: `${SERVER}/kernel/causal/linked-existence.ts`, name: 'namesHandle', rests: TYPED_LEAF },
]

const SCOPED_DIRS = [`${SERVER}/verify/policy-corroboration`, `${SERVER}/verify/leads`] as const
const ORCHESTRATION = `${SERVER}/orchestration`
/** The migrated host files; the rest of `orchestration/` holds UI and retest-config status literals. */
const inScope = (rel: string): boolean =>
  SCOPED_DIRS.some(d => rel.startsWith(`${d}/`)) ||
  rel === `${ORCHESTRATION}/run-session-leads.ts` ||
  rel.startsWith(`${ORCHESTRATION}/judged-`)

/** `204` (no content) and `302` / `303` (method-rewriting redirects): one wire shape each. */
const EXACT_STATUSES: ReadonlySet<number> = new Set([204, 302, 303])
const EQUALITY: ReadonlySet<ts.SyntaxKind> = new Set([
  ts.SyntaxKind.EqualsEqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsEqualsToken,
  ts.SyntaxKind.EqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsToken,
])
const ORDER: ReadonlySet<ts.SyntaxKind> = new Set([
  ts.SyntaxKind.LessThanToken,
  ts.SyntaxKind.LessThanEqualsToken,
  ts.SyntaxKind.GreaterThanToken,
  ts.SyntaxKind.GreaterThanEqualsToken,
])

/** `n` without parentheses, `!`, `as` and `satisfies`. */
function bare(n: ts.Expression): ts.Expression {
  let e = n
  while (
    ts.isParenthesizedExpression(e) ||
    ts.isNonNullExpression(e) ||
    ts.isAsExpression(e) ||
    ts.isSatisfiesExpression(e)
  )
    e = e.expression
  return e
}
function isStatus(n: ts.Expression): boolean {
  const e = bare(n)
  const name = ts.isIdentifier(e) ? e.text : ts.isPropertyAccessExpression(e) ? e.name.text : ''
  if (ts.isIdentifier(e) && (name === 's' || name === 'st')) return true
  const lower = name.toLowerCase()
  return lower.endsWith('status') || lower.endsWith('statuscode')
}
/** The HTTP status (or the `600` upper bound) a numeric literal spells, else `null`. */
function statusLiteral(n: ts.Expression): number | null {
  const e = bare(n)
  if (!ts.isNumericLiteral(e)) return null
  const v = Number(e.text)
  return Number.isInteger(v) && v >= 100 && v <= 600 ? v : null
}
const isDenialLiteral = (n: ts.Expression): boolean => {
  const v = statusLiteral(n)
  return v === 401 || v === 403
}

function isRawStatusClass(n: ts.Node): boolean {
  if (ts.isBinaryExpression(n)) {
    const op = n.operatorToken.kind
    if (op === ts.SyntaxKind.SlashToken) return isStatus(n.left) && statusLiteral(n.right) === 100
    if (!EQUALITY.has(op) && !ORDER.has(op)) return false
    const literal = isStatus(n.left)
      ? statusLiteral(n.right)
      : isStatus(n.right)
        ? statusLiteral(n.left)
        : null
    return literal !== null && !(EQUALITY.has(op) && EXACT_STATUSES.has(literal))
  }
  if (ts.isCaseClause(n))
    return isStatus(n.parent.parent.expression) && statusLiteral(n.expression) !== null
  // A list holding a denial status beside other statuses is a status set, whatever reads it.
  return (
    ts.isArrayLiteralExpression(n) &&
    n.elements.length > 1 &&
    n.elements.every(e => statusLiteral(e) !== null) &&
    n.elements.some(isDenialLiteral)
  )
}

/** The name a function-valued declaration binds (`function x`, `const x = () =>`, `x() {}`), else `null`. */
function declaredFunction(n: ts.Node): string | null {
  if (ts.isFunctionDeclaration(n) || ts.isMethodDeclaration(n))
    return n.name !== undefined && ts.isIdentifier(n.name) ? n.name.text : null
  if (!ts.isVariableDeclaration(n) || !ts.isIdentifier(n.name) || !n.initializer) return null
  const init = bare(n.initializer)
  return ts.isArrowFunction(init) || ts.isFunctionExpression(init) ? n.name.text : null
}
function calls(n: ts.Node, callee: string): boolean {
  if (ts.isCallExpression(n) && ts.isIdentifier(n.expression) && n.expression.text === callee)
    return true
  return ts.forEachChild(n, c => (calls(c, callee) ? true : undefined)) ?? false
}

function check(ctx: RepoInvariantContext): string[] {
  const out: string[] = []
  const declared = new Set<string>()
  const scan = (rel: string): void => {
    const scoped = inScope(rel)
    const text = ctx.read(rel)
    if (!scoped && ![...HOMES.keys()].some(name => text.includes(name))) return
    const sf = ctx.sourceFile(rel)
    const at = (n: ts.Node): string =>
      `${rel}:${sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1}`
    const visit = (n: ts.Node): void => {
      const name = declaredFunction(n)
      const home = name === null ? undefined : HOMES.get(name)
      if (name !== null && home !== undefined) {
        declared.add(`${rel} ${name}`)
        const distinct = DISTINCT.find(d => d.file === rel && d.name === name)
        if (distinct === undefined && rel !== home)
          out.push(
            `${at(n)} second-declaration: \`${name}\` is declared in ${home}; import it, or name a different question`,
          )
        if (distinct?.rests.kind === 'delegates' && !calls(n, distinct.rests.to))
          out.push(`${at(n)} second-declaration: \`${name}\` no longer calls ${distinct.rests.to}`)
      }
      if (scoped && isRawStatusClass(n))
        out.push(
          `${at(n)} raw-status-class: \`${n.getText(sf).split('\n', 1)[0]!}\` classifies a bare status; ` +
            `read the exchange through ${OUTCOME} (foldOutcome, authDenialOf, writeAccepted, foldStatus)`,
        )
      ts.forEachChild(n, visit)
    }
    visit(sf)
  }
  for (const root of [SERVER, 'worker'])
    if (ctx.exists(root))
      for (const rel of ctx.files(root))
        if (rel.endsWith('.ts') && !rel.endsWith('.d.ts')) scan(rel)
  for (const [name, home] of HOMES)
    if (!declared.has(`${home} ${name}`))
      out.push(`${home}: the canonical \`${name}\` is not declared here (fail closed)`)
  for (const d of DISTINCT)
    if (!declared.has(`${d.file} ${d.name}`))
      out.push(`${d.file}: stale DISTINCT row: \`${d.name}\` is gone; drop the row`)
  return out
}

const declarationOf = (d: DistinctReader): string =>
  d.rests.kind === 'delegates'
    ? `export function ${d.name}(ex) {\n  return ${d.rests.to}(ex)\n}\n`
    : `export const ${d.name} = (leaf, h) => String(leaf.value) === String(h.value)\n`
const HOME_FILES: Record<string, string> = {}
for (const [name, home] of HOMES)
  HOME_FILES[home] = `${HOME_FILES[home] ?? ''}export function ${name}(x) {\n  return x\n}\n`
const LEADS = `${SERVER}/verify/leads/admission.ts`
const CLEAN: Readonly<Record<string, string>> = {
  ...HOME_FILES,
  ...Object.fromEntries(DISTINCT.map(d => [d.file, declarationOf(d)])),
  [LEADS]: [
    "import { authDenialOf, foldOutcome } from '../../protocol/wire-outcome.ts'",
    "export const isDenied = f => authDenialOf(foldOutcome(f)).kind === 'denied'",
    'export const isRewritingRedirect = f => f.status === 302 || f.status === 303',
    'export const big = xs => xs.length > 200',
    '',
  ].join('\n'),
  // Outside the migrated files: a UI label.
  [`${ORCHESTRATION}/run-board-posts.ts`]:
    "export const label = status => (status === 429 ? 'HTTP 429 rate limiting' : '')\n",
}

export const invariant: RepoInvariant = {
  id: 'canonical-wire-semantics',
  description:
    'one declaration per canonical wire reader (kernel and host), and no hand-rolled status class in migrated host files',
  check,
  fixtures: {
    clean: CLEAN,
    violating: {
      ...CLEAN,
      [LEADS]: [
        'const isDenied = s => s === 401 || s === 403',
        'const is2xx = f => f.status >= 200 && 300 > f.status',
        'const denials = new Set([401, 403])',
        'const band = r => Math.floor(r.statusCode / 100)',
        'const authDenialOf = o => o.denied',
        '',
      ].join('\n'),
      [`${SERVER}/kernel/causal/principal-echo.ts`]:
        'export function writeAccepted(ex) {\n  return ex.status < 400\n}\n',
    },
  },
}
