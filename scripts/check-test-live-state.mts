/**
 * check-test-live-state: tests touch fixtures, never the repo's / host's live mutable state (TRAIN-RELIABILITY c).
 *
 * A `tests/**` fs call (read or write) whose path is rooted at the live repo (`process.cwd()`, a bare relative
 * literal, `import.meta.*`, an unbound/imported `REPO_ROOT` / `ROOT`) or home (`homedir()`, `process.env.HOME`, `~/`)
 * and names `tests/QUARANTINE.json`, `.kovo/` or `~/.config/kovo/` fails. A path rooted at anything else (mkdtemp, a
 * parameter, an unknown call) is a fixture. A test verifying the checked-in file opts in with an in-file
 * `@live-state: <reason>` comment tag (auto-discovered, no registry); a tag on a file with no live-state call fails.
 *
 *   node scripts/check-test-live-state.mts [--root <repo>]
 */
import { readdirSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript-v6'
import { unwrapExpression } from './lib/ts-unwrap-expression.mts'

const TAG = 'check-test-live-state'
/** The in-file opt-in: a `//` or `*` comment line `@live-state: <reason>`. */
const OPT_IN_RE = /^[ \t]*(?:\/\/|\*)[ \t]*@live-state:[ \t]*\S/m
const FS_CALLS = new Set([
  'readFileSync',
  'readFile',
  'existsSync',
  'copyFileSync',
  'copyFile',
  'cpSync',
  'cp',
  'writeFileSync',
  'writeFile',
  'appendFileSync',
  'rmSync',
  'rm',
  'unlinkSync',
  'renameSync',
])
const REPO = '\u0001repo/'
const HOME = '\u0001home/'
const UNKNOWN = '\u0000'

export interface LiveStateHit {
  readonly file: string
  readonly line: number
  readonly call: string
}

/** A literal path: `~/` is home, absolute or empty is not the repo, anything else is cwd-relative (the repo root). */
const literalPath = (t: string): string =>
  t.startsWith('~/') ? HOME + t.slice(2) : t === '' || t.startsWith('/') ? UNKNOWN : REPO + t

/** The path text of `e`; only its first atom (`root`) decides REPO / HOME / UNKNOWN (a fixture), later ones are raw. */
function pathText(e: ts.Expression, sf: ts.SourceFile, root = true, depth = 0): string {
  const x = unwrapExpression(e)
  const go = (y: ts.Expression, r = false): string =>
    depth > 8 ? UNKNOWN : pathText(y, sf, r && root, depth + 1)
  const lit = (t: string): string => (root ? literalPath(t) : t)
  if (ts.isStringLiteralLike(x)) return lit(x.text)
  if (ts.isTemplateExpression(x)) {
    const head = x.head.text ? lit(x.head.text) : ''
    return x.templateSpans.reduce(
      (acc, s, i) => acc + go(s.expression, i === 0 && !head) + s.literal.text,
      head,
    )
  }
  if (ts.isBinaryExpression(x) && x.operatorToken.kind === ts.SyntaxKind.PlusToken)
    return go(x.left, true) + go(x.right)
  if (ts.isBinaryExpression(x) && x.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken)
    return go(x.left, true)
  if (x.getText(sf).startsWith('import.meta.')) return REPO
  if (/^process\.env(\.HOME|\[['"]HOME['"]\])$/.test(x.getText(sf))) return HOME
  if (ts.isIdentifier(x)) {
    let init: ts.Expression | undefined
    const find = (n: ts.Node): void => {
      if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.name.text === x.text)
        init ??= n.parent.flags & ts.NodeFlags.Const && n.initializer ? n.initializer : x
      else ts.forEachChild(n, find)
    }
    find(sf)
    const bound = init && init !== x ? go(init, true) : UNKNOWN
    return bound.startsWith(UNKNOWN) && (x.text === 'REPO_ROOT' || x.text === 'ROOT') ? REPO : bound
  }
  const args = ts.isCallExpression(x) || ts.isNewExpression(x) ? [...(x.arguments ?? [])] : []
  const callee =
    ts.isCallExpression(x) || ts.isNewExpression(x) ? x.expression.getText(sf).split('.').pop() : ''
  if (callee === 'cwd') return REPO
  if (callee === 'homedir') return HOME
  if (callee === 'URL' && args.length === 2) return `${go(args[1]!, true)}/${go(args[0]!)}`
  if (
    ['join', 'resolve', 'dirname', 'fileURLToPath', 'pathToFileURL'].includes(callee ?? '') &&
    args.length > 0
  )
    return args.map((a, i) => go(a, i === 0)).join('/')
  return UNKNOWN
}

const isLiveState = (p: string): boolean => {
  const segs = p.slice(REPO.length).split('/')
  if (p.startsWith(REPO)) return segs.includes('QUARANTINE.json') || segs.includes('.kovo')
  return p.startsWith(HOME) && segs.some((s, i) => s === '.config' && segs[i + 1] === 'kovo')
}

export function findLiveStateHits(text: string, file: string): LiveStateHit[] {
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const hits: LiveStateHit[] = []
  const visit = (n: ts.Node): void => {
    if (ts.isCallExpression(n) && n.arguments.length > 0) {
      const call = n.expression.getText(sf).split('.').pop()!
      if (FS_CALLS.has(call) && isLiveState(pathText(n.arguments[0]!, sf)))
        hits.push({ file, line: sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1, call })
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return hits
}

/** Violation lines over `<root>/tests` (empty = holds). */
export function checkTestLiveState(root: string): string[] {
  const out: string[] = []
  for (const rel of readdirSync(join(root, 'tests'), { recursive: true, encoding: 'utf8' })) {
    const file = `tests/${rel.split('\\').join('/')}`
    if (!/\.[mc]?ts$/.test(file) || file.split('/').includes('node_modules')) continue
    const text = readFileSync(join(root, file), 'utf8')
    const optIn = OPT_IN_RE.test(text)
    if (!optIn && !/QUARANTINE\.json|\.kovo|kovo['"`/]/.test(text)) continue
    const hits = findLiveStateHits(text, file)
    if (optIn && hits.length === 0)
      out.push(`${file}: stale @live-state tag (no live-state call) — delete it`)
    if (!optIn)
      for (const h of hits)
        out.push(
          `${h.file}:${h.line} ${h.call}() touches live repo/host state — use a temp fixture`,
        )
  }
  return out
}

export function main(argv: readonly string[] = process.argv.slice(2)): number {
  const at = argv.indexOf('--root')
  if (argv.length !== (at === -1 ? 0 : 2) || (at !== -1 && !argv[at + 1])) {
    process.stderr.write(`Usage: node scripts/${TAG}.mts [--root <repo>]\n`)
    return 2
  }
  const violations = checkTestLiveState(
    at === -1 ? fileURLToPath(new URL('..', import.meta.url)) : resolve(argv[at + 1]!),
  )
  for (const v of violations) process.stderr.write(`FAIL [${TAG}] ${v}\n`)
  if (violations.length === 0) process.stdout.write(`${TAG}: OK\n`)
  return violations.length === 0 ? 0 : 1
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href)
  process.exit(main())
