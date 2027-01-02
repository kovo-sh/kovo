/**
 * Sign-off hygiene digest (`pending-signoffs.mts digest --base <sha> [--head <sha>] [--json]`): the ground-truth git
 * facts a read-only sign-off audit receives inline instead of re-deriving them with its own greps.
 *
 *   - `verdictUntouched`: neither verdict module (`VERDICT_FILES`) changed in `base..head`;
 *   - `kernelFilesTouched`: changed paths under `src/server/kernel/`;
 *   - `baselineFiles`: changed `scripts/*-baseline.json` ratchets;
 *   - `ossScan`: the exit verdict of the ONE public-hygiene checker (`scripts/check-no-oss-vuln-leaks.mts`, spawned
 *     as-is: its salted target list and regexes are never duplicated here). It scans the checked-out working tree, so
 *     a `--head` that is not the checkout is reported `skipped`, never a borrowed pass;
 *   - `files`: every changed path with its line count at `head` (null: deleted), and `largeFiles` (> LARGE_FILE_LINES);
 *   - `parkedTests`: every parked-test AST node in a changed `tests/**` code file: a `x.todo(..)` / `x.skip(..)` call,
 *     or an object literal passed straight to a call with a `todo` / `skip` property not initialized to literal `false`
 *     (parsed with the lazily loaded TypeScript parser only when a cheap substring prefilter hits, so string literals,
 *     template literals and comments never count);
 *   - `gauntletCasesWithoutKernelImport`: changed `scripts/lib/flash-gauntlet/cases/*.mts` files whose static imports
 *     (parsed with the TypeScript parser, loaded lazily only when such a case changed, so a route template string's
 *     embedded `import` never counts) name no `kernel` / `broker` / `prove` / `kovo` module: a mock-only gauntlet pass.
 *
 * `signoffAuditDigest` / `signoffAuditMarkdown` are pure; `collectSignoffAuditDigest` gathers the facts (one
 * `git diff`, one `git show` per changed file, one checker spawn; light
 * imports only: `kovo-dispatch.mjs` loads this module through pending-signoffs.mts, including inside worker threads). A failed git read throws (the CLI exits 1).
 */
import { spawnSync } from 'node:child_process'
import { createRequire } from 'node:module'
import type ts from 'typescript-v6'
import { fileURLToPath } from 'node:url'
import { gateGitRead } from './gate-git.mts'
import { poolOpMain } from './pool-op-main.mts'

/** Both verdict modules a sign-off audit must see untouched (the brief's kernel path and its tracked successor). */
export const VERDICT_FILES = [
  'src/server/kernel/verdict.ts',
  'src/server/verify/policy-corroboration/verdict.ts',
] as const
const KERNEL_DIR = 'src/server/kernel/'
/** Report threshold (not a cap): a changed file longer than this is listed in `largeFiles` for the auditor. */
export const LARGE_FILE_LINES = 700
const OSS_CHECKER = fileURLToPath(new URL('../check-no-oss-vuln-leaks.mts', import.meta.url))

export type ChangedFile =
  | { readonly path: string; readonly status: 'deleted'; readonly lines: null }
  | { readonly path: string; readonly status: 'changed'; readonly lines: number }

export type OssScanStatus =
  | { readonly kind: 'pass' }
  | { readonly kind: 'fail'; readonly detail: string }
  | { readonly kind: 'error'; readonly exit: number | null; readonly detail: string }
  | { readonly kind: 'skipped'; readonly reason: string }

export interface SignoffAuditDigest {
  readonly base: string
  readonly head: string
  readonly verdictUntouched: boolean
  readonly verdictFilesTouched: readonly string[]
  readonly kernelFilesTouched: number
  readonly baselineFiles: readonly string[]
  readonly ossScan: OssScanStatus
  readonly files: readonly ChangedFile[]
  readonly largeFiles: readonly { readonly path: string; readonly lines: number }[]
  readonly parkedTests: readonly ParkedTest[]
  readonly gauntletCasesWithoutKernelImport: readonly string[]
}

export interface ParkedTest {
  readonly path: string
  readonly line: number
  readonly match: string
}

/** Parked-test markers reported per AST node kind (`.todo(` call / `{ todo:` option, likewise `skip`). */
const PARKED_NAMES = new Set(['todo', 'skip'])
/** Cheap substring prefilter: only a file containing one of these is parsed (zero parser cost on clean files). */
const PARKED_PREFILTER = ['.todo(', '.skip(', 'todo:', 'skip:'] as const
const TEST_CODE_EXTS = ['.ts', '.mts', '.cts', '.tsx', '.js', '.mjs', '.cjs'] as const
const GAUNTLET_CASES_DIR = 'scripts/lib/flash-gauntlet/cases/'
/** Module-path fragments of the real confirmation runtime a gauntlet case is expected to import. */
const RUNTIME_IMPORT_FRAGMENTS = ['kernel', 'broker', 'prove', 'kovo'] as const

const isTestCode = (p: string): boolean =>
  p.startsWith('tests/') && TEST_CODE_EXTS.some(e => p.endsWith(e))
const isGauntletCase = (p: string): boolean =>
  p.startsWith(GAUNTLET_CASES_DIR) &&
  !p.slice(GAUNTLET_CASES_DIR.length).includes('/') &&
  p.endsWith('.mts')

type Unwrap = (e: ts.Expression) => ts.Expression
let tsContext: { readonly api: typeof ts; readonly unwrap: Unwrap } | undefined
/** `typescript-v6` + the shared wrapper peel, loaded once on first use and synchronously (light module imports). */
const loadTsContext = (): { readonly api: typeof ts; readonly unwrap: Unwrap } => {
  if (tsContext === undefined) {
    const require = createRequire(import.meta.url)
    const peel =
      require('./ts-unwrap-expression.mts') as typeof import('./ts-unwrap-expression.mts')
    tsContext = { api: require('typescript-v6') as typeof ts, unwrap: peel.unwrapExpression }
  }
  return tsContext
}
const loadTs = (): typeof ts => loadTsContext().api

const scriptKindOf = (api: typeof ts, path: string): ts.ScriptKind =>
  path.endsWith('.tsx')
    ? api.ScriptKind.TSX
    : /\.[cm]?js$/.test(path)
      ? api.ScriptKind.JS
      : api.ScriptKind.TS

/**
 * Every parked-test AST node in one file (1-based lines, source order); comments and string text never count. A call
 * argument is followed through `as const` / `satisfies` / parens, same-file variable bindings, spreads and `?:` branches.
 */
function parkedTestsIn(path: string, text: string): ParkedTest[] {
  if (!PARKED_PREFILTER.some(m => text.includes(m))) return []
  const api = loadTs()
  const sf = api.createSourceFile(
    path,
    text,
    api.ScriptTarget.Latest,
    true,
    scriptKindOf(api, path),
  )
  const hits = new Map<number, string>()
  const propName = (n: ts.PropertyName): string | null =>
    api.isIdentifier(n) || api.isStringLiteral(n) ? n.text : null
  // Same-file `const|let|var <name> = <expr>` bindings, so an options object bound to a variable is still seen.
  const bindings = new Map<string, ts.Expression[]>()
  const collect = (n: ts.Node): void => {
    if (api.isVariableDeclaration(n) && api.isIdentifier(n.name) && n.initializer !== undefined)
      bindings.set(n.name.text, [...(bindings.get(n.name.text) ?? []), n.initializer])
    n.forEachChild(collect)
  }
  collect(sf)
  /** Flags every `todo|skip` property an option expression can evaluate to (through wrappers, bindings, spreads). */
  const { unwrap } = loadTsContext()
  const inspectOptions = (wrapped: ts.Expression, seen: Set<ts.Node>): void => {
    const e = unwrap(wrapped)
    if (seen.has(e)) return
    seen.add(e)
    if (api.isConditionalExpression(e)) {
      inspectOptions(e.whenTrue, seen)
      return inspectOptions(e.whenFalse, seen)
    }
    if (api.isIdentifier(e)) {
      for (const init of bindings.get(e.text) ?? []) inspectOptions(init, seen)
      return
    }
    if (!api.isObjectLiteralExpression(e)) return
    for (const p of e.properties) {
      if (api.isSpreadAssignment(p)) {
        inspectOptions(p.expression, seen)
        continue
      }
      const name =
        api.isPropertyAssignment(p) || api.isShorthandPropertyAssignment(p)
          ? propName(p.name)
          : null
      if (name === null || !PARKED_NAMES.has(name)) continue
      if (api.isPropertyAssignment(p) && p.initializer.kind === api.SyntaxKind.FalseKeyword)
        continue
      hits.set(p.getStart(sf), `{ ${name}:`)
    }
  }
  const visit = (n: ts.Node): void => {
    if (api.isCallExpression(n)) {
      const callee = n.expression
      if (api.isPropertyAccessExpression(callee) && PARKED_NAMES.has(callee.name.text))
        hits.set(callee.name.getStart(sf), `.${callee.name.text}(`)
      for (const arg of n.arguments) inspectOptions(arg, new Set())
    }
    n.forEachChild(visit)
  }
  visit(sf)
  return [...hits]
    .sort(([a], [b]) => a - b)
    .map(([pos, match]) => ({ path, line: sf.getLineAndCharacterOfPosition(pos).line + 1, match }))
}

/** The static module specifiers of one TS module (top-level import/export declarations and `import x = require()`). */
function importSpecifiers(path: string, text: string): string[] {
  const api = loadTs()
  const sf = api.createSourceFile(path, text, api.ScriptTarget.Latest, false, api.ScriptKind.TS)
  return sf.statements.flatMap(st => {
    const spec =
      api.isImportDeclaration(st) || api.isExportDeclaration(st)
        ? st.moduleSpecifier
        : api.isImportEqualsDeclaration(st) && api.isExternalModuleReference(st.moduleReference)
          ? st.moduleReference.expression
          : undefined
    return spec !== undefined && api.isStringLiteral(spec) ? [spec.text] : []
  })
}

const isBaseline = (p: string): boolean =>
  p.startsWith('scripts/') &&
  !p.slice('scripts/'.length).includes('/') &&
  p.endsWith('-baseline.json')

/** Line count of a text blob (a final line without its newline still counts). */
export function countLines(text: string): number {
  if (text === '') return 0
  let n = 0
  for (let i = text.indexOf('\n'); i !== -1; i = text.indexOf('\n', i + 1)) n++
  return text.endsWith('\n') ? n : n + 1
}

/** The digest of one changed-file snapshot. Pure. */
export function signoffAuditDigest(i: {
  readonly base: string
  readonly head: string
  readonly files: readonly ChangedFile[]
  /** Text at `head` of every changed (non-deleted) file; a changed tests/** or gauntlet-case path missing here throws. */
  readonly texts: ReadonlyMap<string, string>
  readonly ossScan: OssScanStatus
}): SignoffAuditDigest {
  const files = [...i.files].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0))
  const paths = files.map(f => f.path)
  const verdictFilesTouched = VERDICT_FILES.filter(v => paths.includes(v))
  const textOf = (p: string): string => {
    const t = i.texts.get(p)
    if (t === undefined) throw new Error(`signoff digest: no head text for changed file ${p}`)
    return t
  }
  const live = files.flatMap(f => (f.status === 'changed' ? [f.path] : []))
  return {
    base: i.base,
    head: i.head,
    verdictUntouched: verdictFilesTouched.length === 0,
    verdictFilesTouched,
    kernelFilesTouched: paths.filter(p => p.startsWith(KERNEL_DIR)).length,
    baselineFiles: paths.filter(isBaseline),
    ossScan: i.ossScan,
    files,
    largeFiles: files.flatMap(f =>
      f.lines !== null && f.lines > LARGE_FILE_LINES ? [{ path: f.path, lines: f.lines }] : [],
    ),
    parkedTests: live.filter(isTestCode).flatMap(p => parkedTestsIn(p, textOf(p))),
    gauntletCasesWithoutKernelImport: live
      .filter(isGauntletCase)
      .filter(
        p =>
          !importSpecifiers(p, textOf(p)).some(s =>
            RUNTIME_IMPORT_FRAGMENTS.some(f => s.includes(f)),
          ),
      ),
  }
}

const ossLine = (s: OssScanStatus): string => {
  switch (s.kind) {
    case 'pass':
      return 'PASS'
    case 'fail':
      return `FAIL (${s.detail})`
    case 'error':
      return `ERROR exit=${s.exit ?? 'signal'} (${s.detail})`
    case 'skipped':
      return `SKIPPED (${s.reason})`
    default:
      return assertNever(s)
  }
}
function assertNever(x: never): never {
  throw new Error(`unhandled OSS scan status ${JSON.stringify(x)}`)
}

/** Compact deterministic markdown rendering of the digest. Pure. */
export function signoffAuditMarkdown(d: SignoffAuditDigest): string {
  const list = (xs: readonly string[]): string => (xs.length ? xs.join(', ') : 'none')
  return [
    `## Sign-off hygiene digest \`${d.base.slice(0, 12)}..${d.head.slice(0, 12)}\``,
    '',
    `- verdict.ts untouched: ${d.verdictUntouched ? 'yes' : `NO (${d.verdictFilesTouched.join(', ')})`}`,
    `- src/server/kernel/** files touched: ${d.kernelFilesTouched}`,
    `- scripts/*-baseline.json touched: ${list(d.baselineFiles)}`,
    `- OSS-name scan: ${ossLine(d.ossScan)}`,
    `- files > ${LARGE_FILE_LINES} lines: ${list(d.largeFiles.map(f => `${f.path} (${f.lines})`))}`,
    `- parked tests (todo/skip) in changed tests/**: ${list(d.parkedTests.map(t => `${t.path}:${t.line} \`${t.match}\``))}`,
    `- gauntlet cases with no kernel/broker/prove/kovo import (mock-only): ${list(d.gauntletCasesWithoutKernelImport)}`,
    '',
    `| file | lines at head |`,
    `| --- | --- |`,
    ...d.files.map(f => `| ${f.path} | ${f.lines ?? 'deleted'} |`),
    '',
  ].join('\n')
}

/** Run the one OSS-hygiene checker on the checkout (its exit is the verdict: 0 pass, 1 fail, else no verdict). */
function runOssScan(repoRoot: string, base: string): OssScanStatus {
  const r = spawnSync(process.execPath, [OSS_CHECKER, '--base', base], {
    cwd: repoRoot,
    encoding: 'utf8',
  })
  const tail = (r.status === 0 ? r.stdout : r.stderr).trim().split('\n')[0] ?? ''
  if (r.error) return { kind: 'error', exit: null, detail: r.error.message }
  if (r.status === 0) return { kind: 'pass' }
  if (r.status === 1 && tail.includes('FAIL')) return { kind: 'fail', detail: tail }
  return { kind: 'error', exit: r.status, detail: tail }
}

/** The two commits a digest is asked for. */
export interface SignoffRange {
  readonly base: string
  readonly head: string
}

/** Every fact of `base..head` but the OSS scan, read from git objects. Throws on a failed git read. */
export function signoffFacts(repoRoot: string, { base, head }: SignoffRange): SignoffAuditDigest {
  const raw = gateGitRead(repoRoot, ['diff', '--name-status', '--no-renames', '-z', base, head])
  const parts = raw.split('\0')
  const entries: { status: string; path: string }[] = []
  for (let i = 0; i + 1 < parts.length; i += 2)
    entries.push({ status: parts[i]!, path: parts[i + 1]! })
  const texts = new Map<string, string>()
  const files = entries.map((e): ChangedFile => {
    if (e.status === 'D') return { path: e.path, status: 'deleted', lines: null }
    const text = gateGitRead(repoRoot, ['show', `${head}:${e.path}`])
    texts.set(e.path, text)
    return { path: e.path, status: 'changed', lines: countLines(text) }
  })
  const ossScan = { kind: 'skipped', reason: 'not run with the facts' } as const
  return signoffAuditDigest({ base, head, files, texts, ossScan })
}

/**
 * Gather the facts of `base..head` in `repoRoot` and build the digest. `facts` answers `signoffFacts` where a parser is
 * (pending-signoffs.mts asks through pool-op.mts); the OSS scan has no packages and reads this checkout, so it runs here.
 */
export function collectSignoffAuditDigest(
  o: SignoffRange & { readonly repoRoot: string },
  facts: (repoRoot: string, range: SignoffRange) => SignoffAuditDigest = signoffFacts,
): SignoffAuditDigest {
  const sha = (ref: string): string =>
    gateGitRead(o.repoRoot, ['rev-parse', '--verify', `${ref}^{commit}`]).trim()
  const base = sha(o.base)
  const head = sha(o.head)
  const ossScan: OssScanStatus =
    head === sha('HEAD')
      ? runOssScan(o.repoRoot, base)
      : {
          kind: 'skipped',
          reason: `--head ${head.slice(0, 12)} is not the checked-out HEAD the checker scans`,
        }
  return { ...facts(o.repoRoot, { base, head }), ossScan }
}

poolOpMain(import.meta.url, signoffFacts)
