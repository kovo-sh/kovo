/**
 * check-plain-object-wire-keys — shrink-only AST ratchet against plain-`{}` dictionaries keyed by runtime strings.
 *
 * The failure class (3rd structural hit): a wire-derived header / query / form name is used as a key on a plain
 * object literal. `out['__proto__'] = v` hits the `Object.prototype.__proto__` setter (the field silently vanishes),
 * `'constructor' in out` / `out['toString']` see inherited members, so a wire field named after an
 * `Object.prototype` property never round-trips byte-exact. Key provenance is not decidable syntactically, so the
 * rule is universal (no name wordlist): any binding initialised to an empty object literal (`const out = {}`, typed
 * or cast) that is then indexed with a non-literal key (`out[k]`, `out[k] = v`) or probed with `k in out` inside
 * its declaring scope is one site. Fix by accumulating into a `Map` (then `Object.fromEntries`, whose
 * CreateDataProperty semantics keep `__proto__` an own key) or `Object.create(null)` with `Object.hasOwn` probes.
 *
 * Parser-only (`ts.createSourceFile`, no typecheck) over every non-test `src/server/**\/*.ts`. The one ledger of
 * pre-existing debt is `scripts/plain-object-wire-keys-baseline.json` (`no-plain-object-wire-key-fold` reads it too).
 * It pins each site exactly: file, enclosing symbol, binding and every runtime-key use (`out[k] =`, `out[k]`,
 * `k in out`). A site no pin holds, or a new use of a pinned one, fails closed (exit 1), so a new fold never hides
 * behind the fix of an older one in the same file. `--write-baseline` initialises a missing baseline or drops retired
 * pins, and refuses while any site is unpinned. A missing baseline (without `--write-baseline`) exits 2.
 *
 * Confirmation-kernel files (`src/server/kernel/**`, `src/server/proof-kernel/**` and every
 * `scripts/kernel-manifest.json` file) can never be pinned: a pin on one fails, and holds nothing.
 *
 *   node scripts/check-plain-object-wire-keys.mts [--json] [--root <dir>] [--write-baseline]
 */
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join, relative, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript-v6'
import { loadKernelManifestStrict } from './kernel-manifest-membership.ts'
import { unwrapExpression } from './lib/ts-unwrap-expression.mts'

const TAG = 'check-plain-object-wire-keys'
export const BASELINE_REL = 'scripts/plain-object-wire-keys-baseline.json'
const SCAN_DIR = 'src/server'
const KERNEL_DIRS = ['src/server/kernel/', 'src/server/proof-kernel/'] as const
const GUIDANCE =
  'accumulate runtime-keyed fields in a Map (Object.fromEntries at the edge) or Object.create(null) + Object.hasOwn'

/** One ledger entry: the exact identity of a site, free of line numbers so unrelated edits never move it. */
export interface FoldPin {
  readonly file: string
  /** Dotted chain of the enclosing named declarations (`<module>` at top level). */
  readonly symbol: string
  readonly binding: string
  /** Every runtime-key use, sorted, repeats kept: `out[k] =` (assignment), `out[k]` (any other access), `k in out`. */
  readonly uses: readonly string[]
}

export interface PlainObjectKeySite extends FoldPin {
  readonly line: number
  /** Start offset of the declaration in the file text. */
  readonly pos: number
}

export interface PlainObjectKeysReport {
  ok: boolean
  scannedFiles: number
  current: number
  /** Sites no pin holds (the failure). */
  grown: readonly PlainObjectKeySite[]
  /** Pins whose site is gone or lost a use (shrink with `--write-baseline`). */
  shrunk: readonly FoldPin[]
  /** Pins on confirmation-kernel files: always a failure (`--write-baseline` drops them). */
  kernelPins: readonly FoldPin[]
  wroteBaseline?: string
}

const isTestFile = (rel: string): boolean =>
  /\.(?:test|spec)\.ts$/.test(rel) || /(?:^|\/)(?:__tests__|tests?)\//.test(rel)

function listServerTsFiles(rootDir: string): string[] {
  const out: string[] = []
  const walk = (dir: string): void => {
    for (const ent of readdirSync(dir, { withFileTypes: true })) {
      if (ent.name === 'node_modules' || ent.name.startsWith('.')) continue
      const abs = join(dir, ent.name)
      if (ent.isDirectory()) walk(abs)
      else if (ent.isFile() && ent.name.endsWith('.ts')) {
        const rel = relative(rootDir, abs).split('\\').join('/')
        if (!isTestFile(rel)) out.push(rel)
      }
    }
  }
  const base = join(rootDir, SCAN_DIR)
  if (existsSync(base)) walk(base)
  return out.sort()
}

const unwrap = unwrapExpression

/** A key whose value is fixed in source (never a runtime / wire string). */
function isLiteralKey(expr: ts.Expression): boolean {
  const e = unwrap(expr)
  return (
    ts.isStringLiteral(e) ||
    ts.isNoSubstitutionTemplateLiteral(e) ||
    ts.isNumericLiteral(e) ||
    (ts.isPrefixUnaryExpression(e) && ts.isNumericLiteral(e.operand))
  )
}

const isNamed = (expr: ts.Expression, name: string): boolean => {
  const e = unwrap(expr)
  return ts.isIdentifier(e) && e.text === name
}

const isAssigned = (node: ts.ElementAccessExpression): boolean =>
  ts.isBinaryExpression(node.parent) &&
  node.parent.left === node &&
  node.parent.operatorToken.kind >= ts.SyntaxKind.FirstAssignment &&
  node.parent.operatorToken.kind <= ts.SyntaxKind.LastAssignment

/** Every use in `scope` that indexes / probes binding `name` with a non-literal key, sorted. */
function dynamicKeyUses(scope: ts.Node, name: string): string[] {
  const uses: string[] = []
  const textOf = (n: ts.Node): string => n.getText().replace(/\s+/g, ' ')
  const visit = (node: ts.Node): void => {
    if (
      ts.isElementAccessExpression(node) &&
      isNamed(node.expression, name) &&
      !isLiteralKey(node.argumentExpression)
    )
      uses.push(`${name}[${textOf(node.argumentExpression)}]${isAssigned(node) ? ' =' : ''}`)
    else if (
      ts.isBinaryExpression(node) &&
      node.operatorToken.kind === ts.SyntaxKind.InKeyword &&
      isNamed(node.right, name) &&
      !ts.isPrivateIdentifier(node.left) &&
      !isLiteralKey(node.left)
    )
      uses.push(`${textOf(node.left)} in ${name}`)
    ts.forEachChild(node, visit)
  }
  visit(scope)
  return uses.sort()
}

/** Dotted names of the declarations enclosing `node`, outermost first. */
function enclosingSymbol(node: ts.Node): string {
  const names: string[] = []
  for (let n: ts.Node | undefined = node.parent; n; n = n.parent) {
    if (ts.isConstructorDeclaration(n)) names.unshift('constructor')
    else if (
      (ts.isFunctionLike(n) ||
        ts.isClassLike(n) ||
        ts.isVariableDeclaration(n) ||
        ts.isPropertyAssignment(n) ||
        ts.isPropertyDeclaration(n) ||
        ts.isModuleDeclaration(n)) &&
      n.name !== undefined
    )
      names.unshift(n.name.getText().replace(/\s+/g, ' '))
  }
  return names.join('.') || '<module>'
}

/** Pure per-file scan. */
export function scanSource(rel: string, text: string): PlainObjectKeySite[] {
  if (!text.includes('{}')) return []
  const sf = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const out: PlainObjectKeySite[] = []
  const visit = (node: ts.Node): void => {
    if (
      ts.isVariableDeclaration(node) &&
      ts.isIdentifier(node.name) &&
      node.initializer !== undefined
    ) {
      const init = unwrap(node.initializer)
      // VariableDeclaration -> VariableDeclarationList -> statement -> enclosing block / source file.
      const scope = node.parent.parent.parent
      if (ts.isObjectLiteralExpression(init) && init.properties.length === 0) {
        const uses = dynamicKeyUses(scope, node.name.text)
        const pos = node.getStart(sf)
        if (uses.length > 0)
          out.push({
            file: rel,
            line: sf.getLineAndCharacterOfPosition(pos).line + 1,
            pos,
            symbol: enclosingSymbol(node),
            binding: node.name.text,
            uses,
          })
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return out
}

export function scanRepo(rootDir: string): { files: number; sites: PlainObjectKeySite[] } {
  const files = listServerTsFiles(rootDir)
  return {
    files: files.length,
    sites: files.flatMap(rel => scanSource(rel, readFileSync(join(rootDir, rel), 'utf8'))),
  }
}

/** Whether a repo-relative path is confirmation-kernel code, which the ledger may never pin. */
export function kernelMembership(rootDir: string): (rel: string) => boolean {
  const { files } = loadKernelManifestStrict(rootDir)
  return rel => files.has(rel) || KERNEL_DIRS.some(dir => rel.startsWith(dir))
}

const isText = (v: unknown): v is string => typeof v === 'string' && v.length > 0

function isPinBody(v: unknown): v is Omit<FoldPin, 'file'> {
  if (typeof v !== 'object' || v === null) return false
  const { symbol, binding, uses } = v as Record<string, unknown>
  return (
    isText(symbol) &&
    isText(binding) &&
    Array.isArray(uses) &&
    uses.length > 0 &&
    uses.every(isText)
  )
}

/** The ledger's pins, split so a kernel pin can never hold a site. Throws on any other shape (fail closed). */
export function parseBaseline(
  text: string,
  isKernel: (rel: string) => boolean,
): { pins: FoldPin[]; kernelPins: FoldPin[] } {
  const doc = JSON.parse(text) as { version?: unknown; folds?: unknown } | null
  const folds = doc?.folds
  if (
    doc?.version !== 2 ||
    typeof folds !== 'object' ||
    folds === null ||
    !Object.values(folds).every(v => Array.isArray(v) && v.length > 0 && v.every(isPinBody))
  )
    throw new Error(
      `${BASELINE_REL}: malformed baseline (want { version: 2, folds: { [file]: { symbol, binding, uses }[] } })`,
    )
  const all = Object.entries(folds as Record<string, Omit<FoldPin, 'file'>[]>).flatMap(
    ([file, pins]) => pins.map(p => ({ ...p, file })),
  )
  return { pins: all.filter(p => !isKernel(p.file)), kernelPins: all.filter(p => isKernel(p.file)) }
}

/** Whether `uses` is a sub-multiset of `pinned`: a second identical fold needs its own pinned use. */
function usesWithin(uses: readonly string[], pinned: readonly string[]): boolean {
  const left = [...pinned]
  return uses.every(u => {
    const at = left.indexOf(u)
    if (at >= 0) left.splice(at, 1)
    return at >= 0
  })
}

/**
 * Matches sites to pins one to one: same file, symbol and binding, and no use the pin does not list. Exact matches
 * are taken first, so a site that lost a use never takes the pin of an unchanged namesake.
 */
export function matchPins(
  sites: readonly PlainObjectKeySite[],
  pins: readonly FoldPin[],
): { held: PlainObjectKeySite[]; unpinned: PlainObjectKeySite[]; stale: FoldPin[] } {
  const keyOf = (p: FoldPin): string => JSON.stringify([p.file, p.symbol, p.binding])
  const free = new Map<string, FoldPin[]>()
  for (const p of pins) free.set(keyOf(p), [...(free.get(keyOf(p)) ?? []), p])
  const held = new Set<PlainObjectKeySite>()
  const stale: FoldPin[] = []
  for (const exact of [true, false])
    for (const s of sites) {
      if (held.has(s)) continue
      const candidates = free.get(keyOf(s)) ?? []
      const at = candidates.findIndex(
        p => usesWithin(s.uses, p.uses) && (!exact || p.uses.length === s.uses.length),
      )
      if (at < 0) continue
      held.add(s)
      const [pin] = candidates.splice(at, 1)
      if (!exact) stale.push(pin!)
    }
  return {
    held: [...held],
    unpinned: sites.filter(s => !held.has(s)),
    stale: [...stale, ...[...free.values()].flat()],
  }
}

function writeBaselineFile(path: string, sites: readonly PlainObjectKeySite[]): void {
  const folds = new Map<string, Omit<FoldPin, 'file'>[]>()
  for (const { file, symbol, binding, uses } of sites)
    folds.set(file, [...(folds.get(file) ?? []), { symbol, binding, uses }])
  const doc = {
    version: 2,
    generator: `node scripts/${TAG}.mts --write-baseline`,
    description:
      'Shrink-only exact pins (enclosing symbol, binding, runtime-key uses) of pre-existing plain-{} dictionaries ' +
      'indexed or `in`-probed with runtime keys (wire header / query / form names collide with Object.prototype: ' +
      `__proto__, constructor, toString). Never a confirmation-kernel file. New sites fail; ${GUIDANCE}.`,
    folds: Object.fromEntries(folds),
  }
  writeFileSync(path, `${JSON.stringify(doc, null, 2)}\n`)
}

/** The baseline file is absent (exit 2): a deleted ratchet is a usage error, never a silent pass. */
class BaselineMissing extends Error {}

export function runCheck(opts: { rootDir: string; writeBaseline: boolean }): PlainObjectKeysReport {
  const rootDir = resolve(opts.rootDir)
  const baselinePath = resolve(rootDir, BASELINE_REL)
  const { files, sites } = scanRepo(rootDir)
  const isKernel = kernelMembership(rootDir)
  const initializing = opts.writeBaseline && !existsSync(baselinePath)
  if (!initializing && !existsSync(baselinePath))
    throw new BaselineMissing(
      `${BASELINE_REL}: baseline missing (initialize with --write-baseline)`,
    )
  const { pins, kernelPins } = initializing
    ? { pins: sites.filter(s => !isKernel(s.file)), kernelPins: [] }
    : parseBaseline(readFileSync(baselinePath, 'utf8'), isKernel)
  const { unpinned: grown, stale: shrunk } = matchPins(sites, pins)
  const report: PlainObjectKeysReport = {
    ok: grown.length === 0 && (kernelPins.length === 0 || opts.writeBaseline),
    scannedFiles: files,
    current: sites.length,
    grown,
    shrunk,
    kernelPins,
  }
  if (opts.writeBaseline && report.ok && (initializing || shrunk.length + kernelPins.length > 0)) {
    writeBaselineFile(baselinePath, sites)
    report.wroteBaseline = BASELINE_REL
  }
  return report
}

function parseArgs(argv: readonly string[]): {
  json: boolean
  writeBaseline: boolean
  root: string | null
} {
  const out = { json: false, writeBaseline: false, root: null as string | null }
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]
    if (arg === '--json') out.json = true
    else if (arg === '--write-baseline') out.writeBaseline = true
    else if (arg === '--root') {
      const next = argv[i + 1]
      if (next === undefined || next.startsWith('--')) throw new Error('--root needs a value')
      out.root = next
      i += 1
    } else throw new Error(`unknown argument: ${arg}`)
  }
  return out
}

interface CheckIo {
  readonly stdout: (text: string) => void
  readonly stderr: (text: string) => void
}

const PROCESS_IO: CheckIo = {
  stdout: text => void process.stdout.write(text),
  stderr: text => void process.stderr.write(text),
}

/** Exit code: 0 pass, 1 failed ratchet, 2 usage or missing baseline. */
export function runCli(argv: readonly string[], io: CheckIo): number {
  let opts: ReturnType<typeof parseArgs>
  try {
    opts = parseArgs(argv)
  } catch (err) {
    io.stderr(`${TAG}: ${(err as Error).message}\n`)
    io.stderr(`Usage: node scripts/${TAG}.mts [--json] [--root <dir>] [--write-baseline]\n`)
    return 2
  }
  const repoRoot = resolve(fileURLToPath(new URL('..', import.meta.url)))
  let report: PlainObjectKeysReport
  try {
    report = runCheck({ rootDir: opts.root ?? repoRoot, writeBaseline: opts.writeBaseline })
  } catch (err) {
    io.stderr(`${TAG}: FAIL ${(err as Error).message}\n`)
    return err instanceof BaselineMissing ? 2 : 1
  }
  if (opts.json) io.stdout(`${JSON.stringify(report, null, 2)}\n`)
  else {
    for (const s of report.grown)
      io.stderr(
        `FAIL [${TAG}] ${s.file}:${s.line} plain {} \`${s.binding}\` in ${s.symbol} indexed by a runtime key ` +
          `(${s.uses.join('; ')}), held by no exact pin — ${GUIDANCE}\n`,
      )
    if (!report.wroteBaseline)
      for (const p of report.kernelPins)
        io.stderr(
          `FAIL [${TAG}] ${BASELINE_REL} pins kernel file ${p.file} (${p.symbol}: ${p.binding}) — ` +
            'kernel folds are fixed, never baselined\n',
        )
    if (report.shrunk.length > 0 && !report.wroteBaseline)
      io.stdout(
        `NOTE: ${report.shrunk.length} pin(s) retired or narrowed — shrink via: node scripts/${TAG}.mts --write-baseline\n`,
      )
    if (report.wroteBaseline)
      io.stdout(`${TAG}: baseline written (${report.current} site(s)) to ${report.wroteBaseline}\n`)
    if (report.ok)
      io.stdout(
        `${TAG}: OK ${report.current} baselined site(s) across ${report.scannedFiles} files, 0 new\n`,
      )
  }
  if (opts.writeBaseline && !report.ok)
    io.stderr(`${TAG}: --write-baseline refused: it can only drop pins, never admit new sites\n`)
  return report.ok ? 0 : 1
}

/** The CLI on this process's streams (`run-static-checks.ts` calls `main(argv, ctx)`, so the sink is not a parameter). */
export function main(argv: readonly string[]): number {
  return runCli(argv, PROCESS_IO)
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href)
  process.exitCode = main(process.argv.slice(2))
