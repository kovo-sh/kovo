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
 * Parser-only (`ts.createSourceFile`, no typecheck) over every non-test `src/server/**\/*.ts`. Per-file site
 * counts are compared against `scripts/plain-object-wire-keys-baseline.json`: a file above its pin fails closed
 * (exit 1); `--write-baseline` initialises a missing baseline or lowers pins, and refuses while any file grew.
 * A missing baseline (without `--write-baseline`) exits 2.
 *
 *   node scripts/check-plain-object-wire-keys.mts [--json] [--root <dir>] [--write-baseline]
 */
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join, relative, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript-v6'
import { unwrapExpression } from './lib/ts-unwrap-expression.mts'

const TAG = 'check-plain-object-wire-keys'
const BASELINE_REL = 'scripts/plain-object-wire-keys-baseline.json'
const SCAN_DIR = 'src/server'
const GUIDANCE =
  'accumulate runtime-keyed fields in a Map (Object.fromEntries at the edge) or Object.create(null) + Object.hasOwn'

export interface PlainObjectKeySite {
  file: string
  line: number
  binding: string
}

export interface PlainObjectKeysReport {
  ok: boolean
  scannedFiles: number
  current: number
  /** Files whose site count exceeds the baseline pin (the failure), with their sites. */
  grown: { file: string; pinned: number; current: number; sites: PlainObjectKeySite[] }[]
  /** Files whose count fell below the pin (shrink with `--write-baseline`). */
  shrunk: { file: string; pinned: number; current: number }[]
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

/** True when `scope` indexes / probes binding `name` with a non-literal key. */
function hasDynamicKeyUse(scope: ts.Node, name: string): boolean {
  let found = false
  const visit = (node: ts.Node): void => {
    if (found) return
    if (
      ts.isElementAccessExpression(node) &&
      isNamed(node.expression, name) &&
      !isLiteralKey(node.argumentExpression)
    )
      found = true
    else if (
      ts.isBinaryExpression(node) &&
      node.operatorToken.kind === ts.SyntaxKind.InKeyword &&
      isNamed(node.right, name) &&
      !ts.isPrivateIdentifier(node.left) &&
      !isLiteralKey(node.left)
    )
      found = true
    else ts.forEachChild(node, visit)
  }
  visit(scope)
  return found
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
      if (
        ts.isObjectLiteralExpression(init) &&
        init.properties.length === 0 &&
        hasDynamicKeyUse(scope, node.name.text)
      )
        out.push({
          file: rel,
          line: sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1,
          binding: node.name.text,
        })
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

const countByFile = (sites: readonly PlainObjectKeySite[]): Map<string, number> => {
  const m = new Map<string, number>()
  for (const s of sites) m.set(s.file, (m.get(s.file) ?? 0) + 1)
  return m
}

function loadBaseline(path: string): Map<string, number> {
  const doc = JSON.parse(readFileSync(path, 'utf8')) as { version?: unknown; sites?: unknown }
  const sites = doc.sites
  if (
    doc.version !== 1 ||
    typeof sites !== 'object' ||
    sites === null ||
    !Object.values(sites).every(n => Number.isInteger(n) && (n as number) > 0)
  )
    throw new Error(
      `${path}: malformed baseline (want { version: 1, sites: { [file]: count > 0 } })`,
    )
  return new Map(Object.entries(sites as Record<string, number>))
}

function writeBaselineFile(path: string, counts: ReadonlyMap<string, number>): void {
  const doc = {
    version: 1,
    generator: `node scripts/${TAG}.mts --write-baseline`,
    description:
      'Shrink-only per-file pins of pre-existing plain-{} dictionaries indexed or `in`-probed with runtime keys ' +
      '(wire header / query / form names collide with Object.prototype: __proto__, constructor, toString). ' +
      `New sites fail; ${GUIDANCE}.`,
    sites: Object.fromEntries([...counts].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))),
  }
  writeFileSync(path, `${JSON.stringify(doc, null, 2)}\n`)
}

/** The baseline file is absent (exit 2): a deleted ratchet is a usage error, never a silent pass. */
class BaselineMissing extends Error {}

export function runCheck(opts: { rootDir: string; writeBaseline: boolean }): PlainObjectKeysReport {
  const rootDir = resolve(opts.rootDir)
  const baselinePath = resolve(rootDir, BASELINE_REL)
  const { files, sites } = scanRepo(rootDir)
  const current = countByFile(sites)
  const initializing = opts.writeBaseline && !existsSync(baselinePath)
  if (!initializing && !existsSync(baselinePath))
    throw new BaselineMissing(
      `${BASELINE_REL}: baseline missing (initialize with --write-baseline)`,
    )
  const pins = initializing ? current : loadBaseline(baselinePath)
  const grown: PlainObjectKeysReport['grown'] = []
  for (const [file, n] of current) {
    const pinned = pins.get(file) ?? 0
    if (n > pinned)
      grown.push({ file, pinned, current: n, sites: sites.filter(s => s.file === file) })
  }
  const shrunk: PlainObjectKeysReport['shrunk'] = []
  for (const [file, pinned] of pins) {
    const n = current.get(file) ?? 0
    if (n < pinned) shrunk.push({ file, pinned, current: n })
  }
  const report: PlainObjectKeysReport = {
    ok: grown.length === 0,
    scannedFiles: files,
    current: sites.length,
    grown,
    shrunk,
  }
  if (opts.writeBaseline && report.ok && (initializing || shrunk.length > 0)) {
    writeBaselineFile(baselinePath, current)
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

export function main(argv: readonly string[] = process.argv.slice(2)): void {
  let opts: ReturnType<typeof parseArgs>
  try {
    opts = parseArgs(argv)
  } catch (err) {
    process.stderr.write(`${TAG}: ${(err as Error).message}\n`)
    process.stderr.write(
      `Usage: node scripts/${TAG}.mts [--json] [--root <dir>] [--write-baseline]\n`,
    )
    process.exit(2)
  }
  const repoRoot = resolve(fileURLToPath(new URL('..', import.meta.url)))
  let report: PlainObjectKeysReport
  try {
    report = runCheck({ rootDir: opts.root ?? repoRoot, writeBaseline: opts.writeBaseline })
  } catch (err) {
    process.stderr.write(`${TAG}: FAIL ${(err as Error).message}\n`)
    process.exit(err instanceof BaselineMissing ? 2 : 1)
  }
  if (opts.json) process.stdout.write(`${JSON.stringify(report, null, 2)}\n`)
  else {
    for (const g of report.grown)
      for (const s of g.sites)
        process.stderr.write(
          `FAIL [${TAG}] ${s.file}:${s.line} plain {} \`${s.binding}\` indexed by a runtime key ` +
            `(${g.current} site(s), pinned ${g.pinned}) — ${GUIDANCE}\n`,
        )
    if (report.shrunk.length > 0 && !report.wroteBaseline)
      process.stdout.write(
        `NOTE: ${report.shrunk.length} file(s) below their pin — shrink via: node scripts/${TAG}.mts --write-baseline\n`,
      )
    if (report.wroteBaseline)
      process.stdout.write(
        `${TAG}: baseline written (${report.current} site(s)) to ${report.wroteBaseline}\n`,
      )
    if (report.ok)
      process.stdout.write(
        `${TAG}: OK ${report.current} baselined site(s) across ${report.scannedFiles} files, 0 new\n`,
      )
  }
  if (opts.writeBaseline && !report.ok)
    process.stderr.write(
      `${TAG}: --write-baseline refused: it can only lower pins, never admit new sites\n`,
    )
  process.exit(report.ok ? 0 : 1)
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) main()
