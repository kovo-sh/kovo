#!/usr/bin/env node
/**
 * C84-W4 (M1): one object-addressing primitive in the confirmation kernel.
 *
 * `src/server/kernel/support/object-address.ts` (with `first-sight.ts` for wire provenance) is the ONE module that
 * decides which object a request addresses. This TypeScript-AST guard (parser only, no type checker, < 1s) fails when
 * a second copy grows back:
 *   1. `retired-module`      a `control-object-address.ts` module exists under `src/server/` (its denied-control binding
 *                            moved into `object-address.ts`);
 *   2. `retired-import`      an import / export / dynamic-import specifier under `src/`, `worker/` or `tests/` names
 *                            `control-object-address`;
 *   3. `duplicate-primitive` a kernel file other than the owner declares a top-level function or const named after an
 *                            address primitive (`touchOf`, `firstSight`, `addressedObjectId`, ...);
 *   4. `id-key-wordlist`     a kernel file declares `OBJECT_ID_KEYS` or `DENIAL_STRS` outside the shrink-only legacy
 *                            site set {@link LEGACY_WORDLIST_SITES} (a stale legacy entry is reported for pruning);
 *   5. `status-literal`      a raw HTTP status-literal heuristic (`scripts/check-status-literals.ts` rules) in one of the
 *                            unified address / custody modules {@link ADDRESS_MODULES}: they classify only through
 *                            `typed-outcome.ts`.
 * Kernel files are every `.ts` file under `src/server/kernel/**` and `src/server/proof-kernel/**`.
 *
 * Usage: node scripts/check-unified-custody-and-address.mts [--root <dir>] [--json]
 */
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join, relative, resolve, sep } from 'node:path'
import { parseArgs } from 'node:util'
import ts from 'typescript-v6'
import { scanStatusLiterals } from './check-status-literals.ts'

export type UnifiedAddressRule =
  | 'retired-module'
  | 'retired-import'
  | 'duplicate-primitive'
  | 'id-key-wordlist'
  | 'status-literal'

export interface UnifiedAddressHit {
  readonly file: string
  readonly line: number
  readonly rule: UnifiedAddressRule
  readonly detail: string
}

export interface UnifiedAddressReport {
  readonly scannedFiles: number
  readonly hits: readonly UnifiedAddressHit[]
  /** Legacy wordlist sites that no longer declare their wordlist: prune them from {@link LEGACY_WORDLIST_SITES}. */
  readonly staleLegacy: readonly string[]
}

const RETIRED_MODULE = 'control-object-address'
const KERNEL_DIRS = ['src/server/kernel', 'src/server/proof-kernel'] as const
const IMPORT_SCAN_DIRS = ['src', 'worker', 'tests'] as const
const OBJECT_ADDRESS = 'src/server/kernel/support/object-address.ts'
const FIRST_SIGHT = 'src/server/kernel/support/first-sight.ts'

/** Address primitive name -> the one kernel file allowed to declare it. */
const PRIMITIVE_OWNERS: ReadonlyMap<string, string> = new Map([
  ['addressedObjectId', OBJECT_ADDRESS],
  ['bodyTargetsOnlyObject', OBJECT_ADDRESS],
  ['isCollectionLevelRoute', OBJECT_ADDRESS],
  ['extractRequestAddressSurface', OBJECT_ADDRESS],
  ['touchOf', OBJECT_ADDRESS],
  ['objectScopeAdmits', OBJECT_ADDRESS],
  ['firstSight', FIRST_SIGHT],
])

const ID_KEY_WORDLISTS: ReadonlySet<string> = new Set(['OBJECT_ID_KEYS', 'DENIAL_STRS'])
/** Shrink-only: the legacy fact-graph wordlists awaiting their caller migration (never add an entry). */
export const LEGACY_WORDLIST_SITES: ReadonlySet<string> = new Set([
  'src/server/kernel/fact-graph/predicates.ts',
])

/** The unified address / custody modules: zero raw HTTP status-literal heuristics. */
export const ADDRESS_MODULES: readonly string[] = [
  OBJECT_ADDRESS,
  FIRST_SIGHT,
  'src/server/kernel/support/object-address-planes.ts',
  'src/server/kernel/support/entity-handle.ts',
]

const toPosix = (p: string): string => p.split(sep).join('/')

function listTsFiles(root: string, dir: string): string[] {
  const abs = join(root, dir)
  if (!existsSync(abs)) return []
  const out: string[] = []
  const stack = [abs]
  while (stack.length > 0) {
    const cur = stack.pop()!
    for (const ent of readdirSync(cur, { withFileTypes: true })) {
      if (ent.name === 'node_modules' || ent.name.startsWith('.')) continue
      const full = join(cur, ent.name)
      if (ent.isDirectory()) stack.push(full)
      else if (/\.m?ts$/.test(ent.name) && !ent.name.endsWith('.d.ts'))
        out.push(toPosix(relative(root, full)))
    }
  }
  return out.sort()
}

function parse(file: string, text: string): ts.SourceFile {
  return ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
}

const lineOf = (sf: ts.SourceFile, node: ts.Node): number =>
  sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1

function namesRetired(spec: ts.Expression | undefined): boolean {
  return (
    spec !== undefined &&
    ts.isStringLiteralLike(spec) &&
    (spec.text.split('/').at(-1) ?? '').replace(/\.m?[jt]s$/, '') === RETIRED_MODULE
  )
}

function importHits(file: string, sf: ts.SourceFile): UnifiedAddressHit[] {
  const hits: UnifiedAddressHit[] = []
  const visit = (node: ts.Node): void => {
    const spec =
      ts.isImportDeclaration(node) || ts.isExportDeclaration(node)
        ? node.moduleSpecifier
        : ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword
          ? node.arguments[0]
          : undefined
    if (namesRetired(spec)) {
      hits.push({
        file,
        line: lineOf(sf, node),
        rule: 'retired-import',
        detail: `imports the retired ${RETIRED_MODULE} module (use ${OBJECT_ADDRESS})`,
      })
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return hits
}

/** Top-level declared names (functions, consts / lets / vars) with their nodes. */
function topLevelDeclarations(sf: ts.SourceFile): Array<readonly [string, ts.Node]> {
  const out: Array<readonly [string, ts.Node]> = []
  for (const st of sf.statements) {
    if (ts.isFunctionDeclaration(st) && st.name) out.push([st.name.text, st])
    else if (ts.isVariableStatement(st))
      for (const d of st.declarationList.declarations)
        if (ts.isIdentifier(d.name)) out.push([d.name.text, d])
  }
  return out
}

function kernelHits(
  file: string,
  sf: ts.SourceFile,
  wordlistSites: Set<string>,
): UnifiedAddressHit[] {
  const hits: UnifiedAddressHit[] = []
  for (const [name, node] of topLevelDeclarations(sf)) {
    const owner = PRIMITIVE_OWNERS.get(name)
    if (owner !== undefined && owner !== file) {
      hits.push({
        file,
        line: lineOf(sf, node),
        rule: 'duplicate-primitive',
        detail: `declares address primitive ${name} (owned by ${owner})`,
      })
    }
    if (!ID_KEY_WORDLISTS.has(name)) continue
    if (LEGACY_WORDLIST_SITES.has(file)) {
      wordlistSites.add(file)
      continue
    }
    hits.push({
      file,
      line: lineOf(sf, node),
      rule: 'id-key-wordlist',
      detail: `declares ${name}: address objects structurally through ${OBJECT_ADDRESS}, never by key-name wordlist`,
    })
  }
  return hits
}

export function runUnifiedAddressCheck(rootDir: string): UnifiedAddressReport {
  const root = resolve(rootDir)
  const hits: UnifiedAddressHit[] = []
  const kernelFiles = KERNEL_DIRS.flatMap(d => listTsFiles(root, d))
  const importFiles = [...new Set(IMPORT_SCAN_DIRS.flatMap(d => listTsFiles(root, d)))]
  for (const file of listTsFiles(root, 'src/server')) {
    if ((file.split('/').at(-1) ?? '').replace(/\.m?ts$/, '') === RETIRED_MODULE) {
      hits.push({
        file,
        line: 1,
        rule: 'retired-module',
        detail: `the denied-control object binding lives in ${OBJECT_ADDRESS}`,
      })
    }
  }
  for (const file of importFiles) {
    const text = readFileSync(join(root, file), 'utf8')
    // Byte prefilter only: the AST pass below decides; a file never naming the module cannot import it.
    if (text.includes(RETIRED_MODULE)) hits.push(...importHits(file, parse(file, text)))
  }
  const wordlistSites = new Set<string>()
  for (const file of kernelFiles)
    hits.push(
      ...kernelHits(file, parse(file, readFileSync(join(root, file), 'utf8')), wordlistSites),
    )
  for (const file of ADDRESS_MODULES) {
    const abs = join(root, file)
    if (!existsSync(abs)) continue
    for (const h of scanStatusLiterals(file, readFileSync(abs, 'utf8'))) {
      hits.push({
        file,
        line: h.line,
        rule: 'status-literal',
        detail: `${h.rule}: ${h.text} (classify through typed-outcome.ts)`,
      })
    }
  }
  const staleLegacy = [...LEGACY_WORDLIST_SITES].filter(f => !wordlistSites.has(f)).sort()
  return { scannedFiles: new Set([...kernelFiles, ...importFiles]).size, hits, staleLegacy }
}

export function main(argv: readonly string[]): number {
  const { values } = parseArgs({
    args: [...argv],
    options: { root: { type: 'string' }, json: { type: 'boolean' } },
    strict: true,
  })
  const report = runUnifiedAddressCheck(values.root ?? process.cwd())
  if (values.json) process.stdout.write(`${JSON.stringify(report, null, 2)}\n`)
  else {
    for (const h of report.hits)
      process.stderr.write(`FAIL ${h.file}:${h.line} [${h.rule}] ${h.detail}\n`)
    for (const f of report.staleLegacy)
      process.stdout.write(
        `NOTE ${f} no longer declares a legacy id-key wordlist: prune LEGACY_WORDLIST_SITES\n`,
      )
  }
  const ok = report.hits.length === 0
  const summary =
    `check-unified-custody-and-address: ${ok ? 'OK' : `FAIL (${report.hits.length} hits)`} ` +
    `(${report.scannedFiles} files scanned)\n`
  if (!values.json) (ok ? process.stdout : process.stderr).write(summary)
  return ok ? 0 : 1
}

if (import.meta.main) process.exitCode = main(process.argv.slice(2))
