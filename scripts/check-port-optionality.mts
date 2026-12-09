/**
 * check-port-optionality — shrink-only AST ratchet against optional port/seam capabilities (SEAM-ADT-AUDIT: a).
 *
 * The silent optional-seam failure class: a port declares `setFamilyPriorityRanks?: (...) => void` or
 * `deadlineMs?: number`, a caller forgets to wire it, and the consumer quietly does `if (!port.x) return` —
 * the capability is skipped with no error. This parser-only check (`ts.createSourceFile`, no typecheck) scans
 * every non-test `src/server/**\/*.ts` file for exported interfaces / type-literal aliases that either live under
 * `src/server/core/ports/**` or are named `*Port`, `*Seam`, `*RunConfig`, `*EngineConfig`, `*Runtime`, `*Host`,
 * and flags their direct members that are:
 *   1. optional callables — `foo?(): T` or `foo?: (...) => T` (capability sniffing), or
 *   2. optional runtime-control / policy capabilities — `deadlineMs?`, `signal?`, `openWorkspace?`, ... .
 *
 * Fingerprints are `<relPath>:<TypeName>.<memberName>` compared against `scripts/port-optionality-baseline.json`.
 * Any fingerprint not in the baseline fails closed (exit 1). Baselined entries gone from code pass and are
 * reported so the baseline can shrink. `--write-baseline` (alias `--update-baseline`) initializes a missing
 * baseline or shrinks an existing one; it refuses (exit 1) while any new entry exists, so it never admits one.
 * A missing baseline (without `--write-baseline`) exits 2.
 *
 *   node scripts/check-port-optionality.mts [--json] [--root <dir>] [--baseline <path>] [--write-baseline]
 */
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join, relative, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript'

const TAG = 'check-port-optionality'
const DEFAULT_BASELINE = 'scripts/port-optionality-baseline.json'
const SCAN_DIR = 'src/server'
const PORTS_DIR = 'src/server/core/ports/'
const SEAM_NAME_SUFFIX = /(?:Port|Seam|RunConfig|EngineConfig|Runtime|Host)$/
/** Cheap textual pre-filter (a superset of the AST scope) so only candidate files are parsed. */
const SEAM_EXPORT_HINT =
  /export\s+(?:declare\s+)?(?:interface|type)\s+\w*(?:Port|Seam|RunConfig|EngineConfig|Runtime|Host)\b/
/** Seam controls that must never be silently absent: model them as required fields or explicit ADTs. */
const CONTROL_MEMBERS: ReadonlySet<string> = new Set([
  'deadlineMs',
  'signal',
  'abortSignal',
  'openWorkspace',
  'surface',
  'allowPublicRegistryDeps',
  'budgetUsd',
  'runId',
  'dataDir',
  'setFamilyPriorityRanks',
])
const GUIDANCE =
  'Make required or model as an explicit discriminated-union ADT `{ kind: ... }` with a canonical test factory instead of `?`'

export type ViolationKind = 'optional_callable' | 'optional_control'

export interface PortOptionalityViolation {
  /** `<relPath>:<TypeName>.<memberName>` — the ratchet key. */
  fingerprint: string
  file: string
  line: number
  typeName: string
  member: string
  kind: ViolationKind
}

export interface PortOptionalityBaseline {
  version: 1
  generator: string
  description: string
  entries: string[]
}

export interface PortOptionalityReport {
  ok: boolean
  scannedFiles: number
  current: number
  baseline: number
  /** Violations whose fingerprint is not baselined (the failure). */
  unexpected: PortOptionalityViolation[]
  /** Baselined fingerprints no longer present in code (shrink with `--write-baseline`). */
  removed: string[]
  wroteBaseline?: string
}

const isTestFile = (rel: string): boolean =>
  /\.(?:test|spec)\.ts$/.test(rel) || /(?:^|\/)(?:__tests__|tests?)\//.test(rel)

/** Repo-relative, sorted non-test `.ts` files under `src/server/`. */
export function listServerTsFiles(rootDir: string): string[] {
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

const isExported = (node: ts.Node): boolean =>
  ts.canHaveModifiers(node) &&
  (ts.getModifiers(node) ?? []).some(m => m.kind === ts.SyntaxKind.ExportKeyword)

const memberName = (name: ts.PropertyName, sf: ts.SourceFile): string =>
  ts.isIdentifier(name) || ts.isStringLiteral(name) || ts.isPrivateIdentifier(name)
    ? name.text
    : name.getText(sf)

/** True when the (possibly parenthesized / `| undefined`) type is a function type. */
function isCallableType(type: ts.TypeNode | undefined): boolean {
  if (!type) return false
  if (ts.isParenthesizedTypeNode(type)) return isCallableType(type.type)
  if (ts.isFunctionTypeNode(type)) return true
  if (ts.isUnionTypeNode(type)) return type.types.some(isCallableType)
  return false
}

/** Type literals that form the alias body directly (through unions, intersections, parentheses). */
function topLevelTypeLiterals(type: ts.TypeNode): ts.TypeLiteralNode[] {
  if (ts.isTypeLiteralNode(type)) return [type]
  if (ts.isParenthesizedTypeNode(type)) return topLevelTypeLiterals(type.type)
  if (ts.isUnionTypeNode(type) || ts.isIntersectionTypeNode(type))
    return type.types.flatMap(topLevelTypeLiterals)
  return []
}

function classifyMember(member: ts.TypeElement): ViolationKind | null {
  if (!member.questionToken || !member.name) return null
  if (ts.isMethodSignature(member)) return 'optional_callable'
  if (!ts.isPropertySignature(member)) return null
  if (isCallableType(member.type)) return 'optional_callable'
  return ts.isIdentifier(member.name) && CONTROL_MEMBERS.has(member.name.text)
    ? 'optional_control'
    : null
}

/** Pure per-file scan: violations on in-scope exported seam types. */
export function scanSource(rel: string, text: string): PortOptionalityViolation[] {
  const underPorts = rel.startsWith(PORTS_DIR)
  if (!text.includes('?') || (!underPorts && !SEAM_EXPORT_HINT.test(text))) return []
  const sf = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, false, ts.ScriptKind.TS)
  const out: PortOptionalityViolation[] = []
  const inspect = (typeName: string, members: readonly ts.TypeElement[]): void => {
    for (const member of members) {
      const kind = classifyMember(member)
      if (!kind || !member.name) continue
      const name = memberName(member.name, sf)
      out.push({
        fingerprint: `${rel}:${typeName}.${name}`,
        file: rel,
        line: sf.getLineAndCharacterOfPosition(member.getStart(sf)).line + 1,
        typeName,
        member: name,
        kind,
      })
    }
  }
  for (const stmt of sf.statements) {
    if (!isExported(stmt)) continue
    if (!ts.isInterfaceDeclaration(stmt) && !ts.isTypeAliasDeclaration(stmt)) continue
    const typeName = stmt.name.text
    if (!underPorts && !SEAM_NAME_SUFFIX.test(typeName)) continue
    if (ts.isInterfaceDeclaration(stmt)) inspect(typeName, stmt.members)
    else for (const lit of topLevelTypeLiterals(stmt.type)) inspect(typeName, lit.members)
  }
  return out
}

export function scanRepo(rootDir: string): {
  files: number
  violations: PortOptionalityViolation[]
} {
  const files = listServerTsFiles(rootDir)
  const violations = files.flatMap(rel => scanSource(rel, readFileSync(join(rootDir, rel), 'utf8')))
  violations.sort((a, b) =>
    a.fingerprint < b.fingerprint ? -1 : a.fingerprint > b.fingerprint ? 1 : 0,
  )
  return { files: files.length, violations }
}

const uniqueSorted = (xs: readonly string[]): string[] => [...new Set(xs)].sort()

export function buildBaseline(entries: readonly string[]): PortOptionalityBaseline {
  return {
    version: 1,
    generator: `node scripts/${TAG}.mts --write-baseline`,
    description:
      'Optional callables / runtime controls on exported port & seam types. Shrink-only ratchet: ' +
      'entries may only be removed; new seams use required members or a discriminated-union ADT.',
    entries: uniqueSorted(entries),
  }
}

function loadBaseline(path: string): string[] {
  const doc = JSON.parse(readFileSync(path, 'utf8')) as Partial<PortOptionalityBaseline>
  if (
    doc.version !== 1 ||
    !Array.isArray(doc.entries) ||
    !doc.entries.every(e => typeof e === 'string')
  )
    throw new Error(`${path}: malformed baseline (want { version: 1, entries: string[] })`)
  return doc.entries
}

/** The baseline file is absent (exit 2): a deleted ratchet is a usage error, never a silent pass or skip. */
class PortOptionalityBaselineMissing extends Error {}

export function runCheckPortOptionality(opts: {
  rootDir: string
  baselinePath?: string
  writeBaseline?: boolean
}): PortOptionalityReport {
  const rootDir = resolve(opts.rootDir)
  const baselinePath = resolve(rootDir, opts.baselinePath ?? DEFAULT_BASELINE)
  const { files, violations } = scanRepo(rootDir)
  const currentKeys = uniqueSorted(violations.map(v => v.fingerprint))
  const initializing = opts.writeBaseline === true && !existsSync(baselinePath)
  if (!initializing && !existsSync(baselinePath))
    throw new PortOptionalityBaselineMissing(
      `${relative(rootDir, baselinePath)}: baseline missing (initialize with --write-baseline)`,
    )
  const baseline = initializing ? currentKeys : loadBaseline(baselinePath)
  const known = new Set(baseline)
  const present = new Set(currentKeys)
  const report: PortOptionalityReport = {
    ok: true,
    scannedFiles: files,
    current: currentKeys.length,
    baseline: baseline.length,
    unexpected: violations.filter(v => !known.has(v.fingerprint)),
    removed: baseline.filter(e => !present.has(e)),
  }
  report.ok = report.unexpected.length === 0
  if (opts.writeBaseline && report.ok && (initializing || report.removed.length > 0)) {
    writeFileSync(baselinePath, `${JSON.stringify(buildBaseline(currentKeys), null, 2)}\n`)
    report.wroteBaseline = relative(rootDir, baselinePath)
  }
  return report
}

function parseArgs(argv: readonly string[]): {
  json: boolean
  writeBaseline: boolean
  root?: string
  baseline?: string
} {
  const out: { json: boolean; writeBaseline: boolean; root?: string; baseline?: string } = {
    json: false,
    writeBaseline: false,
  }
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]
    const value = (): string => {
      const next = argv[i + 1]
      if (next === undefined || next.startsWith('--')) throw new Error(`${arg} needs a value`)
      i += 1
      return next
    }
    if (arg === '--json') out.json = true
    else if (arg === '--write-baseline' || arg === '--update-baseline') out.writeBaseline = true
    else if (arg === '--root') out.root = value()
    else if (arg === '--baseline') out.baseline = value()
    else throw new Error(`unknown argument: ${arg}`)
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
      `Usage: node scripts/${TAG}.mts [--json] [--root <dir>] [--baseline <path>] [--write-baseline]\n`,
    )
    process.exit(2)
  }
  const repoRoot = resolve(fileURLToPath(new URL('..', import.meta.url)))
  let report: PortOptionalityReport
  try {
    report = runCheckPortOptionality({
      rootDir: opts.root ?? repoRoot,
      baselinePath: opts.baseline,
      writeBaseline: opts.writeBaseline,
    })
  } catch (err) {
    process.stderr.write(`${TAG}: FAIL ${(err as Error).message}\n`)
    process.exit(err instanceof PortOptionalityBaselineMissing ? 2 : 1)
  }
  if (opts.json) process.stdout.write(`${JSON.stringify(report, null, 2)}\n`)
  else {
    for (const v of report.unexpected)
      process.stderr.write(
        `FAIL [${TAG}] ${v.file}:${v.line} ${v.typeName}.${v.member} (${v.kind}): new optional seam member — ${GUIDANCE}\n`,
      )
    if (report.removed.length > 0 && !report.wroteBaseline)
      process.stdout.write(
        `NOTE: ${report.removed.length} baselined optional seam member(s) gone — shrink via: node scripts/${TAG}.mts --write-baseline\n`,
      )
    if (report.wroteBaseline)
      process.stdout.write(
        `${TAG}: baseline written with ${report.current} entries (${report.wroteBaseline})\n`,
      )
    if (report.ok)
      process.stdout.write(
        `${TAG}: OK ${report.current} baselined optional seam member(s) across ${report.scannedFiles} files, 0 new\n`,
      )
  }
  if (opts.writeBaseline && !report.ok)
    process.stderr.write(
      `${TAG}: --write-baseline refused: it can only remove entries, never admit new ones\n`,
    )
  process.exit(report.ok ? 0 : 1)
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) main()
