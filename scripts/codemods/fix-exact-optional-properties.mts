/**
 * fix-exact-optional-properties — semantics-preserving AST codemod for `exactOptionalPropertyTypes` diagnostics
 * (TS2375 / TS2379 / TS2412, top-level or nested in a TS2322 / TS2345 chain for union targets) on explicitly passed
 * files (VELOCITY-3X-LEVERS lever d).
 *
 * The native TS 7 compiler ships no JS compiler API, so the codemod drives the classic `typescript-v6` API with the
 * compiler options of `--config` (default `tsconfig.strict.json`). For each target diagnostic it locates the
 * offending object literal and rewrites ONLY a property that (a) the literal's contextual type declares optional
 * WITHOUT accepting `undefined` and (b) whose value type may be `undefined`:
 *
 *   { a: x }                      ->  { ...(x !== undefined ? { a: x } : {}) }
 *   { a }                         ->  { ...(a !== undefined ? { a } : {}) }
 *   { a: c ? x : undefined }      ->  { ...(c && x !== undefined ? { a: x } : {}) }
 *
 * The value is re-read, so only pure, narrowable references qualify: identifiers, `this`, and property-access chains
 * whose every member resolves to a declared data property (never an accessor or an index signature). Conditional
 * values additionally need a pure condition (`===` / `!==` / `!` / `&&` / `||` / `typeof` over pure references and
 * literals). Calls, `await`, `new`, element access, assertions, or anything else are skipped and reported for manual
 * edit. The codemod never inserts `!`, `as any`, or a `?? ''` / `0` / `false` fold.
 *
 * Fail-closed verification: every pass re-type-checks the rewritten text in memory and keeps a file's edits only
 * when its target-diagnostic count strictly falls and no other diagnostic (code + message) grows; otherwise the file
 * is left untouched and the run exits 1. Passes repeat until no file produces a new edit (each kept pass strictly
 * lowers a finite count). Files listed in `scripts/kernel-manifest.json` are refused (exit 2) unless
 * `--allow-kernel` is passed. Only `--write` touches disk; `--dry-run` (the default) reports the plan.
 *
 *   node scripts/codemods/fix-exact-optional-properties.mts [--dry-run | --write] [--json] [--allow-kernel]
 *     [--root <repo>] [--config <tsconfig>] --files <path> [<path> ...]
 */
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { isAbsolute, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import ts from 'typescript-v6'
import { unwrapParentheses } from '../lib/ts-unwrap-expression.mts'
import '../lib/script-beacon.mts' // [stale-watch]

const TAG = 'fix-exact-optional-properties'
/** TS2375 (assignment), TS2379 (argument), TS2412 (property write) under `exactOptionalPropertyTypes`. */
export const EXACT_OPTIONAL_CODES: ReadonlySet<number> = new Set([2375, 2379, 2412])
const KERNEL_MANIFEST = 'scripts/kernel-manifest.json'

export type SkipReason =
  | 'no_object_literal'
  | 'impure_value'
  | 'required_target'
  | 'target_accepts_undefined'
  | 'unresolved_target'

export type SiteOutcome =
  | { kind: 'rewritten'; line: number; property: string }
  | { kind: 'skipped'; line: number; property: string | null; reason: SkipReason }

export type FileStatus = 'unchanged' | 'rewritten' | 'verification_failed'

export interface FileReport {
  file: string
  status: FileStatus
  targetBefore: number
  targetAfter: number
  sites: SiteOutcome[]
}

interface Edit {
  start: number
  end: number
  text: string
  site: Extract<SiteOutcome, { kind: 'rewritten' }>
}

type CliArgs =
  | {
      kind: 'run'
      root: string
      config: string
      files: string[]
      mode: 'dry_run' | 'write'
      json: boolean
      allowKernel: boolean
    }
  | { kind: 'usage_error'; message: string }

function parseCli(argv: readonly string[]): CliArgs {
  let parsed
  try {
    parsed = parseArgs({
      args: [...argv],
      allowPositionals: true,
      options: {
        files: { type: 'string', multiple: true },
        'dry-run': { type: 'boolean' },
        write: { type: 'boolean' },
        json: { type: 'boolean' },
        'allow-kernel': { type: 'boolean' },
        root: { type: 'string' },
        config: { type: 'string' },
      },
    })
  } catch (err) {
    return { kind: 'usage_error', message: (err as Error).message }
  }
  const { values, positionals } = parsed
  if (values['dry-run'] === true && values.write === true) {
    return { kind: 'usage_error', message: '--dry-run and --write are mutually exclusive' }
  }
  const files = [...(values.files ?? []), ...positionals]
  if (files.length === 0)
    return { kind: 'usage_error', message: 'pass at least one file via --files <path>' }
  return {
    kind: 'run',
    root: resolve(values.root ?? process.cwd()),
    config: values.config ?? 'tsconfig.strict.json',
    files,
    mode: values.write === true ? 'write' : 'dry_run',
    json: values.json === true,
    allowKernel: values['allow-kernel'] === true,
  }
}

function loadCompilerOptions(configPath: string): ts.CompilerOptions {
  const parsed = ts.getParsedCommandLineOfConfigFile(
    configPath,
    {},
    {
      ...ts.sys,
      onUnRecoverableConfigFileDiagnostic: d => {
        throw new Error(`${configPath}: ${ts.flattenDiagnosticMessageText(d.messageText, '\n')}`)
      },
    },
  )
  if (!parsed) throw new Error(`${configPath}: unreadable tsconfig`)
  if (parsed.options.exactOptionalPropertyTypes !== true) {
    throw new Error(`${configPath}: exactOptionalPropertyTypes is not enabled`)
  }
  return { ...parsed.options, noEmit: true, incremental: false }
}

function kernelFiles(root: string): ReadonlySet<string> {
  const path = resolve(root, KERNEL_MANIFEST)
  if (!existsSync(path)) return new Set()
  const manifest = JSON.parse(readFileSync(path, 'utf8')) as { files?: unknown }
  if (!Array.isArray(manifest.files))
    throw new Error(`${KERNEL_MANIFEST}: expected { files: string[] }`)
  return new Set(manifest.files.map(String))
}

/** Compiler host whose root-file text comes from an in-memory overlay; other parsed files are cached across passes. */
function overlayHost(
  options: ts.CompilerOptions,
  overlay: ReadonlyMap<string, string>,
): ts.CompilerHost {
  const host = ts.createCompilerHost(options, true)
  const cache = new Map<string, ts.SourceFile>()
  const baseGetSourceFile = host.getSourceFile.bind(host)
  const baseReadFile = host.readFile.bind(host)
  host.readFile = fileName => overlay.get(resolve(fileName)) ?? baseReadFile(fileName)
  host.getSourceFile = (fileName, languageVersion, onError, shouldCreate) => {
    const text = overlay.get(resolve(fileName))
    if (text !== undefined) return ts.createSourceFile(fileName, text, languageVersion, true)
    const hit = cache.get(fileName)
    if (hit) return hit
    const sf = baseGetSourceFile(fileName, languageVersion, onError, shouldCreate)
    if (sf) cache.set(fileName, sf)
    return sf
  }
  return host
}

function unionMembers(type: ts.Type): readonly ts.Type[] {
  return type.isUnion() ? type.types : [type]
}

const skipParens = unwrapParentheses

/** A narrowable reference whose re-read cannot run user code: identifier, `this`, or a data-property access chain. */
function isPureReference(checker: ts.TypeChecker, e: ts.Expression): boolean {
  if (ts.isIdentifier(e)) return e.text !== 'undefined'
  if (e.kind === ts.SyntaxKind.ThisKeyword) return true
  if (!ts.isPropertyAccessExpression(e)) return false
  const symbol = checker.getSymbolAtLocation(e.name)
  const decls = symbol?.declarations
  if (!symbol || !decls || decls.length === 0 || (symbol.flags & ts.SymbolFlags.Property) === 0)
    return false
  const dataProperty = decls.every(
    d =>
      ts.isPropertySignature(d) ||
      ts.isPropertyDeclaration(d) ||
      ts.isPropertyAssignment(d) ||
      ts.isShorthandPropertyAssignment(d) ||
      ts.isParameter(d),
  )
  return dataProperty && isPureReference(checker, e.expression)
}

const PURE_CONDITION_OPERATORS: ReadonlySet<ts.SyntaxKind> = new Set([
  ts.SyntaxKind.EqualsEqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsEqualsToken,
  ts.SyntaxKind.AmpersandAmpersandToken,
  ts.SyntaxKind.BarBarToken,
])

function isPureCondition(checker: ts.TypeChecker, raw: ts.Expression): boolean {
  const e = skipParens(raw)
  if (isPureReference(checker, e)) return true
  if (ts.isStringLiteral(e) || ts.isNumericLiteral(e) || ts.isNoSubstitutionTemplateLiteral(e))
    return true
  if (
    [ts.SyntaxKind.TrueKeyword, ts.SyntaxKind.FalseKeyword, ts.SyntaxKind.NullKeyword].includes(
      e.kind,
    )
  )
    return true
  if (ts.isIdentifier(e) && e.text === 'undefined') return true
  if (ts.isTypeOfExpression(e)) return isPureReference(checker, skipParens(e.expression))
  if (ts.isPrefixUnaryExpression(e) && e.operator === ts.SyntaxKind.ExclamationToken) {
    return isPureCondition(checker, e.operand)
  }
  if (ts.isBinaryExpression(e) && PURE_CONDITION_OPERATORS.has(e.operatorToken.kind)) {
    return isPureCondition(checker, e.left) && isPureCondition(checker, e.right)
  }
  return false
}

function isUndefinedIdentifier(e: ts.Expression): boolean {
  const inner = skipParens(e)
  return ts.isIdentifier(inner) && inner.text === 'undefined'
}

/** `{ guard, ref }` for a rewritable value (`guard` = extra pure precondition from a `c ? ref : undefined` value). */
function rewritableValue(
  checker: ts.TypeChecker,
  sf: ts.SourceFile,
  raw: ts.Expression,
): { guard: string | null; ref: ts.Expression } | null {
  const e = skipParens(raw)
  if (isPureReference(checker, e)) return { guard: null, ref: e }
  if (!ts.isConditionalExpression(e) || !isPureCondition(checker, e.condition)) return null
  const whenTrue = skipParens(e.whenTrue)
  const whenFalse = skipParens(e.whenFalse)
  const condition = skipParens(e.condition)
  const text = condition.getText(sf)
  // `===` / `!==` bind tighter than `&&`; a reference or unary needs no parens even under `!`.
  const atomic =
    isPureReference(checker, condition) ||
    ts.isPrefixUnaryExpression(condition) ||
    ts.isTypeOfExpression(condition)
  const tight =
    atomic ||
    (ts.isBinaryExpression(condition) &&
      condition.operatorToken.kind !== ts.SyntaxKind.BarBarToken &&
      condition.operatorToken.kind !== ts.SyntaxKind.AmpersandAmpersandToken)
  if (isUndefinedIdentifier(whenFalse) && isPureReference(checker, whenTrue)) {
    return { guard: tight ? text : `(${text})`, ref: whenTrue }
  }
  if (isUndefinedIdentifier(whenTrue) && isPureReference(checker, whenFalse)) {
    return { guard: atomic ? `!${text}` : `!(${text})`, ref: whenFalse }
  }
  return null
}

function mayBeUndefined(checker: ts.TypeChecker, e: ts.Expression): boolean {
  return unionMembers(checker.getTypeAtLocation(e)).some(
    t => (t.flags & ts.TypeFlags.Undefined) !== 0,
  )
}

/** Wrap iff every contextual member declaring `name` has it optional and none accepts an explicit `undefined`. */
function targetVerdict(
  checker: ts.TypeChecker,
  obj: ts.ObjectLiteralExpression,
  name: string,
): 'wrap' | SkipReason {
  const contextual = checker.getContextualType(obj)
  if (!contextual) return 'unresolved_target'
  const props = unionMembers(contextual).flatMap(m => checker.getPropertyOfType(m, name) ?? [])
  if (props.length === 0) return 'unresolved_target'
  const undefinedType = checker.getUndefinedType()
  for (const prop of props) {
    if ((prop.flags & ts.SymbolFlags.Optional) === 0) return 'required_target'
    const type = checker.getTypeOfSymbol(prop)
    if ((type.flags & (ts.TypeFlags.Any | ts.TypeFlags.Unknown)) !== 0)
      return 'target_accepts_undefined'
    // Under exactOptionalPropertyTypes an optional property carries the distinct `missing` type; only an explicit
    // `| undefined` adds the canonical undefined type.
    if (unionMembers(type).some(t => t === undefinedType)) return 'target_accepts_undefined'
  }
  return 'wrap'
}

function memberName(sf: ts.SourceFile, name: ts.PropertyName): string | null {
  if (ts.isIdentifier(name) || ts.isStringLiteral(name) || ts.isNumericLiteral(name))
    return name.text
  if (ts.isPrivateIdentifier(name)) return null
  return ts.isComputedPropertyName(name) ? null : name.getText(sf)
}

function planObjectLiteral(
  checker: ts.TypeChecker,
  sf: ts.SourceFile,
  obj: ts.ObjectLiteralExpression,
  edits: Edit[],
  skips: SiteOutcome[],
): void {
  for (const prop of obj.properties) {
    let valueExpr: ts.Expression
    if (ts.isPropertyAssignment(prop)) valueExpr = prop.initializer
    else if (ts.isShorthandPropertyAssignment(prop)) valueExpr = prop.name
    else continue
    const inner = skipParens(valueExpr)
    if (ts.isObjectLiteralExpression(inner)) {
      planObjectLiteral(checker, sf, inner, edits, skips)
      continue
    }
    const name = memberName(sf, prop.name)
    if (name === null || !mayBeUndefined(checker, valueExpr)) continue
    const line = sf.getLineAndCharacterOfPosition(prop.getStart(sf)).line + 1
    const verdict = targetVerdict(checker, obj, name)
    if (verdict !== 'wrap') {
      skips.push({ kind: 'skipped', line, property: name, reason: verdict })
      continue
    }
    const value = rewritableValue(checker, sf, valueExpr)
    if (!value) {
      skips.push({ kind: 'skipped', line, property: name, reason: 'impure_value' })
      continue
    }
    const refText = value.ref.getText(sf)
    const nameText = prop.name.getText(sf)
    const literal =
      ts.isShorthandPropertyAssignment(prop) && value.guard === null
        ? `{ ${nameText} }`
        : `{ ${nameText}: ${refText} }`
    const test = `${value.guard === null ? '' : `${value.guard} && `}${refText} !== undefined`
    edits.push({
      start: prop.getStart(sf),
      end: prop.end,
      text: `...(${test} ? ${literal} : {})`,
      site: { kind: 'rewritten', line, property: name },
    })
  }
}

/** Deepest node that starts exactly at `pos` (tokens excluded), or `undefined`. */
function deepestNodeStartingAt(sf: ts.SourceFile, pos: number): ts.Node | undefined {
  let found: ts.Node | undefined
  const visit = (node: ts.Node): void => {
    if (node.getStart(sf) > pos || node.end <= pos) return
    if (node.getStart(sf) === pos) found = node
    ts.forEachChild(node, visit)
  }
  ts.forEachChild(sf, visit)
  return found
}

/** The object literal a diagnostic reports on: the argument / returned / initialized / enclosing literal. */
function objectLiteralForDiagnostic(
  sf: ts.SourceFile,
  start: number,
): ts.ObjectLiteralExpression | null {
  let node = deepestNodeStartingAt(sf, start)
  if (!node) return null
  const parent = node.parent
  if (ts.isReturnStatement(node) && node.expression) node = node.expression
  else if (
    parent &&
    ts.isVariableDeclaration(parent) &&
    parent.name === node &&
    parent.initializer
  ) {
    node = parent.initializer
  } else if (
    parent &&
    (ts.isPropertyAssignment(parent) || ts.isShorthandPropertyAssignment(parent))
  ) {
    if (parent.name === node) node = parent.parent
  }
  const inner = ts.isExpression(node) ? skipParens(node) : node
  return ts.isObjectLiteralExpression(inner) ? inner : null
}

/** A target code at the top level or anywhere in the message chain (a union target reports TS2322 > TS2375). */
function isExactOptionalDiagnostic(d: ts.Diagnostic): boolean {
  const chainHas = (chain: ts.DiagnosticMessageChain): boolean =>
    EXACT_OPTIONAL_CODES.has(chain.code) || (chain.next ?? []).some(chainHas)
  return (
    EXACT_OPTIONAL_CODES.has(d.code) ||
    (typeof d.messageText !== 'string' && chainHas(d.messageText))
  )
}

function targetDiagnostics(program: ts.Program, sf: ts.SourceFile): ts.Diagnostic[] {
  return program.getSemanticDiagnostics(sf).filter(isExactOptionalDiagnostic)
}

function otherDiagnosticCounts(program: ts.Program, sf: ts.SourceFile): Map<string, number> {
  const counts = new Map<string, number>()
  for (const d of [...program.getSyntacticDiagnostics(sf), ...program.getSemanticDiagnostics(sf)]) {
    if (isExactOptionalDiagnostic(d)) continue
    const key = `TS${d.code}: ${ts.flattenDiagnosticMessageText(d.messageText, '\n')}`
    counts.set(key, (counts.get(key) ?? 0) + 1)
  }
  return counts
}

function planFile(
  program: ts.Program,
  sf: ts.SourceFile,
): { edits: Edit[]; skips: SiteOutcome[]; targetCount: number } {
  const checker = program.getTypeChecker()
  const diags = targetDiagnostics(program, sf)
  const edits: Edit[] = []
  const skips: SiteOutcome[] = []
  const seenLiterals = new Set<ts.ObjectLiteralExpression>()
  for (const d of diags) {
    const start = d.start ?? 0
    const obj = objectLiteralForDiagnostic(sf, start)
    if (!obj) {
      const line = sf.getLineAndCharacterOfPosition(start).line + 1
      skips.push({ kind: 'skipped', line, property: null, reason: 'no_object_literal' })
      continue
    }
    if (seenLiterals.has(obj)) continue
    seenLiterals.add(obj)
    planObjectLiteral(checker, sf, obj, edits, skips)
  }
  const unique = [...new Map(edits.map(e => [e.start, e])).values()].sort(
    (a, b) => a.start - b.start,
  )
  return { edits: unique, skips, targetCount: diags.length }
}

function applyEdits(text: string, edits: readonly Edit[]): string {
  let out = text
  for (const e of [...edits].sort((a, b) => b.start - a.start))
    out = out.slice(0, e.start) + e.text + out.slice(e.end)
  return out
}

/** Run the codemod over `files` (root-relative or absolute); returns per-file reports. */
export function runCodemod(input: {
  root: string
  config: string
  files: readonly string[]
  write: boolean
}): FileReport[] {
  const options = loadCompilerOptions(resolve(input.root, input.config))
  const absFiles = input.files.map(f => (isAbsolute(f) ? f : resolve(input.root, f)))
  for (const f of absFiles) if (!existsSync(f)) throw new Error(`${TAG}: no such file ${f}`)
  const overlay = new Map<string, string>(absFiles.map(f => [f, readFileSync(f, 'utf8')]))
  const original = new Map(overlay)
  const reports = new Map<string, FileReport>(
    absFiles.map(f => [
      f,
      {
        file: relative(input.root, f),
        status: 'unchanged',
        targetBefore: 0,
        targetAfter: 0,
        sites: [],
      },
    ]),
  )
  const rewritten = new Map<string, SiteOutcome[]>(absFiles.map(f => [f, []]))
  const active = new Set(absFiles)
  let program: ts.Program | undefined
  let firstPass = true
  while (active.size > 0) {
    program = ts.createProgram(absFiles, options, overlayHost(options, overlay), program)
    const planned = new Map<
      string,
      { edits: Edit[]; target: number; others: Map<string, number> }
    >()
    for (const f of [...active]) {
      const sf = program.getSourceFile(f)
      if (!sf) throw new Error(`${TAG}: ${f} is not in the program`)
      const plan = planFile(program, sf)
      const report = reports.get(f)
      if (!report) throw new Error(`${TAG}: missing report for ${f}`)
      if (firstPass) report.targetBefore = plan.targetCount
      report.targetAfter = plan.targetCount
      report.sites = [...(rewritten.get(f) ?? []), ...plan.skips]
      if (plan.edits.length === 0) {
        active.delete(f)
        continue
      }
      planned.set(f, {
        edits: plan.edits,
        target: plan.targetCount,
        others: otherDiagnosticCounts(program, sf),
      })
      overlay.set(f, applyEdits(overlay.get(f) ?? '', plan.edits))
    }
    firstPass = false
    if (planned.size === 0) break
    const verified = ts.createProgram(absFiles, options, overlayHost(options, overlay), program)
    for (const [f, plan] of planned) {
      const sf = verified.getSourceFile(f)
      if (!sf) throw new Error(`${TAG}: ${f} vanished from the verification program`)
      const after = targetDiagnostics(verified, sf).length
      const othersAfter = otherDiagnosticCounts(verified, sf)
      const grew = [...othersAfter].some(([key, n]) => n > (plan.others.get(key) ?? 0))
      const report = reports.get(f)
      if (!report) throw new Error(`${TAG}: missing report for ${f}`)
      if (after >= plan.target || grew) {
        // Fail closed: discard every edit to this file (all passes) and stop rewriting it.
        overlay.set(f, original.get(f) ?? '')
        rewritten.set(f, [])
        report.status = 'verification_failed'
        report.sites = plan.edits.map(e => e.site)
        active.delete(f)
        continue
      }
      rewritten.set(f, [...(rewritten.get(f) ?? []), ...plan.edits.map(e => e.site)])
      report.status = 'rewritten'
      report.targetAfter = after
      report.sites = rewritten.get(f) ?? []
    }
  }
  for (const [f, report] of reports) {
    if (report.status !== 'rewritten') continue
    const text = overlay.get(f)
    if (input.write && text !== undefined && text !== original.get(f)) writeFileSync(f, text)
  }
  return [...reports.values()]
}

function renderReport(reports: readonly FileReport[], mode: 'dry_run' | 'write'): string {
  const lines: string[] = []
  for (const r of reports) {
    lines.push(
      `${r.file}: ${r.status} (exact-optional diagnostics ${r.targetBefore} -> ${r.targetAfter})`,
    )
    for (const s of r.sites) {
      const where = `  ${r.file}:${s.line}${s.property === null ? '' : ` .${s.property}`}`
      lines.push(s.kind === 'rewritten' ? `${where} rewritten` : `${where} skipped (${s.reason})`)
    }
  }
  const changed = reports.filter(r => r.status === 'rewritten').length
  lines.push(`${TAG}: ${mode === 'write' ? 'wrote' : 'would rewrite'} ${changed} file(s)`)
  return lines.join('\n')
}

/** CLI entry: 0 = ok, 1 = a file failed verification, 2 = usage / kernel refusal / setup error. */
export function main(argv: readonly string[] = process.argv.slice(2)): number {
  const args = parseCli(argv)
  if (args.kind === 'usage_error') {
    console.error(`${TAG}: ${args.message}`)
    return 2
  }
  try {
    const kernel = kernelFiles(args.root)
    const refused = args.files
      .map(f => relative(args.root, isAbsolute(f) ? f : resolve(args.root, f)))
      .filter(rel => kernel.has(rel))
    if (refused.length > 0 && !args.allowKernel) {
      console.error(
        `${TAG}: refusing kernel-manifest file(s) without --allow-kernel: ${refused.join(', ')}`,
      )
      return 2
    }
    const reports = runCodemod({
      root: args.root,
      config: args.config,
      files: args.files,
      write: args.mode === 'write',
    })
    console.log(
      args.json
        ? JSON.stringify({ mode: args.mode, reports }, null, 2)
        : renderReport(reports, args.mode),
    )
    return reports.some(r => r.status === 'verification_failed') ? 1 : 0
  } catch (err) {
    console.error(`${TAG}: ${(err as Error).message}`)
    return 2
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main()
}
