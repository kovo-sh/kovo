#!/usr/bin/env node
/**
 * Zero-hub causal effects index generator (Golden Architecture Law #8; same train-time generated pattern as
 * `scripts/gen-kernel-manifest.ts`).
 *
 * Discovers every pure effect module under `src/server/kernel/causal/effects/*-effect.ts` (sorted by file name) and
 * writes `src/server/kernel/causal/effects/generated-effects-index.ts`: the kind-keyed `CAUSAL_EFFECT_REGISTRY` the
 * causal evaluator dispatches through, plus the derived `SelfControlledEffectClaim` union. A new effect is one new
 * `*-effect.ts` file and a regen; no central switch file is hand-edited, so parallel effect lanes never contend.
 *
 * Discovery is AST-only (TypeScript parser, no evaluation) and fails closed: every `definePureEffectModule(...)` call
 * must initialize a top-level `export const` and carry a string-literal `kind`; every `*-effect.ts` file must export
 * at least one module; a `kind` declared twice (in any files) is a collision. All discovery runs here at generation
 * time, so `src/server/kernel/**` keeps zero runtime I/O (Tenet 7).
 *
 * Usage:
 *   node scripts/gen-causal-effects-index.mts --check   # verify the committed index is fresh (default)
 *   node scripts/gen-causal-effects-index.mts --write   # regenerate the index
 *   node scripts/gen-causal-effects-index.mts --root <repo dir> [--check|--write]
 */
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript-v6'

export const EFFECTS_DIR_REL = 'src/server/kernel/causal/effects'
export const GENERATED_INDEX_REL = `${EFFECTS_DIR_REL}/generated-effects-index.ts`
const EFFECT_FILE_SUFFIX = '-effect.ts'
const DEFINE_FN = 'definePureEffectModule'
const CONTRACT_IMPORT = './effect-module-contract.ts'
// oxfmt print width (`.oxfmtrc.json`): longer import lines are emitted in oxfmt's wrapped form.
const OXFMT_PRINT_WIDTH = 100

export interface DiscoveredEffectModule {
  readonly kind: string
  readonly exportName: string
  readonly file: string
}

export type DiscoveryResult =
  | { readonly ok: true; readonly modules: readonly DiscoveredEffectModule[] }
  | { readonly ok: false; readonly errors: readonly string[] }

function isDefineCall(node: ts.Node): node is ts.CallExpression {
  return (
    ts.isCallExpression(node) &&
    ts.isIdentifier(node.expression) &&
    node.expression.text === DEFINE_FN
  )
}

function literalKind(call: ts.CallExpression): string | null {
  const [arg] = call.arguments
  if (call.arguments.length !== 1 || arg === undefined || !ts.isObjectLiteralExpression(arg))
    return null
  for (const prop of arg.properties) {
    if (!ts.isPropertyAssignment(prop) || !ts.isIdentifier(prop.name) || prop.name.text !== 'kind')
      continue
    const init = prop.initializer
    return ts.isStringLiteral(init) || ts.isNoSubstitutionTemplateLiteral(init) ? init.text : null
  }
  return null
}

function isExported(stmt: ts.VariableStatement): boolean {
  return (ts.getModifiers(stmt) ?? []).some(m => m.kind === ts.SyntaxKind.ExportKeyword)
}

/** Every effect module one source file declares (or the fail-closed reasons it cannot be discovered). */
function scanEffectFile(
  file: string,
  text: string,
): { modules: DiscoveredEffectModule[]; errors: string[] } {
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const modules: DiscoveredEffectModule[] = []
  const errors: string[] = []
  const anchored = new Set<ts.CallExpression>()
  for (const stmt of sf.statements) {
    if (!ts.isVariableStatement(stmt)) continue
    for (const decl of stmt.declarationList.declarations) {
      const init = decl.initializer
      if (init === undefined || !isDefineCall(init)) continue
      anchored.add(init)
      const where = `${file}:${sf.getLineAndCharacterOfPosition(decl.getStart(sf)).line + 1}`
      const constDecl = (stmt.declarationList.flags & ts.NodeFlags.Const) !== 0
      if (!isExported(stmt) || !constDecl || !ts.isIdentifier(decl.name)) {
        errors.push(
          `${where}: ${DEFINE_FN}(...) must initialize a top-level \`export const <name>\``,
        )
        continue
      }
      const kind = literalKind(init)
      if (kind === null) {
        errors.push(
          `${where}: ${decl.name.text} needs a single object-literal argument with a string-literal \`kind\``,
        )
        continue
      }
      modules.push({ kind, exportName: decl.name.text, file })
    }
  }
  const visit = (node: ts.Node): void => {
    if (isDefineCall(node) && !anchored.has(node)) {
      const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
      errors.push(
        `${file}:${line}: ${DEFINE_FN}(...) must initialize a top-level \`export const <name>\``,
      )
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  if (modules.length === 0 && errors.length === 0)
    errors.push(
      `${file}: no exported ${DEFINE_FN}(...) module (every *${EFFECT_FILE_SUFFIX} file declares >= 1)`,
    )
  return { modules, errors }
}

/** Discovers every effect module under `<rootDir>/src/server/kernel/causal/effects/` in deterministic order. */
export function discoverEffectModules(rootDir: string): DiscoveryResult {
  const dir = join(rootDir, EFFECTS_DIR_REL)
  if (!existsSync(dir)) return { ok: false, errors: [`${EFFECTS_DIR_REL}: directory missing`] }
  const files = readdirSync(dir)
    .filter(f => f.endsWith(EFFECT_FILE_SUFFIX))
    .sort()
  const modules: DiscoveredEffectModule[] = []
  const errors: string[] = []
  for (const file of files) {
    const scanned = scanEffectFile(file, readFileSync(join(dir, file), 'utf8'))
    modules.push(...scanned.modules)
    errors.push(...scanned.errors)
  }
  const ownerByKind = new Map<string, DiscoveredEffectModule>()
  for (const m of modules) {
    const prior = ownerByKind.get(m.kind)
    if (prior === undefined) ownerByKind.set(m.kind, m)
    else
      errors.push(
        `duplicate effect kind '${m.kind}': ${prior.file} (${prior.exportName}) and ${m.file} (${m.exportName})`,
      )
  }
  if (errors.length > 0) return { ok: false, errors }
  return {
    ok: true,
    modules: [...modules].sort((a, b) => (a.kind < b.kind ? -1 : a.kind > b.kind ? 1 : 0)),
  }
}

function importLine(names: readonly string[], from: string, typeOnly: boolean): string {
  const head = typeOnly ? 'import type' : 'import'
  const oneLine = `${head} { ${names.join(', ')} } from '${from}'`
  if (oneLine.length <= OXFMT_PRINT_WIDTH) return oneLine
  return `${head} {\n${names.map(n => `  ${n},\n`).join('')}} from '${from}'`
}

/** The generated index source for a discovered module set (pure; byte-stable for the same set). */
export function renderEffectsIndex(modules: readonly DiscoveredEffectModule[]): string {
  const byFile = new Map<string, string[]>()
  for (const m of modules) byFile.set(m.file, [...(byFile.get(m.file) ?? []), m.exportName])
  const imports = [
    importLine(['EffectClaimUnionOf', 'EffectRegistryOf'], CONTRACT_IMPORT, true),
    ...[...byFile.keys()]
      .sort()
      .map(file => importLine([...byFile.get(file)!].sort(), `./${file}`, false)),
  ]
  const entries = modules.map(m => `  ${m.kind}: ${m.exportName},`)
  return [
    '// GENERATED by scripts/gen-causal-effects-index.mts: DO NOT EDIT.',
    '// Regenerate: node scripts/gen-causal-effects-index.mts --write',
    '/**',
    ' * Every pure causal effect module discovered under `effects/*-effect.ts`, keyed by its own `kind` (sorted). A',
    ' * duplicate kind fails the generator (and would be a duplicate object key here).',
    ' */',
    ...imports,
    '',
    'const MODULES = {',
    ...entries,
    '}',
    'type EffectModules = typeof MODULES',
    '',
    '/** The kind-keyed registry `evaluator.ts` dispatches every module-backed effect claim through. */',
    'export const CAUSAL_EFFECT_REGISTRY: EffectRegistryOf<EffectModules> = Object.freeze(MODULES)',
    '',
    '/** One `{ kind, input }` claim per discovered module that carries its own control twin. */',
    "export type SelfControlledEffectClaim = EffectClaimUnionOf<EffectModules, 'effect_controlled'>",
    '',
  ].join('\n')
}

export type IndexCheck =
  | { readonly kind: 'fresh' }
  | { readonly kind: 'stale' | 'missing'; readonly expected: string }
  | { readonly kind: 'invalid'; readonly errors: readonly string[] }

export function checkEffectsIndex(rootDir: string): IndexCheck {
  const found = discoverEffectModules(rootDir)
  if (!found.ok) return { kind: 'invalid', errors: found.errors }
  const expected = renderEffectsIndex(found.modules)
  const path = join(rootDir, GENERATED_INDEX_REL)
  if (!existsSync(path)) return { kind: 'missing', expected }
  return readFileSync(path, 'utf8') === expected ? { kind: 'fresh' } : { kind: 'stale', expected }
}

type Mode = 'check' | 'write'

function parseArgs(argv: readonly string[]): { mode: Mode; rootDir: string } | string {
  let mode: Mode = 'check'
  let rootDir = resolve(fileURLToPath(new URL('..', import.meta.url)))
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a === '--check') mode = 'check'
    else if (a === '--write') mode = 'write'
    else if (a === '--root') {
      const v = argv[++i]
      if (v === undefined) return '--root needs a directory'
      rootDir = resolve(v)
    } else return `unknown argument ${a}`
  }
  return { mode, rootDir }
}

export function main(argv: readonly string[]): number {
  const args = parseArgs(argv)
  if (typeof args === 'string') {
    process.stderr.write(`causal-effects-index: FAIL (${args})\n`)
    return 2
  }
  const res = checkEffectsIndex(args.rootDir)
  if (res.kind === 'invalid') {
    for (const e of res.errors) process.stderr.write(`causal-effects-index: FAIL ${e}\n`)
    return 1
  }
  if (args.mode === 'write') {
    if (res.kind !== 'fresh')
      writeFileSync(join(args.rootDir, GENERATED_INDEX_REL), res.expected, 'utf8')
    process.stdout.write(`causal-effects-index: WROTE ${GENERATED_INDEX_REL}\n`)
    return 0
  }
  if (res.kind !== 'fresh') {
    process.stderr.write(
      `causal-effects-index: FAIL (${GENERATED_INDEX_REL} is ${res.kind}; run "node scripts/gen-causal-effects-index.mts --write")\n`,
    )
    return 1
  }
  process.stdout.write(`causal-effects-index: PASS (${GENERATED_INDEX_REL} fresh)\n`)
  return 0
}

const isMain = process.argv[1]
  ? import.meta.url === pathToFileURL(resolve(process.argv[1])).href
  : false
if (isMain) process.exit(main(process.argv.slice(2)))
