/**
 * A gate's child exit becomes a verdict only through an explicit exit allow-list: every `gateVerdict` /
 * `syncGateVerdict` / `execVerdict` call passes a `VerdictExits` built by `verdictExits({ 0: 'pass', 1: 'fail' })` or
 * `verdictExitsReading([0, 1], read)` (scripts/lib/merge-infra-verdict.mts), read from that gate script's own exit
 * contract. A free mapping function in that slot (`code => code`, `c => c === 0`, `() => detail`) is the
 * infra-fault-as-verdict class of three QA bug hunts in 24h: an exit 2 from a gate's top-level catch (a runtime throw,
 * OOM) read as a cacheable red main / branch FAIL. Any exit outside the list is `inconclusive` (retried, never cached).
 *
 *
 * A gate script declares its own exit vocabulary next to its main() (`export const X_EXITS = gateExits({ verdicts,
 * faults })`, merge-infra-verdict.mts) and every caller imports it: a caller's local guess or a shared 0 / 1 set got
 * the callee wrong both ways (QA 1b5ccd802: a kernel throw deferred as no verdict, a git-read fault failed a branch, a
 * typecheck's exit 2 recorded nothing). So a `gateExits(...)` call is only ever an exported top-level declaration, and
 * a gate-verdict caller that names a scripts module (a `'scripts/x.mts'` / `'../x.mts'` path literal) declaring one
 * must import that declaration from it.
 *
 * Auto-discovered over every `scripts/**` module (`.mts` / `.ts` / `.mjs` / `.js`: the untyped `.mjs` callers are
 * covered here, and at runtime by gateVerdict's brand check). AST check: a call to one of the gate-verdict functions
 * whose exit-mapping argument (the third) is an arrow function or function expression, or is missing; a non-exported
 * `gateExits(...)`; a caller naming a declaring callee without importing its declaration.
 */
import { posix } from 'node:path'
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'

const ROOT = 'scripts'
const EXTS: readonly string[] = ['.mts', '.ts', '.mjs', '.js']
/** Gate-verdict functions and the index of their exit-mapping argument. */
const GATE_VERDICT_FNS: ReadonlyMap<string, number> = new Map([
  ['gateVerdict', 2],
  ['syncGateVerdict', 2],
  ['execVerdict', 2],
])

const calleeName = (call: ts.CallExpression): string | null => {
  const callee = call.expression
  if (ts.isIdentifier(callee)) return callee.text
  if (ts.isPropertyAccessExpression(callee)) return callee.name.text
  return null
}

/** A free mapping function (through parens, `as` / `satisfies` / `!` wrappers): the identity / catch-all form. */
const isFunctionLiteral = (node: ts.Expression): boolean => {
  const inner = unwrapExpression(node)
  return ts.isArrowFunction(inner) || ts.isFunctionExpression(inner)
}

/** Every scripts module that names a gate-verdict function or gateExits (one text read each; parse only those). */
function candidates(ctx: RepoInvariantContext): string[] {
  if (!ctx.exists(ROOT)) return []
  const names = [...GATE_VERDICT_FNS.keys(), 'gateExits']
  return ctx
    .files(ROOT)
    .filter(f => EXTS.some(e => f.endsWith(e)))
    .filter(f => {
      const text = ctx.read(f)
      return names.some(name => text.includes(`${name}(`))
    })
}

const callsGateVerdict = (ctx: RepoInvariantContext, file: string): boolean =>
  [...GATE_VERDICT_FNS.keys()].some(name => ctx.read(file).includes(`${name}(`))

const lineOf = (sf: ts.SourceFile, node: ts.Node): number =>
  sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1

type DeclaredExits = { readonly names: readonly string[]; readonly calls: ReadonlySet<ts.Node> }

/** `export const X = gateExits(...)` top-level declarations: the module's declared exit vocabulary. */
function declaredExits(sf: ts.SourceFile): DeclaredExits {
  const names: string[] = []
  const calls = new Set<ts.Node>()
  for (const st of sf.statements) {
    if (!ts.isVariableStatement(st)) continue
    if (!st.modifiers?.some(m => m.kind === ts.SyntaxKind.ExportKeyword)) continue
    for (const d of st.declarationList.declarations) {
      const init = d.initializer === undefined ? undefined : unwrapExpression(d.initializer)
      if (!ts.isIdentifier(d.name) || init === undefined || !ts.isCallExpression(init)) continue
      if (calleeName(init) !== 'gateExits') continue
      names.push(d.name.text)
      calls.add(init)
    }
  }
  return { names, calls }
}

/** A path literal naming a scripts module, resolved repo-relative (null: not a module path). */
function modulePath(file: string, text: string): string | null {
  if (!EXTS.some(e => text.endsWith(e))) return null
  if (text.startsWith('./') || text.startsWith('../'))
    return posix.normalize(posix.join(posix.dirname(file), text))
  return text.startsWith(`${ROOT}/`) ? posix.normalize(text) : null
}

const isGateVerdictCall = (node: ts.Node): boolean =>
  ts.isCallExpression(node) && GATE_VERDICT_FNS.has(calleeName(node) ?? '')
const containsGateVerdictCall = (node: ts.Node): boolean =>
  isGateVerdictCall(node) || ts.forEachChild(node, containsGateVerdictCall) === true

/**
 * Every gateExits declaration a caller names (by a path literal at module top level or inside a function that
 * grades a gate exit, never prose in an unrelated function) must be imported from that module.
 */
function undeclaredCallees(ctx: RepoInvariantContext, file: string, sf: ts.SourceFile): string[] {
  const named = new Set<string>()
  const imported = new Map<string, Set<string>>()
  const visit = (node: ts.Node): void => {
    if (ts.isFunctionLike(node) && !containsGateVerdictCall(node)) return
    if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier)) {
      const target = modulePath(file, node.moduleSpecifier.text)
      const bindings = node.importClause?.namedBindings
      if (target !== null && bindings && ts.isNamedImports(bindings)) {
        const names = imported.get(target) ?? new Set<string>()
        for (const el of bindings.elements) names.add((el.propertyName ?? el.name).text)
        imported.set(target, names)
      }
      return
    }
    if (ts.isStringLiteralLike(node)) {
      const target = modulePath(file, node.text)
      if (target !== null && target !== file) named.add(target)
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  const out: string[] = []
  for (const target of named) {
    if (!ctx.exists(target) || !ctx.read(target).includes('gateExits(')) continue
    const declared = declaredExits(ctx.sourceFile(target)).names
    if (declared.length === 0) continue
    const got = imported.get(target)
    if (declared.some(n => got?.has(n))) continue
    out.push(
      `${file}: runs ${target}, which declares its exit vocabulary (${declared.join(', ')}); import it and pass it to ` +
        'the gate-verdict call instead of a local guess or a shared 0 / 1 set',
    )
  }
  return out
}

function violations(file: string, sf: ts.SourceFile): string[] {
  const out: string[] = []
  const declarations = declaredExits(sf).calls
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node) && calleeName(node) === 'gateExits' && !declarations.has(node))
      out.push(
        `${file}:${lineOf(sf, node)}: \`gateExits\` outside an exported top-level declaration; a gate declares its ` +
          'exit vocabulary once next to its main() (`export const X_EXITS = gateExits(...)`) and callers import it',
      )
    if (ts.isCallExpression(node)) {
      const name = calleeName(node)
      const at = name === null ? undefined : GATE_VERDICT_FNS.get(name)
      if (at !== undefined) {
        const mapping = node.arguments[at]
        if (mapping === undefined || isFunctionLiteral(mapping)) {
          const line = lineOf(sf, node)
          out.push(
            `${file}:${line}: \`${name}\` maps the exit with ${mapping ? 'a free function' : 'nothing'}; pass the ` +
              "gate's verdict exits (verdictExits({ 0: 'pass', 1: 'fail' }) / verdictExitsReading([0, 1], read)) " +
              'so an exit outside its contract (2: a top-level catch, OOM) is inconclusive, never a verdict',
          )
        }
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return out
}

const CLEAN_FILE = `${ROOT}/lib/pre-enqueue-fixture-gate.mts`
const VIOLATING_FILE = `${ROOT}/lib/fixture-replay-gate.mts`
const CALLEE_FILE = `${ROOT}/fixture-replay.mts`
const GUESSING_CALLER_FILE = `${ROOT}/lib/fixture-replay-guess.mts`

/** A gate declaring its exit vocabulary next to its main(). */
const CALLEE = [
  "import { gateExits } from './lib/merge-infra-verdict.mts'",
  'export const FIXTURE_REPLAY_EXITS = gateExits({',
  "  verdicts: { 0: 'pass', 1: 'fail', 2: 'kernel_threw' },",
  '  faults: { usage: 64, host: 75 },',
  '})',
  'export function main() {',
  '  return 0',
  '}',
  '',
].join('\n')

/** The caller imports the callee's declaration. */
const IMPORTING_CALLER = [
  "import { syncGateVerdict } from './merge-infra-spawn-sync.mts'",
  "import { FIXTURE_REPLAY_EXITS } from '../fixture-replay.mts'",
  "const SCRIPT = 'scripts/fixture-replay.mts'",
  'export function grade(r) {',
  '  return syncGateVerdict(r, SCRIPT, FIXTURE_REPLAY_EXITS)',
  '}',
  '',
].join('\n')

/** The bug: a shared 0 / 1 set and an inline gateExits guess for a callee that declares its own exits. */
const GUESSING_CALLER = [
  "import { gateExits, STATIC_CHECK_EXITS } from './merge-infra-verdict.mts'",
  "import { syncGateVerdict } from './merge-infra-spawn-sync.mts'",
  "const SCRIPT = 'scripts/fixture-replay.mts'",
  'export function grade(r) {',
  '  return syncGateVerdict(r, SCRIPT, STATIC_CHECK_EXITS)',
  '}',
  'export function guess(r) {',
  "  return syncGateVerdict(r, SCRIPT, gateExits({ verdicts: { 0: 'pass' }, faults: {} }))",
  '}',
  '',
].join('\n')

const CLEAN = [
  "import { foldInfraVerdict, gateVerdict, verdictExits, verdictExitsReading } from './merge-infra-verdict.mts'",
  "import { syncGateVerdict } from './merge-infra-spawn-sync.mts'",
  "const REPLAY_EXITS = verdictExits({ 0: 'pass', 1: 'fail' })",
  'export function replay(r) {',
  "  return foldInfraVerdict(syncGateVerdict(r, 'replay', REPLAY_EXITS), {",
  '    conclusive: v => v,',
  "    inconclusive: () => 'fault',",
  '  })',
  '}',
  'export function plan(rc, out) {',
  "  return gateVerdict(rc, 'plan', verdictExitsReading([0], () => out.trim() || null))",
  '}',
  '',
].join('\n')

const VIOLATING = [
  "import { gateVerdict } from './merge-infra-verdict.mts'",
  "import { syncGateVerdict } from './merge-infra-spawn-sync.mts'",
  'export function replay(r) {',
  "  return syncGateVerdict(r, 'replay', code => code)",
  '}',
  'export function gate(rc) {',
  "  return gateVerdict(rc, 'gate', c => c === 0)",
  '}',
  '',
].join('\n')

export const invariant: RepoInvariant = {
  id: 'gate-exit-verdict-allowlist',
  description:
    'every gateVerdict / syncGateVerdict / execVerdict call under scripts/ maps exits through an explicit verdict-exit allow-list (verdictExits / verdictExitsReading), never an identity or catch-all function; a gate declares its exits once (exported gateExits) and callers naming it import that declaration',
  check(ctx) {
    return candidates(ctx).flatMap(file => {
      const sf = ctx.sourceFile(file)
      return [
        ...violations(file, sf),
        ...(callsGateVerdict(ctx, file) ? undeclaredCallees(ctx, file, sf) : []),
      ]
    })
  },
  fixtures: {
    clean: {
      [CLEAN_FILE]: CLEAN,
      [CALLEE_FILE]: CALLEE,
      [`${ROOT}/lib/fixture-replay-caller.mts`]: IMPORTING_CALLER,
    },
    violating: {
      [CLEAN_FILE]: CLEAN,
      [VIOLATING_FILE]: VIOLATING,
      [CALLEE_FILE]: CALLEE,
      [GUESSING_CALLER_FILE]: GUESSING_CALLER,
    },
  },
}
