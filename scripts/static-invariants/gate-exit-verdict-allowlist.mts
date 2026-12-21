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
 * `childVerdict(shellExit(rc), label, parse)` grades a gate's shell status (a worker-gate rc token, a relayed gate
 * exit) and keeps a free `parse` only to read the run's own output: a gate-exit predicate in that slot is the same
 * catch-all (QA 9bbe1d4c0: the static-lane classifier's `code => code === 0` graded a check's usage exit 2 as a branch
 * FAIL). A gate-exit predicate is a closed function (its body reads only its own bindings and literals) that never
 * returns null, so it names a verdict for EVERY exit; `code => (code === 0 ? out : null)` (reads the run) and
 * `() => null` (never a verdict) stay legal. The same holds for a spawned child's exit handed in as a function
 * parameter typed `ChildExit` (QA 0c835546a: the post-merge replay child's `noOutcomeError(id, exit: ChildExit)`
 * graded `code => code`, so a crash exit 1 / 2 without a ledgered row became a non-replayable `review_failed`): the
 * grader cannot know the child's exit contract, so a non-zero exit outside it must stay inconclusive. Tool probes
 * (`childVerdict(closeExit(...))` of git / systemctl, or a local `const exit: ChildExit` built from one) relay a
 * tool's own exit, not a gate's, and are out of scope.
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

/** childVerdict's parse slot: a closed, total function there is a gate-exit predicate. */
const CHILD_VERDICT = 'childVerdict'
const CHILD_VERDICT_PARSE_AT = 2
const SHELL_EXIT = 'shellExit'
const CHILD_EXIT_TYPE = 'ChildExit'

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

/** Names a function literal binds itself (parameters and local declarations, destructured too). */
function boundNames(fn: ts.ArrowFunction | ts.FunctionExpression): Set<string> {
  const names = new Set<string>()
  const bind = (name: ts.BindingName): void => {
    if (ts.isIdentifier(name)) names.add(name.text)
    else for (const e of name.elements) if (!ts.isOmittedExpression(e)) bind(e.name)
  }
  for (const p of fn.parameters) bind(p.name)
  const visit = (node: ts.Node): void => {
    if (ts.isVariableDeclaration(node) || ts.isParameter(node)) bind(node.name)
    if ((ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node)) && node.name)
      names.add(node.name.text)
    ts.forEachChild(node, visit)
  }
  visit(fn.body)
  return names
}

/** An identifier in a value position (not a property name / key / label). */
function isReference(id: ts.Identifier): boolean {
  const p = id.parent
  if (ts.isPropertyAccessExpression(p) && p.name === id) return false
  if (
    (ts.isPropertyAssignment(p) || ts.isMethodDeclaration(p) || ts.isPropertyDeclaration(p)) &&
    p.name === id
  )
    return false
  return !(ts.isLabeledStatement(p) || ts.isBreakOrContinueStatement(p))
}

/**
 * A gate-exit predicate: a function literal whose body reads nothing but its own bindings and literals (it never
 * looks at the run's output) and that never yields null, so it names a verdict for every exit
 * (`code => code`, `c => c === 0`, `() => true`).
 */
/** A function parameter named `name` annotated `ChildExit`: a spawned child's exit handed in by the caller. */
function isChildExitParam(fn: ts.Node, name: string): boolean {
  if (!ts.isFunctionLike(fn)) return false
  return fn.parameters.some(
    p =>
      ts.isIdentifier(p.name) &&
      p.name.text === name &&
      p.type !== undefined &&
      ts.isTypeReferenceNode(p.type) &&
      ts.isIdentifier(p.type.typeName) &&
      p.type.typeName.text === CHILD_EXIT_TYPE,
  )
}

/**
 * The exit argument is a graded child exit: a gate's shell status (`shellExit(rc)`, directly or through a local
 * `const`) or a spawned child's exit received as a `ChildExit`-typed parameter.
 */
function isGateShellExit(arg: ts.Expression | undefined): boolean {
  if (arg === undefined) return false
  const inner = unwrapExpression(arg)
  if (ts.isCallExpression(inner)) return calleeName(inner) === SHELL_EXIT
  if (!ts.isIdentifier(inner)) return false
  for (let scope: ts.Node | undefined = inner.parent; scope; scope = scope.parent) {
    if (isChildExitParam(scope, inner.text)) return true
    if (!ts.isBlock(scope) && !ts.isSourceFile(scope)) continue
    for (const st of scope.statements) {
      if (!ts.isVariableStatement(st)) continue
      for (const d of st.declarationList.declarations)
        if (ts.isIdentifier(d.name) && d.name.text === inner.text && d.initializer)
          return isGateShellExit(d.initializer)
    }
  }
  return false
}

function isGateExitPredicate(node: ts.Expression): boolean {
  const fn = unwrapExpression(node)
  if (!ts.isArrowFunction(fn) && !ts.isFunctionExpression(fn)) return false
  const bound = boundNames(fn)
  let open = false
  let nullable = false
  const visit = (n: ts.Node): void => {
    if (n.kind === ts.SyntaxKind.NullKeyword) nullable = true
    else if (ts.isIdentifier(n)) {
      if (n.text === 'undefined') nullable = true
      else if (isReference(n) && !bound.has(n.text)) open = true
    }
    ts.forEachChild(n, visit)
  }
  visit(fn.body)
  return !open && !nullable
}

/** Every scripts module that names a gate-verdict function or gateExits (one text read each; parse only those). */
function candidates(ctx: RepoInvariantContext): string[] {
  if (!ctx.exists(ROOT)) return []
  const names = [...GATE_VERDICT_FNS.keys(), 'gateExits', CHILD_VERDICT]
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
    if (ts.isCallExpression(node) && calleeName(node) === CHILD_VERDICT) {
      const parse = node.arguments[CHILD_VERDICT_PARSE_AT]
      if (parse !== undefined && isGateShellExit(node.arguments[0]) && isGateExitPredicate(parse))
        out.push(
          `${file}:${lineOf(sf, node)}: \`childVerdict\` grades a gate exit with a predicate that names a verdict ` +
            "for every exit; grade it through the gate's declared exits (gateVerdict(rc, label, X_EXITS)) so an exit " +
            'outside its contract (2: usage / a top-level catch) is inconclusive, never a verdict',
        )
    }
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
const CHILD_VERDICT_CLEAN_FILE = `${ROOT}/lib/fixture-child-parse.mts`
const CHILD_VERDICT_VIOLATING_FILE = `${ROOT}/lib/fixture-child-predicate.mts`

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

/** childVerdict parses that read the run's output, or never name a verdict: not gate-exit predicates. */
const CHILD_VERDICT_CLEAN = [
  "import { childVerdict, closeExit, shellExit, type ChildExit } from './merge-infra-verdict.mts'",
  'export function read(rc, run) {',
  "  return childVerdict(shellExit(rc), 'plan', code => (code === 0 ? run.stdout : null))",
  '}',
  'export function nothing(rc) {',
  "  return childVerdict(shellExit(rc), 'probe', () => null)",
  '}',
  'export function gitOk(r) {',
  "  return childVerdict(closeExit(r.status, r.signal, ''), 'git', code => code === 0)",
  '}',
  'export function replayed(id, exit: ChildExit) {',
  "  return childVerdict(exit, 'replay child', code => (code === 0 ? id : null))",
  '}',
  'export function summary(rc, out) {',
  '  const exit = shellExit(rc)',
  "  return childVerdict(exit, 'suite', code => {",
  '    const parsed = JSON.parse(out)',
  '    return parsed.ok === (code === 0) ? parsed : null',
  '  })',
  '}',
  '',
].join('\n')

/** The bug: childVerdict graded by an exit predicate, so a usage exit 2 is a FAIL verdict. */
const CHILD_VERDICT_VIOLATING = [
  "import { childVerdict, shellExit, type ChildExit } from './merge-infra-verdict.mts'",
  'export function lane(rc) {',
  "  return childVerdict(shellExit(rc), 'static lane', code => code === 0)",
  '}',
  'export function relay(rc) {',
  "  return childVerdict(shellExit(rc), 'relay', code => code)",
  '}',
  'export function always(rc) {',
  '  const exit = shellExit(rc)',
  "  return childVerdict(exit, 'always', () => true)",
  '}',
  'export function replayed(id, exit: ChildExit) {',
  "  return childVerdict(exit, 'replay child', code => code)",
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
    'every gateVerdict / syncGateVerdict / execVerdict call under scripts/ maps exits through an explicit verdict-exit allow-list (verdictExits / verdictExitsReading), never an identity or catch-all function, and no childVerdict grades a gate shell status (shellExit) or a ChildExit-typed parameter with a closed total predicate; a gate declares its exits once (exported gateExits) and callers naming it import that declaration',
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
      [CHILD_VERDICT_CLEAN_FILE]: CHILD_VERDICT_CLEAN,
    },
    violating: {
      [CLEAN_FILE]: CLEAN,
      [VIOLATING_FILE]: VIOLATING,
      [CALLEE_FILE]: CALLEE,
      [GUESSING_CALLER_FILE]: GUESSING_CALLER,
      [CHILD_VERDICT_CLEAN_FILE]: CHILD_VERDICT_CLEAN,
      [CHILD_VERDICT_VIOLATING_FILE]: CHILD_VERDICT_VIOLATING,
    },
  },
}
