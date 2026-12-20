/**
 * Every gate module runs a repo script (`scripts/**`) against a candidate tree only through
 * scripts/lib/base-pinned-grader.mts (`runBasePinnedGrader` / `basePinnedGraderArgv` / `basePinnedGraderCmd`), which
 * reads the grader from a BASE commit. A gate that spawns `scripts/<grader>` with `cwd` set to the candidate worktree
 * lets a branch rewrite the grader to exit 0 and pass: QA bug hunts two cycles in a row (prove-flip, then the
 * pre-enqueue Proof-GT replay guard and the host deliverable checker).
 *
 * Gate modules are auto-discovered: every `scripts/lib/*.{mts,ts}` named `pre-enqueue-*`, `*-gate.*` or `*-gates.*`.
 * A violation is a call that passes an object literal with a `cwd` property while its arguments reference a repo node
 * script (a `scripts/....{mts,mjs,cjs,ts,js}` string literal or `join('scripts', ...)`), following lexical `const` and loop (`for ... of` / `in`) bindings; a call
 * to (or the result of) the primitive is the sanctioned path and is never followed.
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'

const LIB = 'scripts/lib'
const PRIMITIVE_SPECIFIER = './base-pinned-grader.mts'
const GATE_MODULE_RE = /^(?:pre-enqueue-.+|.+-gates?)\.m?ts$/
/** A node grader script (`.sh` is excluded: worker-gate.sh is the merged tree's own whole-tree gate by design). */
const REPO_SCRIPT_RE = /^(?:\.\/)?scripts\/\S+\.(?:mts|mjs|cjs|ts|js)$/

/** Every gate module (auto-discovered by name, so a new gate is covered on creation). */
const gateModules = (ctx: RepoInvariantContext): string[] =>
  ctx.exists(LIB)
    ? ctx
        .list(LIB)
        .filter(name => GATE_MODULE_RE.test(name))
        .map(name => `${LIB}/${name}`)
    : []

/** Local names bound to the primitive's exports. */
function primitiveNames(sf: ts.SourceFile): Set<string> {
  const names = new Set<string>()
  for (const st of sf.statements) {
    if (!ts.isImportDeclaration(st) || !ts.isStringLiteral(st.moduleSpecifier)) continue
    if (st.moduleSpecifier.text !== PRIMITIVE_SPECIFIER) continue
    const bindings = st.importClause?.namedBindings
    if (bindings && ts.isNamedImports(bindings))
      for (const el of bindings.elements) names.add(el.name.text)
  }
  return names
}

/**
 * The `const` / `let` initializer `name` lexically binds at `ref` (null: a parameter, an import or unbound). A
 * `for (const g of GUARDS)` / `for (const k in T)` binding resolves to the iterated expression (`g.script` reaches
 * `GUARDS`' script literals), a `for (let i = ...; ...)` binding to its initializer.
 */
function lexicalInit(name: string, ref: ts.Node): ts.Expression | null {
  for (let scope: ts.Node | undefined = ref.parent; scope; scope = scope.parent) {
    if (ts.isFunctionLike(scope) && scope.parameters.some(p => bindsName(p.name, name))) return null
    const loop = loopBinding(scope, name)
    if (loop !== undefined) return loop
    const statements = ts.isBlock(scope) || ts.isSourceFile(scope) ? scope.statements : null
    for (const st of statements ?? []) {
      if (!ts.isVariableStatement(st)) continue
      for (const d of st.declarationList.declarations)
        if (ts.isIdentifier(d.name) && d.name.text === name) return d.initializer ?? null
    }
  }
  return null
}

/** What a loop header binds `name` to (undefined: `scope` is no loop binding `name`). */
function loopBinding(scope: ts.Node, name: string): ts.Expression | null | undefined {
  const iterated = ts.isForOfStatement(scope) || ts.isForInStatement(scope)
  if (!iterated && !ts.isForStatement(scope)) return undefined
  const header = scope.initializer
  if (header === undefined || !ts.isVariableDeclarationList(header)) return undefined
  const d = header.declarations.find(decl => bindsName(decl.name, name))
  if (d === undefined) return undefined
  return iterated ? scope.expression : (d.initializer ?? null)
}

function bindsName(binding: ts.BindingName, name: string): boolean {
  if (ts.isIdentifier(binding)) return binding.text === name
  return binding.elements.some(e => !ts.isOmittedExpression(e) && bindsName(e.name, name))
}

const isCallTo = (node: ts.Node, names: ReadonlySet<string>): boolean =>
  ts.isCallExpression(node) && ts.isIdentifier(node.expression) && names.has(node.expression.text)

const isRepoScriptLiteral = (node: ts.Node): boolean =>
  (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) &&
  REPO_SCRIPT_RE.test(node.text)

/** `join('scripts', ...)` / `path.join('scripts', ...)`. */
function isScriptsJoin(node: ts.Node): boolean {
  if (!ts.isCallExpression(node)) return false
  const callee = node.expression
  const name = ts.isIdentifier(callee)
    ? callee.text
    : ts.isPropertyAccessExpression(callee)
      ? callee.name.text
      : ''
  const first = node.arguments[0]
  return (
    name === 'join' && first !== undefined && ts.isStringLiteral(first) && first.text === 'scripts'
  )
}

/** Does `root` reference a repo script path, following const bindings (never into the primitive)? */
function referencesRepoScript(root: ts.Node, primitive: ReadonlySet<string>): boolean {
  const seen = new Set<ts.Expression>()
  const scan = (node: ts.Node): boolean => {
    if (isCallTo(node, primitive)) return false
    if (isRepoScriptLiteral(node) || isScriptsJoin(node)) return true
    if (ts.isIdentifier(node)) {
      const init = lexicalInit(node.text, node)
      if (init && !seen.has(init)) {
        seen.add(init)
        if (scan(init)) return true
      }
    }
    return ts.forEachChild(node, child => (scan(child) ? true : undefined)) ?? false
  }
  return scan(root)
}

const hasCwd = (arg: ts.Expression): boolean =>
  ts.isObjectLiteralExpression(arg) &&
  arg.properties.some(
    p =>
      (ts.isPropertyAssignment(p) || ts.isShorthandPropertyAssignment(p)) &&
      ts.isIdentifier(p.name) &&
      p.name.text === 'cwd',
  )

function violations(file: string, sf: ts.SourceFile): string[] {
  const primitive = primitiveNames(sf)
  const out: string[] = []
  const visit = (node: ts.Node): void => {
    if (
      ts.isCallExpression(node) &&
      !isCallTo(node, primitive) &&
      node.arguments.some(hasCwd) &&
      node.arguments.some(a => referencesRepoScript(a, primitive))
    ) {
      const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
      out.push(
        `${file}:${line}: runs a repo script with a candidate \`cwd\`; run graders through ` +
          'scripts/lib/base-pinned-grader.mts (runBasePinnedGrader / basePinnedGraderArgv) so a branch never ' +
          'grades itself',
      )
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return out
}

const CLEAN_FILE = `${LIB}/pre-enqueue-fixture-replay.mts`
const VIOLATING_FILE = `${LIB}/fixture-deliverable-gate.mts`
const LOOP_CLEAN_FILE = `${LIB}/pre-enqueue-fixture-guards.mts`
const LOOP_VIOLATING_FILE = `${LIB}/pre-enqueue-fixture-loop.mts`

const CLEAN = [
  "import { spawnSync } from 'node:child_process'",
  "import { basePinnedGraderArgv, runBasePinnedGrader } from './base-pinned-grader.mts'",
  "const REPLAY = 'scripts/proof-gt-replay.mts'",
  'export function replay(wt, base, env) {',
  "  const g = { base, entry: REPLAY, args: ['--fail-on-fp'], subject: ['src'] }",
  '  return runBasePinnedGrader(g, { cwd: wt, env, timeoutMs: 1, maxBufferBytes: 1 })',
  '}',
  'export function placed(wt, base, runHeavy) {',
  '  const argv = basePinnedGraderArgv({ base, entry: REPLAY, args: [], subject: [] })',
  '  return runHeavy({ argv, cwd: wt })',
  '}',
  'export function tool(wt) {',
  "  return spawnSync('git', ['status'], { cwd: wt, encoding: 'utf8' })",
  '}',
  '',
].join('\n')

const VIOLATING = [
  "import { spawnSync } from 'node:child_process'",
  "import { join } from 'node:path'",
  "const CHECK = join('scripts', 'check-cutover-manifest.mts')",
  'export function check(wt, b64) {',
  "  const args = [CHECK, '--manifest-b64', b64]",
  "  return spawnSync(process.execPath, args, { cwd: wt, encoding: 'utf8' })",
  '}',
  'export function placed(wt, runHeavy) {',
  "  return runHeavy({ argv: [process.execPath, 'scripts/check-cutover-manifest.mts'], cwd: wt })",
  '}',
  '',
].join('\n')

/** The bug a for-of binding hid: each guard's script runs from the candidate tree (`g.script` of GUARDS). */
const LOOP_VIOLATING = [
  "import { spawnSync } from 'node:child_process'",
  "import { join } from 'node:path'",
  "const GUARDS = [{ label: 'trailer', script: 'scripts/check-contract-change.ts' }]",
  'export function guards(wt, env) {',
  '  for (const g of GUARDS) {',
  '    const script = join(wt, g.script)',
  "    spawnSync(process.execPath, [script, '--root', wt], { cwd: wt, env })",
  '  }',
  '  for (const { script } of GUARDS) spawnSync(process.execPath, [script], { cwd: wt, env })',
  '}',
  '',
].join('\n')

/** The same loop through the primitive: the base commit's guard reads the candidate through `--root`. */
const LOOP_CLEAN = [
  "import { spawnSync } from 'node:child_process'",
  "import { runBasePinnedGrader } from './base-pinned-grader.mts'",
  "const GUARDS = [{ label: 'trailer', script: 'scripts/check-contract-change.ts' }]",
  'export function guards(wt, base, env) {',
  '  for (const g of GUARDS) {',
  "    const grader = { base, entry: g.script, args: ['--root', wt], subject: [] }",
  '    runBasePinnedGrader(grader, { cwd: wt, env, timeoutMs: 1, maxBufferBytes: 1 })',
  '  }',
  '  for (const k in env) spawnSync(k, [], { cwd: wt })',
  '}',
  '',
].join('\n')

export const invariant: RepoInvariant = {
  id: 'gate-grader-base-pinned',
  description:
    'gate modules (scripts/lib/{pre-enqueue-*,*-gate,*-gates}.mts) run repo scripts against a candidate cwd only through scripts/lib/base-pinned-grader.mts',
  check(ctx) {
    return gateModules(ctx).flatMap(file => violations(file, ctx.sourceFile(file)))
  },
  fixtures: {
    clean: { [CLEAN_FILE]: CLEAN, [LOOP_CLEAN_FILE]: LOOP_CLEAN },
    violating: {
      [CLEAN_FILE]: CLEAN,
      [VIOLATING_FILE]: VIOLATING,
      [LOOP_CLEAN_FILE]: LOOP_CLEAN,
      [LOOP_VIOLATING_FILE]: LOOP_VIOLATING,
    },
  },
}
