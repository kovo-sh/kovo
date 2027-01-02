/**
 * NO-LIVE-LLM-IN-MERGE-GATE (DJ-5 S4): the merge gate stays `$0` and deterministic. No merge-gate script may
 *  - load a live model provider: the runtime import closure of every TypeScript gate (static and dynamic imports,
 *    scripts/lib/runtime-import-closure.mts) holds neither the live eval gateway nor the production provider. An
 *    `import(expr)` in it that cannot be bounded may load them, so it is refused too;
 *  - run a script whose own closure loads one, unless with the `$0` arguments that script's header declares
 *    (`@merge-gate-offline-argv`, scripts/lib/live-llm-eval-fence.mts: the rule the Deliverable Check shares). A script
 *    that is run, not loaded, is live-capable only by a provider its closure names: `KOVO_MERGE_GATE` stops the rest.
 *
 * Merge-gate scripts are auto-discovered: `scripts/worker-gate.sh`, `scripts/run-fast-tests.sh`, and every
 * `scripts/` / `scripts/lib/` file named `pre-enqueue-*` or `merge-train*`.
 *  - shell (`.sh`): each command line (backslash continuations joined) is split at every control operator (`;`, `&`,
 *    `|`, `(`, `)`, quoted or not) into simple commands, and each simple command into argv words;
 *  - TypeScript: each string literal naming a live-capable script is judged on the string literals of its nearest
 *    enclosing expression that carries a mode flag literal (the whole enclosing statement when none does: a missing
 *    mode fails closed).
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'
import {
  isLiveProvider,
  type LiveEvalTree,
  liveLlmEvalWhy,
  liveScriptOf,
} from '../lib/live-llm-eval-fence.mts'
import { runtimeClosure } from '../lib/runtime-import-closure.mts'

const FIXED_GATES: readonly string[] = ['scripts/worker-gate.sh', 'scripts/run-fast-tests.sh']
const GATE_DIRS: readonly string[] = ['scripts', 'scripts/lib']
const GATE_NAME_RE = /^(?:pre-enqueue-|merge-train).*\.(?:sh|mts|ts|mjs)$/
const TS_RE = /\.(?:mts|ts|mjs)$/
const MODE_FLAGS: readonly string[] = ['--mode', '--dry-run', '--live']
const SHELL_COMMAND_SPLIT_RE = /[;|&()]+/
const SHELL_WORD_SPLIT_RE = /[\s'"=]+/

/** Every merge-gate script (auto-discovered by name, so a new gate is covered on creation). */
function gateFiles(ctx: RepoInvariantContext): string[] {
  const found = FIXED_GATES.filter(f => ctx.exists(f))
  for (const dir of GATE_DIRS) {
    if (!ctx.exists(dir)) continue
    for (const name of ctx.list(dir)) if (GATE_NAME_RE.test(name)) found.push(`${dir}/${name}`)
  }
  return found
}

function shellViolations(file: string, text: string, tree: LiveEvalTree): string[] {
  const out: string[] = []
  let command = ''
  let startLine = 0
  text.split('\n').forEach((line, i) => {
    if (command === '') startLine = i + 1
    const continued = line.endsWith('\\')
    command += ` ${continued ? line.slice(0, -1) : line}`
    if (continued) return
    const code = command.trimStart()
    command = ''
    if (code.startsWith('#')) return
    for (const simple of code.split(SHELL_COMMAND_SPLIT_RE)) {
      const why = liveLlmEvalWhy(simple.split(SHELL_WORD_SPLIT_RE).filter(Boolean), tree)
      if (why) out.push(`${file}:${startLine}: ${why}`)
    }
  })
  return out
}

const literalText = (n: ts.Node): string | null =>
  ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n) ? n.text : null

/** Every string literal under `root`, in source order. */
function literals(root: ts.Node): string[] {
  const out: string[] = []
  const visit = (n: ts.Node): void => {
    const t = literalText(n)
    if (t !== null) out.push(t)
    ts.forEachChild(n, visit)
  }
  visit(root)
  return out
}

const isStatementPosition = (p: ts.Node): boolean =>
  ts.isSourceFile(p) || ts.isBlock(p) || ts.isModuleBlock(p) || ts.isCaseOrDefaultClause(p)

/** The literal argv a script literal sits in: its nearest ancestor holding a mode flag, else its statement. */
function argvOf(lit: ts.Node): string[] {
  for (let n: ts.Node = lit.parent; ; n = n.parent) {
    const words = literals(n)
    if (MODE_FLAGS.some(f => words.includes(f)) || isStatementPosition(n.parent)) return words
  }
}

function tsViolations(file: string, sf: ts.SourceFile, tree: LiveEvalTree): string[] {
  const out: string[] = []
  const visit = (n: ts.Node): void => {
    const t = literalText(n)
    if (t !== null && liveScriptOf(t, tree) !== null) {
      const why = liveLlmEvalWhy(argvOf(n), tree)
      const line = sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
      if (why) out.push(`${file}:${line}: ${why}`)
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

/**
 * A fixture's quoted `scripts/<name>.mts` literal, assembled at runtime: a literal repo path in this file's own source
 * would be a test-impact path edge to the real eval script (and every test reaching that script's dynamic imports).
 */
const script = (name: string): string => `'scripts/${name}.mts'`
const GATEWAY = ['scripts/lib', 'open-live-eval-provider.mts'].join('/')
/** An eval CLI that may open the gateway; `offline`: the `$0` arguments its header declares. */
const evalCli = (offline: string | null): string =>
  [
    '/**',
    ...(offline === null ? [] : [` * @merge-gate-offline-argv ${offline}`]),
    ' */',
    "import { open } from './lib/open-live-eval-provider.mts'",
    'open()',
    '',
  ].join('\n')
const evalPath = (name: string): string => script(name).slice(1, -1)
const EVAL_TREE = {
  [GATEWAY]: 'export const open = (): void => undefined\n',
  [evalPath('flash-dx-eval')]: evalCli(null),
  [evalPath('flash-gauntlet')]: evalCli('--mode smoke'),
  [evalPath('eval-tier2-stratified-live')]: evalCli('--dry-run'),
  [evalPath('eval-tier2-judged-replay')]: evalCli('default'),
}
/** Loads a sibling the way the gates do: a URL the folder resolves, never a literal specifier. */
const loads = (sibling: string): string =>
  `export const lib = await import(new URL('./${sibling}', import.meta.url).href)\n`
const CLEAN_TS = [
  `const TIER2 = { entry: ${script('eval-tier2-judged-replay')}, args: ['--json'] }`,
  'const SMOKE = {',
  `  entry: ${script('flash-gauntlet')},`,
  "  args: ['--mode', 'smoke', '--json'],",
  '}',
  `const SCREEN = { entry: ${script('eval-tier2-stratified-live')}, args: ['--dry-run'] }`,
  'export const graders = [TIER2, SMOKE, SCREEN]',
  '',
].join('\n')
const CLEAN_SH = [
  '#!/usr/bin/env bash',
  '# flash-dx-eval.mts is a Design Jam tool, never run here',
  'node scripts/flash-gauntlet.mts --mode smoke --json',
  'node scripts/eval-tier2-judged-replay.mts --json',
  'node scripts/eval-tier2-stratified-live.mts --dry-run --json',
  'node scripts/flash-gauntlet.mts --mode live --mode smoke && node scripts/eval-tier2-judged-replay.mts',
  '',
].join('\n')
const VIOLATING_TS = [
  `const LIVE = { entry: ${script('flash-gauntlet')}, args: ['--mode', 'live', '--json'] }`,
  `const DX = [${script('flash-dx-eval')}, '--min-pass-rate', '0.9']`,
  `const SCREEN = [${script('eval-tier2-stratified-live')}, '--live', '--out-dir', 'x']`,
  'export const graders = [LIVE, DX, SCREEN]',
  '',
].join('\n')
const VIOLATING_SH = [
  '#!/usr/bin/env bash',
  'node scripts/flash-dx-eval.mts --json',
  'node scripts/flash-dx-eval.mts --spec scripts/flash-dx-evals/decision-points.mts',
  'node scripts/flash-gauntlet.mts \\',
  '  --mode live',
  'node scripts/flash-gauntlet.mts --mode smoke && node scripts/flash-gauntlet.mts --mode live',
  'node scripts/flash-gauntlet.mts --mode smoke --mode live',
  'node scripts/eval-tier2-stratified-live.mts --live',
  'node scripts/eval-tier2-stratified-live.mts --json && echo --dry-run',
  '',
].join('\n')

export const invariant: RepoInvariant = {
  id: 'no-live-llm-in-merge-gate',
  description:
    'merge-gate scripts (worker-gate.sh, run-fast-tests.sh, pre-enqueue-*, merge-train*) never import a live model provider, directly or not, and run a script that does only with the $0 arguments its @merge-gate-offline-argv header declares',
  check(ctx) {
    const closure = runtimeClosure(ctx, isLiveProvider)
    const tree: LiveEvalTree = {
      exists: rel => ctx.exists(rel),
      read: rel => ctx.read(rel),
      reachesProvider: rel => closure.reaches(rel),
    }
    const gates = gateFiles(ctx)
    const loaded = closure.hits(gates.filter(f => TS_RE.test(f))).map(h => {
      const at = `${h.importer}:${h.line}`
      return h.kind === 'target'
        ? `${at}: a merge gate loads live provider ${h.target} through this import`
        : `${at}: a merge gate loads an import(expr) that cannot be bounded (${h.reason}): name the module in a literal`
    })
    const run = gates.flatMap(file =>
      TS_RE.test(file)
        ? tsViolations(file, ctx.sourceFile(file), tree)
        : shellViolations(file, ctx.read(file), tree),
    )
    return [...loaded, ...run]
  },
  fixtures: {
    clean: {
      ...EVAL_TREE,
      'scripts/lib/pre-enqueue-fixture-ratchet.mts': CLEAN_TS,
      'scripts/lib/pre-enqueue-fixture-loader.mts': loads('fixture-helper.mts'),
      'scripts/lib/fixture-helper.mts':
        "import type { open } from './open-live-eval-provider.mts'\nexport type Open = typeof open\n",
      'scripts/worker-gate.sh': CLEAN_SH,
    },
    violating: {
      ...EVAL_TREE,
      'scripts/lib/merge-train-fixture-eval.mts': VIOLATING_TS,
      'scripts/lib/pre-enqueue-fixture-loader.mts': loads('fixture-helper.mts'),
      'scripts/lib/fixture-helper.mts': "export { open } from './open-live-eval-provider.mts'\n",
      'scripts/lib/merge-train-fixture-opaque.mts':
        'export const load = (file: string) => import(file)\n',
      'scripts/run-fast-tests.sh': VIOLATING_SH,
    },
  },
}
