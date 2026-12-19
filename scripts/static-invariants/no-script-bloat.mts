/**
 * NO-SCRIPT-BLOAT (a): structural anti-regrowth lock on the static-check surface (operator directive: structural and
 * load-independent, never a wall-clock threshold). Four invariants over the shared context (no extra walk: two
 * `ctx.list` reads and the shared AST cache):
 *
 *   1. `standalone-check`: the standalone `scripts/check-*.{ts,mts,mjs}` set is frozen at its post-purge snapshot
 *      (STANDALONE_CHECK_SCRIPTS). A new one fails; a deleted one must leave the list in the same diff.
 *   2. `baseline-json`: the `scripts/*-baseline.json` ratchet files are frozen the same way (BASELINE_JSONS): a new
 *      baseline JSON is a hand-edited conflict hub every lane rewrites.
 *   3. AST bans in `scripts/check-*` and `scripts/static-invariants/*.mts`:
 *      - `spawn-in-loop`: `execFileSync` / `spawnSync` / `execSync` / `gateGitRead` inside a `for` / `while` / `do`
 *        body or a `.map` / `.forEach` / `.flatMap` callback (per-commit / per-file process storms);
 *      - `regexp-in-loop`: `new RegExp(..)` there (precompile it outside the loop);
 *      - `create-program`: `ts.createProgram` outside the TypeChecker bedrock (TYPECHECKER_BEDROCK);
 *      - `plugin-fs`: `readdirSync` / `readFileSync` in a `scripts/static-invariants/*.mts` plugin (read `ctx`).
 *      Hits on main when the lock landed are pinned per file in AST_DEBT at their exact count: growth fails, and a
 *      shrink fails until the pin is lowered (or dropped) in the same diff.
 *   4. Each list is shrink-only: `scripts/check-zero-contention-registries.ts` holds its entry ceiling.
 */
import ts from 'typescript-v6'
import type {
  FixtureFiles,
  RepoInvariant,
  RepoInvariantContext,
} from '../check-repo-invariants.mts'

const NEW_CHECK_REMEDY =
  'Add a small plugin rule in scripts/static-invariants/*.mts instead of a new standalone scripts/check-* script.'

/** Shrink-only snapshot of the standalone check scripts (ceiling: check-zero-contention-registries.ts). */
const STANDALONE_CHECK_SCRIPTS: readonly string[] = [
  'scripts/check-adt-boundary-bans.mts',
  'scripts/check-adt-primitive-debt.mts',
  'scripts/check-agent-docs-tags.ts',
  'scripts/check-agents-md-size.ts',
  'scripts/check-architecture-ratchets.ts',
  'scripts/check-audit-code-regex.ts',
  'scripts/check-bl-heuristic-ratchet.mts',
  'scripts/check-boundaries-fast.ts',
  'scripts/check-brand-casts.ts',
  'scripts/check-budget-single-source.ts',
  'scripts/check-contract-change.ts',
  'scripts/check-council-report.mts',
  'scripts/check-council-signoff-citations.mts',
  'scripts/check-cutover-manifest.mts',
  'scripts/check-direct-db-writes.ts',
  'scripts/check-docs-flag-drift.mts',
  'scripts/check-empty-catch.ts',
  'scripts/check-exhaustive.ts',
  'scripts/check-experiments.ts',
  'scripts/check-extension-footprint.ts',
  'scripts/check-fixture-contamination.ts',
  'scripts/check-handle-teardown.ts',
  'scripts/check-host-order-window.ts',
  'scripts/check-kernel-evidence-firewall.ts',
  'scripts/check-kernel-guards.ts',
  'scripts/check-kernel-identity-primitives.ts',
  'scripts/check-kernel-obligation-ir.ts',
  'scripts/check-kernel-purity.ts',
  'scripts/check-kernel-review.ts',
  'scripts/check-kis-flips.mts',
  'scripts/check-layer-boundaries.ts',
  'scripts/check-live-custody.mts',
  'scripts/check-lossless-binding-firewall.ts',
  'scripts/check-merge-lock-no-child-wait.mts',
  'scripts/check-no-arbitrary-caps.ts',
  'scripts/check-no-new-mjs.mts',
  'scripts/check-no-oss-vuln-leaks.mts',
  'scripts/check-no-private-ts-unwrap.mts',
  'scripts/check-no-prose-regex.ts',
  'scripts/check-no-semantic-regex.ts',
  'scripts/check-oxfmt-changed.mjs',
  'scripts/check-plain-object-wire-keys.mts',
  'scripts/check-pool-lease-held.mts',
  'scripts/check-port-optionality.mts',
  'scripts/check-post-merge-review.mts',
  'scripts/check-principal-topology.ts',
  'scripts/check-prod-deps.ts',
  'scripts/check-prose-coaching-ratchet.mts',
  'scripts/check-provider-secrets.mts',
  'scripts/check-quirk-ratchet.ts',
  'scripts/check-readback-reader-binding.mts',
  'scripts/check-release-quarantine.mts',
  'scripts/check-repo-invariants.mts',
  'scripts/check-run-scoped-state.ts',
  'scripts/check-seam-reachability.ts',
  'scripts/check-security-optional.ts',
  'scripts/check-skill-read-limits.ts',
  'scripts/check-state-dir-reads.mts',
  'scripts/check-status-literals.ts',
  'scripts/check-strict-scope.ts',
  'scripts/check-test-live-state.mts',
  'scripts/check-test-signal.ts',
  'scripts/check-tp-scenarios.ts',
  'scripts/check-tsc-budget.ts',
  'scripts/check-unified-custody-and-address.mts',
  'scripts/check-unwired.ts',
  'scripts/check-v8-contamination.ts',
  'scripts/check-verdict-flip.ts',
  'scripts/check-worker-brief.mjs',
  'scripts/check-zero-contention-registries.ts',
]

/** Shrink-only snapshot of the ratchet baseline JSON files (ceiling: check-zero-contention-registries.ts). */
const BASELINE_JSONS: readonly string[] = [
  'scripts/adt-primitive-debt-baseline.json',
  'scripts/arbitrary-caps-baseline.json',
  'scripts/architecture-ratchets-baseline.json',
  'scripts/audit-code-regex-baseline.json',
  'scripts/bl-heuristic-baseline.json',
  'scripts/brand-casts-baseline.json',
  'scripts/evidence-binding-baseline.json',
  'scripts/fixture-contamination-baseline.json',
  'scripts/handle-leak-baseline.json',
  'scripts/handle-teardown-baseline.json',
  'scripts/host-order-window-baseline.json',
  'scripts/kernel-cycle-baseline.json',
  'scripts/kernel-identity-primitives-baseline.json',
  'scripts/kernel-seq-window-baseline.json',
  'scripts/layer-baseline.json',
  'scripts/mjs-legacy-baseline.json',
  'scripts/pipeline-flags-baseline.json',
  'scripts/plain-object-wire-keys-baseline.json',
  'scripts/port-optionality-baseline.json',
  'scripts/prose-coaching-baseline.json',
  'scripts/security-optional-baseline.json',
  'scripts/state-dir-reads-baseline.json',
  'scripts/status-literals-baseline.json',
  'scripts/test-path-literals-baseline.json',
  'scripts/tp-invariance-baseline.json',
  'scripts/unwired-baseline.json',
]

/** The TypeChecker bedrock: the only check scripts that may build a `ts.createProgram` (shrink-only). */
const TYPECHECKER_BEDROCK: readonly string[] = [
  'scripts/check-adt-boundary-bans.mts',
  'scripts/check-adt-primitive-debt.mts',
  'scripts/check-kernel-evidence-firewall.ts',
  'scripts/check-strict-scope.ts',
]

type AstRule = 'spawn-in-loop' | 'regexp-in-loop' | 'create-program' | 'plugin-fs'

/** Shrink-only `[rule, file, exact hit count]` pins of the hits on main when the lock landed. */
const AST_DEBT: readonly (readonly [AstRule, string, number])[] = [
  ['regexp-in-loop', 'scripts/check-fixture-contamination.ts', 1],
  ['regexp-in-loop', 'scripts/check-v8-contamination.ts', 1],
  ['create-program', 'scripts/check-merge-lock-no-child-wait.mts', 1],
  ['create-program', 'scripts/check-prose-coaching-ratchet.mts', 1],
]

const CHECK_SCRIPT = /^check-.+\.(?:ts|mts|mjs)$/
const BASELINE_JSON = /-baseline\.json$/
const SPAWNERS: ReadonlySet<string> = new Set([
  'execFileSync',
  'spawnSync',
  'execSync',
  'gateGitRead',
])
const ITERATORS: ReadonlySet<string> = new Set(['map', 'forEach', 'flatMap'])
const PLUGIN_FS: ReadonlySet<string> = new Set(['readdirSync', 'readFileSync'])
/** Raw-text prefilter (a superset of every AST seed, never a verdict): a file without one is never parsed. */
const SEEDS = [...SPAWNERS, ...PLUGIN_FS, 'RegExp', 'createProgram']

const REMEDY: Readonly<Record<AstRule, string>> = {
  'spawn-in-loop':
    'spawns a process per loop iteration; batch it into one git / oxfmt / node call outside the loop',
  'regexp-in-loop': 'compiles a RegExp per loop iteration; precompile it outside the loop',
  'create-program': `builds a ts.createProgram outside the TypeChecker bedrock (${TYPECHECKER_BEDROCK.join(', ')})`,
  'plugin-fs':
    'reads the filesystem directly; a static-invariants plugin reads the shared ctx (files/read/sourceFile)',
}

const nameOf = (e: ts.Expression): string | null =>
  ts.isIdentifier(e) ? e.text : ts.isPropertyAccessExpression(e) ? e.name.text : null

/** True when `node` runs once per iteration of an enclosing loop or iterator callback (lexically). */
function inLoop(node: ts.Node): boolean {
  for (let child = node, p = node.parent; p !== undefined; child = p, p = p.parent) {
    if (
      (ts.isForStatement(p) || ts.isForOfStatement(p) || ts.isForInStatement(p)) &&
      p.statement === child
    )
      return true
    if (ts.isForStatement(p) && (p.condition === child || p.incrementor === child)) return true
    if (
      (ts.isWhileStatement(p) || ts.isDoStatement(p)) &&
      (p.statement === child || p.expression === child)
    )
      return true
    if (
      ts.isCallExpression(p) &&
      (ts.isArrowFunction(child) || ts.isFunctionExpression(child)) &&
      p.arguments.some(a => a === child) &&
      ts.isPropertyAccessExpression(p.expression) &&
      ITERATORS.has(p.expression.name.text)
    )
      return true
  }
  return false
}

function astHits(sf: ts.SourceFile, plugin: boolean, bedrock: boolean): AstRule[] {
  const hits: AstRule[] = []
  const visit = (n: ts.Node): void => {
    if (ts.isCallExpression(n)) {
      const name = nameOf(n.expression)
      if (name !== null && SPAWNERS.has(name) && inLoop(n)) hits.push('spawn-in-loop')
      if (name === 'createProgram' && !bedrock && ts.isPropertyAccessExpression(n.expression))
        hits.push('create-program')
    }
    if (ts.isNewExpression(n) && nameOf(n.expression) === 'RegExp' && inLoop(n))
      hits.push('regexp-in-loop')
    if (plugin && ts.isIdentifier(n) && PLUGIN_FS.has(n.text)) hits.push('plugin-fs')
    n.forEachChild(visit)
  }
  visit(sf)
  return hits
}

/** Frozen-set diff of one directory listing against its shrink-only snapshot. */
function frozenSet(
  present: readonly string[],
  frozen: readonly string[],
  added: (rel: string) => string,
  list: string,
): string[] {
  const now = new Set(present)
  const known = new Set(frozen)
  return [
    ...present.filter(rel => !known.has(rel)).map(added),
    ...frozen
      .filter(rel => !now.has(rel))
      .map(rel => `${rel} is gone: drop it from ${list} (shrink-only) in the same diff`),
  ]
}

function check(ctx: RepoInvariantContext): string[] {
  const scripts = ctx.list('scripts').map(n => `scripts/${n}`)
  const checks = scripts.filter(rel => CHECK_SCRIPT.test(rel.slice('scripts/'.length)))
  const plugins = ctx
    .list('scripts/static-invariants')
    .filter(n => n.endsWith('.mts'))
    .map(n => `scripts/static-invariants/${n}`)
  const out = [
    ...frozenSet(
      checks,
      STANDALONE_CHECK_SCRIPTS,
      rel => `standalone-check: new ${rel}. ${NEW_CHECK_REMEDY}`,
      'STANDALONE_CHECK_SCRIPTS',
    ),
    ...frozenSet(
      scripts.filter(rel => BASELINE_JSON.test(rel)),
      BASELINE_JSONS,
      rel =>
        `baseline-json: new ${rel}; a baseline JSON is a hand-edited conflict hub: pin the ratchet structurally ` +
        '(a per-item fixture or a static-invariants plugin) instead',
      'BASELINE_JSONS',
    ),
  ]
  const counts = new Map<string, number>()
  for (const rel of [...checks, ...plugins]) {
    const text = ctx.read(rel)
    if (!SEEDS.some(seed => text.includes(seed))) continue
    const hits = astHits(
      ctx.sourceFile(rel),
      rel.startsWith('scripts/static-invariants/'),
      TYPECHECKER_BEDROCK.includes(rel),
    )
    for (const rule of hits) counts.set(`${rule} ${rel}`, (counts.get(`${rule} ${rel}`) ?? 0) + 1)
  }
  const pinned = new Map(AST_DEBT.map(([rule, rel, n]) => [`${rule} ${rel}`, n]))
  for (const key of new Set([...counts.keys(), ...pinned.keys()])) {
    const [rule, rel] = key.split(' ') as [AstRule, string]
    const n = counts.get(key) ?? 0
    const pin = pinned.get(key) ?? 0
    if (n > pin) out.push(`${rule}: ${rel} has ${n} hit(s) (pinned ${pin}): ${REMEDY[rule]}`)
    else if (n < pin)
      out.push(
        `${rule}: ${rel} shrank to ${n} hit(s): lower its AST_DEBT pin from ${pin} (shrink-only)`,
      )
  }
  return out
}

/** One planted hit per rule, used to rebuild the pinned debt exactly in the clean fixture. */
const SAMPLE: Readonly<Record<AstRule, string>> = {
  'spawn-in-loop': "for (const c of cs) spawnSync('git', ['show', c])\n",
  'regexp-in-loop': 'for (const w of ws) new RegExp(w)\n',
  'create-program': 'ts.createProgram([], {})\n',
  'plugin-fs': "readFileSync('x')\n",
}
const MAIN = 'export function main(): number {\n  return 0\n}\n'

/** Every frozen file present, each pinned file carrying exactly its pinned hits. */
function cleanTree(): Record<string, string> {
  const files: Record<string, string> = {}
  for (const rel of STANDALONE_CHECK_SCRIPTS) files[rel] = MAIN
  for (const rel of BASELINE_JSONS) files[rel] = '{}\n'
  for (const [rule, rel, n] of AST_DEBT) files[rel] = (files[rel] ?? '') + SAMPLE[rule].repeat(n)
  files['scripts/static-invariants/ok.mts'] =
    "const WORD = new RegExp('a+')\nexport const ok = (ctx: { read(r: string): string }) => " +
    "['x'].map(r => WORD.test(ctx.read(r)))\n"
  return files
}

const CLEAN: FixtureFiles = cleanTree()

export const invariant: RepoInvariant = {
  id: 'no-script-bloat',
  description:
    'scripts/check-* and scripts/*-baseline.json are frozen shrink-only; no spawn / RegExp in loops, no stray ' +
    'ts.createProgram, no direct fs reads in static-invariants plugins',
  check,
  fixtures: {
    clean: CLEAN,
    violating: {
      ...CLEAN,
      'scripts/check-new-guard.ts': MAIN,
      'scripts/new-ratchet-baseline.json': '{}\n',
      'scripts/static-invariants/bad.mts':
        "import { readdirSync } from 'node:fs'\nfor (const c of readdirSync('.')) execFileSync('git', ['log', c])\n" +
        "['a'].forEach(w => new RegExp(w))\nts.createProgram([], {})\n",
    },
  },
}
