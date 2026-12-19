/**
 * worker-gate.sh shard 1 x the content-addressed check memo (C12; `openGateMemo` in pre-enqueue-tree-attestation.mts).
 *
 * `hits --base <ref>`: stdin rows are the checks shard 1 is about to launch, one per line:
 *   - `tsc`: the gate typecheck, `incremental-tsc.mts --gate` = `tsc --noEmit -p tsconfig.json` + the
 *     check-tsc-budget ceilings;
 *   - `unwired<TAB><label><TAB>node<TAB><script><TAB><args...>` / `static<TAB><label><TAB>node<TAB><script>...`.
 * stdout repeats every row whose exact PASS is memoized on this checkout; worker-gate skips exactly those.
 *
 * Fail closed (every row runs fresh, `GATE_CHECK_MEMO_MISS reason=<why>` on stderr) when:
 *   - the memo is unavailable: `KOVO_GATE_NO_MEMO=1`, an unresolvable ref, or a checkout with tracked changes;
 *   - the diff `<merge-base>...HEAD` touches a confirmation-kernel file, a kernel manifest, a package manifest or
 *     a lockfile, or that diff / the kernel manifest cannot be read.
 * A memo entry matches only its exact key: (repository, HEAD tree, base commit, Node, TypeScript, installed deps, kind).
 *
 * What each row needs to hit:
 *   - a static / unwired row: the memo kind pre-enqueue records for that exact argv
 *     (`static:<specId>:<argv digest>`, pre-enqueue-static-ratchets.mts). Pre-enqueue never records
 *     `NEVER_MEMOIZED` checks; they read inputs outside the tree (`build/`, commit trailers, provider secrets),
 *     and this module refuses them even if an entry exists. A row whose argv carries `--base` is refused too: it
 *     walks the base..HEAD commit range, which two commit sets with one tree do not share.
 *   - `tsc`: BOTH pre-enqueue's `tsc` kind (the same project set, `tsconfig.json`) AND `GATE_TSC_BUDGET_KIND`. Only
 *     a gate typecheck PASS records the budget kind (`pass --base <ref>`): pre-enqueue never judges the budget.
 * Strict-scope is no memo row at all: it always runs.
 */
import { createHash } from 'node:crypto'
import { spawnSync } from 'node:child_process'
import { existsSync, readFileSync, realpathSync } from 'node:fs'
import { basename } from 'node:path'
import { fileURLToPath } from 'node:url'
import { loadKernelManifestStrict } from '../kernel-manifest-membership.ts'
import { specId } from './static-check-specs.mts'
import { openGateMemo, type GateMemo } from './pre-enqueue-tree-attestation.mts'

type Env = NodeJS.ProcessEnv
/** The tsconfig project set the gate typecheck checks (`incremental-tsc.mts`), the same one as pre-enqueue's `tsc`. */
const GATE_TSC_PROJECTS = ['tsconfig.json'] as const
const PRE_ENQUEUE_TSC_KIND = 'tsc'
/** A gate typecheck PASS: its project set type-checked clean AND within the check-tsc-budget ceilings. */
const GATE_TSC_BUDGET_KIND = `tsc-budget:${GATE_TSC_PROJECTS.join(',')}`
/** Registry checks that read inputs outside the tree: never reused from a memo (pre-enqueue skips them too). */
const NEVER_MEMOIZED: ReadonlySet<string> = new Set([
  'check-prod-deps',
  'check-provider-secrets',
  'check-contract-change',
  'check-verdict-flip',
  'check-fix-provenance',
])
/** Changed paths (by basename) whose toolchain effect a tree-keyed memo cannot vouch for. */
const MANIFEST_BASENAMES: ReadonlySet<string> = new Set([
  'kernel-manifest.json',
  'package.json',
  'package-lock.json',
  'npm-shrinkwrap.json',
  'pnpm-lock.yaml',
  'yarn.lock',
])

/** One stdin row: its memo kinds (all must hit), or why it never can. */
type MemoRow =
  | { readonly kind: 'kinds'; readonly row: string; readonly kinds: readonly string[] }
  | { readonly kind: 'never'; readonly row: string; readonly reason: string }

/** The memo kind pre-enqueue records for one registry check (pre-enqueue-static-ratchets.mts `memoKind`). */
function staticMemoKind(script: string, args: readonly string[]): string {
  const digest = createHash('sha256')
    .update(JSON.stringify([script, ...args]))
    .digest('hex')
    .slice(0, 12)
  return `static:${specId({ script })}:${digest}`
}

/** Classify one `hits` stdin row. */
function memoRow(row: string): MemoRow {
  if (row === 'tsc')
    return { kind: 'kinds', row, kinds: [PRE_ENQUEUE_TSC_KIND, GATE_TSC_BUDGET_KIND] }
  const [id, label, cmd, script, ...args] = row.split('\t')
  if ((id !== 'static' && id !== 'unwired') || !label || !script)
    return { kind: 'never', row, reason: 'off_contract_row' }
  if (cmd !== 'node') return { kind: 'never', row, reason: 'not_a_node_check' }
  if (NEVER_MEMOIZED.has(specId({ script })))
    return { kind: 'never', row, reason: `reads_outside_tree:${specId({ script })}` }
  // A `--base` check walks the commit range (authors, trailers, history), not only the tree the memo is keyed on.
  if (args.includes('--base'))
    return { kind: 'never', row, reason: `reads_commit_range:${specId({ script })}` }
  return { kind: 'kinds', row, kinds: [staticMemoKind(script, args)] }
}

/** Why a memo of checkout `cwd` against `base` may not be consulted (null: it may). */
function memoRefusal(cwd: string, base: string): string | null {
  const git = (args: string[]) =>
    spawnSync('git', ['-C', cwd, ...args], { encoding: 'utf8', maxBuffer: 64 << 20 })
  const mb = git(['merge-base', `${base}^{commit}`, 'HEAD'])
  if (mb.status !== 0) return 'merge_base_unresolvable'
  const diff = git([
    'diff',
    '--name-only',
    '-z',
    '--no-renames',
    `${mb.stdout.trim()}...HEAD`,
    '--',
  ])
  if (diff.status !== 0) return 'diff_unreadable'
  const changed = diff.stdout.split('\0').filter(Boolean)
  let kernel: ReadonlySet<string>
  try {
    kernel = loadKernelManifestStrict(cwd).files
  } catch (err) {
    return `kernel_manifest_unreadable:${String((err as Error).message)
      .split('\n')[0]!
      .replace(/\s+/g, '_')}`
  }
  const hit = changed.find(f => kernel.has(f) || MANIFEST_BASENAMES.has(basename(f)))
  return hit ? `${kernel.has(hit) ? 'kernel_file' : 'manifest_or_lockfile'}:${hit}` : null
}

/** The rows of `rows` whose every memo kind is a fresh exact PASS (stderr: one hit / miss line per decision). */
function memoHits(cwd: string, base: string, rows: readonly string[], env: Env): string[] {
  const log = (line: string) => process.stderr.write(`${line}\n`)
  const refusal = memoRefusal(cwd, base)
  const memo: GateMemo | null = refusal ? null : openGateMemo(cwd, base, env)
  if (!memo) {
    log(`GATE_CHECK_MEMO_MISS rows=${rows.length} reason=${refusal ?? 'memo_unavailable'}`)
    return []
  }
  const hits: string[] = []
  for (const r of rows.map(memoRow)) {
    const what = r.row.split('\t').slice(0, 2).join(':')
    if (r.kind === 'never') log(`GATE_CHECK_MEMO_MISS check=${what} reason=${r.reason}`)
    else if (r.kinds.every(k => memo.hit(k))) hits.push(r.row)
    else log(`GATE_CHECK_MEMO_MISS check=${what} reason=no_exact_pass:${r.kinds.join('+')}`)
  }
  log(`GATE_CHECK_MEMO tree=${memo.tree.slice(0, 12)} hits=${hits.length} rows=${rows.length}`)
  return hits
}

/** Record a clean gate typecheck (project set + budget) on checkout `cwd` against `base`; false when no memo. */
function recordGateTscPass(cwd: string, base: string, env: Env): boolean {
  const memo = openGateMemo(cwd, base, env)
  if (!memo) return false
  memo.pass(PRE_ENQUEUE_TSC_KIND)
  memo.pass(GATE_TSC_BUDGET_KIND)
  return true
}

/** `node scripts/lib/gate-check-memo.mts hits|pass-tsc --base <ref>` in the gate checkout (cwd). */
function cli(argv: readonly string[], stdin: string, env: Env = process.env): number {
  const [mode, flag, base] = argv
  if ((mode !== 'hits' && mode !== 'pass-tsc') || flag !== '--base' || !base || argv.length !== 3) {
    process.stderr.write(
      'usage: gate-check-memo.mts hits|pass-tsc --base <ref>  (hits: rows on stdin)\n',
    )
    return 2
  }
  if (mode === 'pass-tsc') {
    if (!recordGateTscPass(process.cwd(), base, env))
      process.stderr.write('GATE_CHECK_MEMO_PASS_NOT_RECORDED check=tsc reason=memo_unavailable\n')
    return 0
  }
  const rows = stdin.split('\n').filter(Boolean)
  for (const row of memoHits(process.cwd(), base, rows, env)) process.stdout.write(`${row}\n`)
  return 0
}

const entry = process.argv[1]
if (entry && existsSync(entry) && realpathSync(entry) === fileURLToPath(import.meta.url)) {
  try {
    const stdin = process.argv[2] === 'hits' ? readFileSync(0, 'utf8') : ''
    process.exitCode = cli(process.argv.slice(2), stdin)
  } catch (err) {
    // No answer is no hit: worker-gate runs every check fresh.
    process.stderr.write(`GATE_CHECK_MEMO_MISS reason=error:${(err as Error)?.message ?? err}\n`)
    process.exitCode = 1
  }
}
