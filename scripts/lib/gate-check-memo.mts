/**
 * worker-gate.sh's check-running role x the content-addressed check memo (C12; gate-memo.mts).
 *
 * `hits --base <ref>` / `pass --base <ref>`: stdin rows name gate checks, one per line:
 *   - `tsc`: the gate typecheck, `incremental-tsc.mts --gate` = `tsc --noEmit -p tsconfig.json` + the
 *     check-tsc-budget ceilings (gate-memo.mts `GATE_TSC_MEMO`, the very check pre-enqueue runs and records);
 *   - `unwired<TAB><label><TAB>node<TAB><script><TAB><args...>` / `static<TAB><label><TAB>node<TAB><script>...`.
 * `hits` repeats on stdout every row whose exact PASS is memoized; worker-gate skips exactly those. `pass` records
 * every row (worker-gate feeds only the checks that PASSed this run).
 *
 * Fail closed (every row runs fresh, `GATE_CHECK_MEMO_MISS reason=<why>` on stderr) when:
 *   - the memo is unavailable: `KOVO_GATE_NO_MEMO=1`, an unresolvable ref, or a checkout with tracked changes;
 *   - the checkout has untracked, non-ignored files (`git ls-files --others --exclude-standard`): a PASS may depend on
 *     a file the HEAD tree lacks, so neither `hits` nor `pass` touches the memo (`GATE_MEMO_SKIPPED reason=untracked`);
 *   - the diff `<merge-base>...HEAD` touches a confirmation-kernel file, a kernel manifest, a package manifest or
 *     a lockfile, or that diff / the kernel manifest cannot be read.
 * A memo entry matches only its exact key (gate-memo.mts): (HEAD tree, Node, TypeScript, installed deps, check) for a
 * tree-scoped check, plus the base commit for a check that reads the base ref (`staticMemoCheck`).
 *
 * Rows that never hit and are never recorded:
 *   - `NEVER_MEMOIZED` checks read inputs outside the tree (`build/`, commit trailers, provider secrets);
 *   - a row whose argv carries `--base` walks the base..HEAD commit range (authors, trailers, history), which two
 *     commit sets with one tree do not share.
 * Strict-scope is no memo row at all: it always runs.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, realpathSync } from 'node:fs'
import { basename } from 'node:path'
import { fileURLToPath } from 'node:url'
import { loadKernelManifestStrict } from '../kernel-manifest-membership.ts'
import {
  GATE_TSC_MEMO,
  openGateMemo,
  staticMemoCheck,
  type GateMemo,
  type MemoCheck,
} from './gate-memo.mts'
import { specId } from './static-check-specs.mts'

type Env = NodeJS.ProcessEnv
/** Registry checks that read inputs outside the tree: never reused from a memo (pre-enqueue skips them, or runs them on the tree alone). */
const NEVER_MEMOIZED: ReadonlySet<string> = new Set([
  'check-prod-deps',
  'check-provider-secrets',
  'check-contract-change',
  'check-verdict-flip',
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

/** One stdin row: its memo check, or why it never has one. */
type MemoRow =
  | { readonly kind: 'check'; readonly row: string; readonly check: MemoCheck }
  | { readonly kind: 'never'; readonly row: string; readonly reason: string }

/** Classify one stdin row of checkout `cwd`. */
function memoRow(cwd: string, row: string): MemoRow {
  if (row === 'tsc') return { kind: 'check', row, check: GATE_TSC_MEMO }
  const [id, label, cmd, script, ...args] = row.split('\t')
  if ((id !== 'static' && id !== 'unwired') || !label || !script)
    return { kind: 'never', row, reason: 'off_contract_row' }
  if (cmd !== 'node') return { kind: 'never', row, reason: 'not_a_node_check' }
  if (NEVER_MEMOIZED.has(specId({ script })))
    return { kind: 'never', row, reason: `reads_outside_tree:${specId({ script })}` }
  // A `--base` check walks the commit range (authors, trailers, history), not only the tree the memo is keyed on.
  if (args.includes('--base'))
    return { kind: 'never', row, reason: `reads_commit_range:${specId({ script })}` }
  return { kind: 'check', row, check: staticMemoCheck(cwd, { script, args }) }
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

/**
 * The one guard of both the `hits` and the `pass` path: the memo of checkout `cwd`, or null (stderr says why) when it
 * is unavailable or the checkout holds untracked, non-ignored files the HEAD tree the memo is keyed on lacks.
 */
function openCleanTreeMemo(cwd: string, base: string, env: Env): GateMemo | null {
  const ls = spawnSync('git', ['-C', cwd, 'ls-files', '--others', '--exclude-standard', '-z'], {
    encoding: 'utf8',
    maxBuffer: 64 << 20,
  })
  if (ls.status !== 0) {
    process.stderr.write(
      `GATE_MEMO_SKIPPED reason=untracked_unreadable status=${ls.status ?? ls.signal}\n`,
    )
    return null
  }
  const untracked = ls.stdout.split('\0').filter(Boolean).length
  if (untracked > 0) {
    process.stderr.write(`GATE_MEMO_SKIPPED reason=untracked n=${untracked}\n`)
    return null
  }
  return openGateMemo(cwd, base, env)
}

/** The rows of `rows` whose memo check is a fresh exact PASS (stderr: one hit / miss line per decision). */
function memoHits(cwd: string, base: string, rows: readonly string[], env: Env): string[] {
  const log = (line: string) => process.stderr.write(`${line}\n`)
  const refusal = memoRefusal(cwd, base)
  const memo: GateMemo | null = refusal ? null : openCleanTreeMemo(cwd, base, env)
  if (!memo) {
    log(`GATE_CHECK_MEMO_MISS rows=${rows.length} reason=${refusal ?? 'memo_unavailable'}`)
    return []
  }
  const hits: string[] = []
  for (const r of rows.map(row => memoRow(cwd, row))) {
    const what = r.row.split('\t').slice(0, 2).join(':')
    if (r.kind === 'never') log(`GATE_CHECK_MEMO_MISS check=${what} reason=${r.reason}`)
    else if (memo.hit(r.check)) hits.push(r.row)
    else
      log(`GATE_CHECK_MEMO_MISS check=${what} reason=no_exact_pass:${r.check.scope}:${r.check.id}`)
  }
  log(`GATE_CHECK_MEMO tree=${memo.tree.slice(0, 12)} hits=${hits.length} rows=${rows.length}`)
  return hits
}

/** Record the PASS of every memoizable row on checkout `cwd` against `base`; the recorded count, or null (no memo). */
function recordPasses(cwd: string, base: string, rows: readonly string[], env: Env): number | null {
  const memo = openCleanTreeMemo(cwd, base, env)
  if (!memo) return null
  let recorded = 0
  for (const r of rows.map(row => memoRow(cwd, row))) {
    if (r.kind === 'never') continue
    memo.pass(r.check)
    recorded++
  }
  return recorded
}

/** `node scripts/lib/gate-check-memo.mts hits|pass --base <ref>` (rows on stdin) in the gate checkout (cwd). */
function cli(argv: readonly string[], stdin: string, env: Env = process.env): number {
  const [mode, flag, base] = argv
  if ((mode !== 'hits' && mode !== 'pass') || flag !== '--base' || !base || argv.length !== 3) {
    process.stderr.write('usage: gate-check-memo.mts hits|pass --base <ref>  (rows on stdin)\n')
    return 2
  }
  const rows = stdin.split('\n').filter(Boolean)
  if (mode === 'pass') {
    const recorded = recordPasses(process.cwd(), base, rows, env)
    process.stderr.write(
      recorded === null
        ? `GATE_CHECK_MEMO_PASS_NOT_RECORDED rows=${rows.length} reason=memo_unavailable\n`
        : `GATE_CHECK_MEMO_PASS recorded=${recorded} rows=${rows.length}\n`,
    )
    return 0
  }
  for (const row of memoHits(process.cwd(), base, rows, env)) process.stdout.write(`${row}\n`)
  return 0
}

/** CLI entry: `argv` (without node + script) and the rows on stdin; the exit status. */
export async function main(argv: readonly string[]): Promise<number> {
  const chunks: Buffer[] = []
  for await (const chunk of process.stdin) chunks.push(Buffer.from(chunk as Buffer | string))
  const stdin = Buffer.concat(chunks).toString('utf8')
  try {
    return cli(argv, stdin)
  } catch (err) {
    // No answer is no hit: worker-gate runs every check fresh.
    process.stderr.write(`GATE_CHECK_MEMO_MISS reason=error:${(err as Error)?.message ?? err}\n`)
    return 1
  }
}

const entry = process.argv[1]
if (entry && existsSync(entry) && realpathSync(entry) === fileURLToPath(import.meta.url))
  process.exitCode = await main(process.argv.slice(2))
