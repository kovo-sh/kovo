/**
 * Fail-closed format-equivalence predicate for confirmation-kernel files (KERNEL-OXFMT-MIGRATION PR-2).
 *
 * A touched kernel file is FORMAT-EQUIVALENT (exempt from the independent R3-05 review) only when BOTH hold:
 *   1. Exact formatter proof: the head bytes are byte-identical to `main`'s pinned oxfmt
 *      (`node_modules/.bin/oxfmt` at the exact version `main:package.json` pins) run with `main:.oxfmtrc.json`
 *      on the base bytes. The binary is looked up in `--root` first, then in the trusted script checkout
 *      (merge-slot worktrees have no `node_modules`), then beside the git common dir; whichever is found
 *      must still report the exact pinned semver.
 *   2. Strict paren-tolerant AST identity (`verifyFormatEquivalentTsAst` in `kernel-format-ast.ts`).
 *
 * Every doubt keeps the file BEHAVIORAL (normal review): added / deleted / renamed / type-changed files,
 * a kernel-manifest or formatter-config edit anywhere in the range, an unresolvable ref, a non-TS file, a
 * formatter version drift, or any formatter error.
 *
 * A merge host has neither the formatter nor the parser: there `main`'s copy of this file decides the candidates on one
 * pool node, in one round trip (kernel-format-op.mts through pool-op.mts), and no answer keeps every file behavioral.
 *
 * CLI: `node scripts/lib/kernel-format-equivalence.ts --base <ref> [--head <ref>] [--exact-base] [--root <dir>] [--json]
 * <kernel-file>...` diffs `merge-base(base, head)..head` (`--exact-base`: `base..head`); exit 0 only when every listed file
 * is format-equivalent, 1 otherwise, 2 on usage errors. Only a dispatcher or merge queue started before pool-op.mts
 * landed asks this way (its answer comes from `main`, so from this file); the CLI can go once none of those runs.
 */
import { realpathSync } from 'node:fs'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import {
  type Candidate,
  type FormatVerdicts,
  git,
  judgeHere,
  type KernelFormatEquivalenceOptions,
  type KernelFormatEquivalenceResult,
  type KernelFormatQuestion,
  type Outcome,
  partitionBy,
} from './kernel-format-judge.ts'
import { KERNEL_REVIEW_CHILD_TIMEOUT_MS } from './merge-train-kernel-review.mts'
import { poolOpPorts, runPoolOp } from './pool-op.mts'

/** `judgeHere`'s answer as a pool node's kernel-format-op.mts gives it, one verdict per candidate; else null. */
function decodeVerdicts(v: unknown, count: number): Outcome<FormatVerdicts> | null {
  const { ok, value, reason } = (v ?? {}) as { ok?: unknown; value?: unknown; reason?: unknown }
  if (ok === false && typeof reason === 'string') return { ok, reason }
  if (ok !== true || !Array.isArray(value) || value.length !== count) return null
  return value.every(r => r === null || typeof r === 'string') ? { ok, value } : null
}

/** The verdicts on `candidates`, decided here or on a pool node. */
function judgeCandidates(
  opts: KernelFormatEquivalenceOptions,
  candidates: readonly Candidate[],
): Outcome<FormatVerdicts> {
  const [base, head] = [opts.baseRef ?? '', opts.headRef].map(ref =>
    git(opts.rootDir, ['rev-parse', '--verify', `${ref}^{commit}`]),
  ) as [Outcome<string>, Outcome<string>]
  if (!base.ok) return base
  if (!head.ok) return head
  const range = { base: base.value.trim(), head: head.value.trim() }
  const run = runPoolOp<Outcome<FormatVerdicts>>(
    {
      label: 'kernel-format',
      script: 'scripts/lib/kernel-format-op.mts',
      input: { ...range, files: candidates.map(c => c.path) } satisfies KernelFormatQuestion,
      repo: opts.rootDir,
      tree: 'none',
      refs: [range.base, range.head],
      waitForCapacity: true,
      timeoutMs: KERNEL_REVIEW_CHILD_TIMEOUT_MS,
      here: () => judgeHere(opts.rootDir, candidates),
      decode: v => decodeVerdicts(v, candidates.length),
    },
    poolOpPorts(process.env),
  )
  return run.kind === 'answered'
    ? run.value
    : { ok: false, reason: `no pool verdict: ${run.reason}` }
}

/** Split touched kernel files into format-equivalent (review-exempt) vs. behavioral (fail-closed). */
export const partitionFormatEquivalentKernelFiles = (
  opts: KernelFormatEquivalenceOptions,
): KernelFormatEquivalenceResult =>
  partitionBy(opts, candidates => judgeCandidates(opts, candidates))

export function main(argv: string[]): number {
  let rootDir = process.cwd()
  let baseRef: string | null = null
  let headRef = 'HEAD'
  let json = false
  let exactBase = false
  const files: string[] = []
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!
    const value = (): string | null =>
      argv[i + 1] && !argv[i + 1]!.startsWith('--') ? argv[++i]! : null
    if (arg === '--json') json = true
    else if (arg === '--exact-base') exactBase = true
    else if (arg === '--base') baseRef = value()
    else if (arg === '--head') headRef = value() ?? ''
    else if (arg === '--root') rootDir = resolve(value() ?? '')
    else if (arg.startsWith('--')) {
      process.stderr.write(`kernel-format-equivalence: unknown argument ${arg}\n`)
      return 2
    } else files.push(arg)
  }
  if (!baseRef || !headRef || files.length === 0) {
    process.stderr.write(
      'usage: kernel-format-equivalence.ts --base <ref> [--head <ref>] [--exact-base] [--root <dir>] [--json] <file>...\n',
    )
    return 2
  }
  const mergeBase = git(
    rootDir,
    exactBase ? ['rev-parse', '--verify', `${baseRef}^{commit}`] : ['merge-base', baseRef, headRef],
  )
  const result = partitionFormatEquivalentKernelFiles({
    rootDir,
    baseRef: mergeBase.ok ? mergeBase.value.trim() : null,
    headRef,
    kernelFiles: files,
  })
  const allEquivalent = result.behavioral.length === 0
  if (json) process.stdout.write(`${JSON.stringify(result)}\n`)
  else {
    const lines = [
      `kernel-format-equivalence: ${result.formatEquivalent.length}/${files.length} format-equivalent`,
    ]
    for (const f of result.failures) lines.push(`  behavioral ${f.file}: ${f.reason}`)
    process.stdout.write(`${lines.join('\n')}\n`)
  }
  return allEquivalent ? 0 : 1
}

// realpath: a symlinked invocation must still run (never a silent exit 0 with no verdict).
const entry = process.argv[1] ? realpathSync(resolve(process.argv[1])) : null
if (entry && import.meta.url === pathToFileURL(entry).href) {
  process.exit(main(process.argv.slice(2)))
}
