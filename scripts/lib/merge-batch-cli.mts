/**
 * CLI surface of scripts/merge-batch.mjs (split out of the 800+ line merge train): the usage text, the argv parser,
 * and the human summary table. merge-batch.mjs re-exports all three.
 */

interface Row {
  readonly branch: string
  readonly status: string
  readonly sha: string
  readonly elapsedMs: number
  readonly note: string
}
/** The merge-batch summary fields the table renders. */
interface Summary {
  readonly base: string
  readonly baseSha: string
  readonly dryRun: boolean
  readonly gateCalls: number
  readonly elapsedMs: number
  readonly results: readonly Row[]
  readonly merged: readonly string[]
  readonly hooks?: Readonly<Record<string, string>>
  readonly postMergeReview?: {
    readonly started?: boolean
    readonly reviewId?: string
    readonly logPath?: string
    readonly skipped?: string
    readonly error?: string
  } | null
}
export interface MergeBatchArgs {
  branches: string[]
  base: string
  remoteGate: string
  clearRedLock: boolean
  push: boolean
  dryRun: boolean
  json: boolean
  help: boolean
  syncWarmFarm?: boolean
  opusReview?: boolean
  integration?: boolean
}

const short = (sha: string) => (sha ? sha.slice(0, 8) : '-')

export const USAGE = `Usage: node scripts/merge-batch.mjs <branch1> [branch2 ...] [--base main]
         [--remote-gate auto|force|off] [--clear-red-lock] [--push] [--sync-warm-farm] [--dry-run]
         [--no-opus-review] [--integration] [--json]

Speculative batch merge train: combines N disjoint ready branches into ONE ephemeral merge tip,
runs ONE gate, fast-forwards <base> on PASS, and on FAIL gates every member solo in parallel
(one gate per eligible pool node; local only when < 2 remotes are eligible), landing solo passers
in rolling groups as slots free up (binary bisect over a group's passers if that group fails).

  --base <ref>          branch to fast-forward (default: main)
  --remote-gate <mode>  auto (pool node, local fallback) | force (remote only) | off (local only)
  --clear-red-lock      allow running while main-red.lock exists; removed after a PASS landing
  --push                push every landing to origin <base> right as it lands (also KOVO_MERGE_AUTO_PUSH=1;
                        origin moved -> re-gate on its tip; other push failures warn, end-of-run push retries)
  --sync-warm-farm      bash scripts/sync-warm-farm.sh --ref <base> after a PASS landing (also
                        KOVO_MERGE_AUTO_SYNC_FARM=1; offline host / sync failure only warns)
  --dry-run             gate + bisect, but never stamp notes or move <base>
  --no-opus-review      skip the detached post-merge 8-Rule Opus seam review (also KOVO_NO_OPUS_REVIEW=1)
  --integration         integration promotion: an engine/budgets tip also runs the early Layer-1 flip gate
                        before landing (as for agents/c*-cutover refs; scripts/lib/merge-early-layer1.sh)
  --json                machine-readable result on stdout

Statuses: MERGED WOULD_MERGE NOOP MISSING BLOCKED_RED_MAIN BLOCKED_KERNEL_REVIEW
          CONFLICT_DEFERRED GATE_FAILED GATE_UNAVAILABLE BASE_MOVED FF_FAILED
`

export function formatTable(s: Summary): string {
  const rows = [
    ['BRANCH', 'STATUS', 'SHA', 'ELAPSED', 'NOTE'],
    ...s.results.map(r => [
      r.branch,
      r.status,
      short(r.sha),
      `${(r.elapsedMs / 1000).toFixed(1)}s`,
      r.note,
    ]),
  ]
  const w = [0, 1, 2, 3].map(i => Math.max(...rows.map(r => r[i].length)))
  const lines = rows.map(r =>
    r
      .map((c, i) => (i < 4 ? c.padEnd(w[i]) : c))
      .join(' | ')
      .trimEnd(),
  )
  const pm = s.postMergeReview
  const pmState = pm?.started
    ? `started ${pm.reviewId} (${pm.logPath})`
    : `not started (${pm?.skipped || pm?.error})`
  if (pm) lines.push(`merge-batch: post-merge review ${pmState}`)
  if (s.hooks)
    lines.push(
      `merge-batch: post-landing ${Object.entries(s.hooks)
        .map(([k, v]) => `${k}=${v}`)
        .join(' ')}`,
    )
  const secs = (s.elapsedMs / 1000).toFixed(1)
  lines.push(
    `merge-batch: ${s.merged.length}/${s.results.length} landed on ${s.base}@${short(s.baseSha)} ` +
      `with ${s.gateCalls} gate run(s) in ${secs}s${s.dryRun ? ' (dry-run)' : ''}`,
  )
  return `${lines.join('\n')}\n`
}

export function parseArgs(argv: readonly string[]): MergeBatchArgs {
  const o: MergeBatchArgs = {
    branches: [],
    base: 'main',
    remoteGate: 'auto',
    clearRedLock: false,
    push: false,
    dryRun: false,
    json: false,
    help: false,
  }
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i]
    const val = () => {
      const v = argv[++i]
      if (!v || v.startsWith('--')) throw new Error(`${a} requires a value`)
      return v
    }
    if (a === '-h' || a === '--help') o.help = true
    else if (a === '--base') o.base = val()
    else if (a.startsWith('--base=')) o.base = a.slice(7)
    else if (a === '--remote-gate') o.remoteGate = val()
    else if (a.startsWith('--remote-gate=')) o.remoteGate = a.slice(14)
    else if (a === '--clear-red-lock') o.clearRedLock = true
    else if (a === '--push') o.push = true
    else if (a === '--sync-warm-farm') o.syncWarmFarm = true
    else if (a === '--dry-run') o.dryRun = true
    else if (a === '--no-opus-review') o.opusReview = false
    else if (a === '--json') o.json = true
    else if (a === '--integration') o.integration = true
    else if (a.startsWith('-')) throw new Error(`unknown flag: ${a}`)
    else o.branches.push(a)
  }
  if (!['auto', 'force', 'off'].includes(o.remoteGate))
    throw new Error(`invalid --remote-gate '${o.remoteGate}' (expected auto|force|off)`)
  if (!o.help && !o.branches.length) throw new Error('at least one branch is required')
  return o
}
