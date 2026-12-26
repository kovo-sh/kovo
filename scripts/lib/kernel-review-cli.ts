import { resolve } from 'node:path'

const usage = `Kovo Independent Kernel Review Lane Gate (R3-05)

Usage:
  node scripts/check-kernel-review.ts [options]

Options:
  --base <ref>             Base git ref to diff against HEAD (default: HEAD~1)
  --root <dir>             Repository root directory (default: repo root)
  --widen <path>           Include an extra repo-relative file in the range check (repeatable)
  --json                   Emit structured JSON result
  --delta-session <json>   Also verify a proposed host pass=delta reviewer-session record's chain at HEAD
  --tp-twins-only          Judge only the TP-twin parity rule over <base>..HEAD (no review trailer needed)
  -h, --help               Show this help

Post-merge review backlog (Post-review: pending <review-id>; Expedited-kernel-fix: registers expedited-<sha12>):
  --fail-on-pending        Exit 1 while any kernel post-review is unclosed (flip / release backstop)
  --list-pending           List open/closed kernel post-reviews (exit 0 unless the scan itself fails);
                           scans HEAD's full history (no commit-count window)
  --range-only             With --base <ref>: scan only <ref>..HEAD (kovo-dispatch --kernel-review own-branch gate)
`

type ReviewCliArgs =
  | { kind: 'exit'; code: number }
  | {
      kind: 'pending'
      rootDir: string
      json: boolean
      pendingMode: 'fail' | 'list'
      since: string | null
    }
  | {
      kind: 'range'
      rootDir: string
      json: boolean
      baseRef: string
      deltaSession: string | undefined
      widen: readonly string[]
    }
  | {
      kind: 'tp-twins'
      rootDir: string
      json: boolean
      baseRef: string
      widen: readonly string[]
    }

function usageError(message: string): ReviewCliArgs {
  process.stderr.write(`error: ${message}\n`)
  return { kind: 'exit', code: 2 }
}

export function parseKernelReviewCli(argv: readonly string[], repoRoot: string): ReviewCliArgs {
  let rootDir = repoRoot
  let baseRef = 'HEAD~1'
  let explicitBase: string | null = null
  let rangeOnly = false
  let tpTwinsOnly = false
  let json = false
  let pendingMode: 'fail' | 'list' | null = null
  let deltaSession: string | undefined
  const widen: string[] = []

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!
    if (arg === '--help' || arg === '-h') {
      process.stdout.write(usage)
      return { kind: 'exit', code: 0 }
    }
    if (arg === '--json') {
      json = true
      continue
    }
    if (arg === '--fail-on-pending') {
      pendingMode = 'fail'
      continue
    }
    if (arg === '--list-pending') {
      pendingMode = pendingMode ?? 'list'
      continue
    }
    if (arg === '--range-only') {
      rangeOnly = true
      continue
    }
    if (arg === '--tp-twins-only') {
      tpTwinsOnly = true
      continue
    }
    if (arg === '--base') {
      const next = argv[i + 1]
      if (next === undefined) return usageError('--base requires a git ref')
      baseRef = next
      explicitBase = next
      i += 1
      continue
    }
    if (arg === '--widen') {
      const next = argv[i + 1]
      if (!next || next.startsWith('--')) return usageError('--widen requires a path')
      widen.push(next)
      i += 1
      continue
    }
    if (arg === '--delta-session') {
      const next = argv[i + 1]
      if (!next) return usageError('--delta-session requires a session record JSON')
      deltaSession = next
      i += 1
      continue
    }
    if (arg === '--root') {
      const next = argv[i + 1]
      if (!next) return usageError('--root requires a directory')
      rootDir = resolve(next)
      i += 1
      continue
    }
    return usageError(`unknown argument '${arg}'`)
  }

  if (pendingMode !== null && deltaSession !== undefined) {
    return usageError('--delta-session is a range (--base) check, not a post-review scan')
  }
  if (tpTwinsOnly && (pendingMode !== null || deltaSession !== undefined)) {
    return usageError('--tp-twins-only is a range (--base) check of its own')
  }
  if (rangeOnly && (pendingMode === null || explicitBase === null)) {
    return usageError('--range-only requires --fail-on-pending/--list-pending AND --base <ref>')
  }
  if (pendingMode !== null) {
    if (widen.length) return usageError('--widen requires a range check')
    return { kind: 'pending', rootDir, json, pendingMode, since: rangeOnly ? explicitBase : null }
  }
  if (tpTwinsOnly) return { kind: 'tp-twins', rootDir, json, baseRef, widen }
  return { kind: 'range', rootDir, json, baseRef, deltaSession, widen }
}
