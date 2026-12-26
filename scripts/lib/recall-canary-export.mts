/**
 * recall-canary-export: the post-pulse step that publishes a finished canary's kernel inputs as the anonymized
 * live-parity cassette bundle `micro-live.jsonl.gz` (`scripts/proof-gt-produce-cassettes.mts`).
 *
 * The producer runs on the machine that raced, where every cell keeps its `kovo.sqlite` beside its transcripts: raw rows
 * never leave it, and the bundle is published in THAT machine's cassette directory. The canary holds no ground truth, so
 * it never passes `--manifest`, and `latest.jsonl.gz` is never touched. The raced target names go to the producer's leak
 * guard over stdin (`--private-targets /dev/stdin`), so they are never written to a file.
 *
 * The outcome carries counts, digests and keyed tokens only: it is rebuilt field by field from the producer's `--json`
 * line, never copied. A failed export is a report warning, never a gate verdict: the race was already scored.
 */
import { lastJsonLine } from './recall-canary-collect.mjs'
import type { RunArgvResult } from './recall-canary-exec.mts'
import { shellQuote } from './shell-quote.mts'

export const EXPORT_FAILED_WARNING = 'live_parity_export_failed'
const LIVE_PARITY_ALIAS = 'micro-live.jsonl.gz'

export type CanaryExportStep =
  | { readonly kind: 'skipped'; readonly reason: 'playback' }
  | { readonly kind: 'produce'; readonly argv: readonly string[] }

export type CanaryExportOutcome =
  | { readonly kind: 'skipped'; readonly reason: 'playback' }
  | {
      readonly kind: 'published'
      readonly alias: typeof LIVE_PARITY_ALIAS
      readonly sha256: string
      readonly pulse: string
      readonly rows: number
      readonly refused: number
    }
  | { readonly kind: 'failed'; readonly exitCode: number; readonly reason: CanaryExportFailure }

type CanaryExportFailure = 'spawn_failed' | 'producer_exit_nonzero' | 'output_unparseable'

/** Plan step. `repoExpr`, `nodeExpr` and `transcriptsExpr` are shell-ready words; `sshHost: null` runs locally. */
export function canaryExportStep(a: {
  readonly playback: boolean
  readonly sshHost: string | null
  readonly repoExpr: string
  readonly nodeExpr: string
  readonly transcriptsExpr: string
  readonly runId: string
  readonly targets: readonly string[]
}): CanaryExportStep {
  // A playback re-derives an older pulse's rows: publishing them would pass them off as live.
  if (a.playback) return { kind: 'skipped', reason: 'playback' }
  const command = [
    `cd ${a.repoExpr} && printf '%s\\n' ${a.targets.map(shellQuote).join(' ')} |`,
    `${a.nodeExpr} scripts/proof-gt-produce-cassettes.mts --runs-dir ${a.transcriptsExpr}`,
    `--pulse ${shellQuote(a.runId)} --private-targets /dev/stdin --json`,
  ].join(' ')
  const argv =
    a.sshHost === null
      ? ['sh', '-c', command]
      : ['ssh', '-o', 'BatchMode=yes', '--', a.sshHost, command]
  return { kind: 'produce', argv }
}

const isCount = (v: unknown): v is number => Number.isInteger(v) && (v as number) >= 0

function publishedOf(stdout: string): CanaryExportOutcome | null {
  const doc: unknown = lastJsonLine(stdout)
  if (typeof doc !== 'object' || doc === null) return null
  const { alias, sha256, pulse, parity, refused } = doc as Record<string, unknown>
  if (alias !== LIVE_PARITY_ALIAS || !isCount(parity)) return null
  if (typeof sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(sha256)) return null
  if (typeof pulse !== 'string' || !/^pulse-[0-9a-f]+$/.test(pulse)) return null
  if (typeof refused !== 'object' || refused === null) return null
  const counts: unknown[] = Object.values(refused)
  if (!counts.every(isCount)) return null
  return {
    kind: 'published',
    alias,
    sha256,
    pulse,
    rows: parity,
    refused: counts.reduce((sum, n) => sum + n, 0),
  }
}

/** Run the planned export; every failure is a typed outcome. */
export async function exportCanaryCassettes(
  step: CanaryExportStep,
  run: (argv: readonly string[]) => Promise<RunArgvResult>,
): Promise<CanaryExportOutcome> {
  if (step.kind === 'skipped') return step
  const r = await run(step.argv)
  const failed = (reason: CanaryExportFailure): CanaryExportOutcome => ({
    kind: 'failed',
    exitCode: r.code,
    reason,
  })
  if (r.error !== undefined) return failed('spawn_failed')
  if (r.code !== 0) return failed('producer_exit_nonzero')
  return publishedOf(r.stdout) ?? failed('output_unparseable')
}
