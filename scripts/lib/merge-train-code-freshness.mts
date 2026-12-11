/**
 * Merge-train code freshness: a long-lived queue consumer (`merge-queue-daemon.mjs --daemon`, or a
 * `--once --queued-only` / `--drain` sweep that keeps finding tickets) must not keep running the merge-train
 * code it loaded at start after a merge-train fix lands on the working tree it runs from.
 *
 * At process start the consumer records a fingerprint of that code: the git blob ids (same bytes as
 * `git hash-object`) of `scripts/merge-batch.mjs`, `scripts/pool-scheduler.mjs`,
 * `scripts/merge-queue-daemon.mjs` and `scripts/lib/{merge-train,merge-batch,merge-queue,pool,post-merge}-*.m*` (the post-merge review / P0
 * close modules run on the landing path too).
 * `drainRollingTrain` recomputes it at every cycle boundary (previous cycle settled, consumer flock released,
 * before the next claim). On a change it logs `CONSUMER_CODE_STALE old=<short> new=<short>` and stops
 * claiming; `--daemon` exits EX_TEMPFAIL (75) so systemd (`Restart=on-failure`) restarts it on fresh code.
 */
import { createHash } from 'node:crypto'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

/** sysexits EX_TEMPFAIL: the standing consumer exits with this so its supervisor restarts it. */
export const CONSUMER_CODE_STALE_EXIT = 75
const SCRIPTS_DIR = dirname(dirname(fileURLToPath(import.meta.url)))
const TOP_LEVEL = ['merge-batch.mjs', 'merge-queue-daemon.mjs', 'pool-scheduler.mjs']
const LIB_PREFIXES = ['merge-train-', 'merge-batch-', 'merge-queue-', 'pool-', 'post-merge-']
const CODE_EXT = /\.m[jt]s$/
const SHORT = 12

export type CodeFreshnessVerdict =
  | { readonly stale: false }
  | { readonly stale: true; readonly old: string; readonly new: string }

export interface CodeFreshness {
  check(): CodeFreshnessVerdict
}

/** Repo-relative merge-train code paths under `scriptsDir`, sorted. */
export function mergeTrainCodePaths(scriptsDir: string = SCRIPTS_DIR): string[] {
  const lib = readdirSync(join(scriptsDir, 'lib')).filter(
    f => CODE_EXT.test(f) && LIB_PREFIXES.some(p => f.startsWith(p)),
  )
  return [...TOP_LEVEL.map(f => `scripts/${f}`), ...lib.map(f => `scripts/lib/${f}`)].sort()
}

/** `git hash-object` of `content` without spawning git. */
export function gitBlobId(content: Buffer): string {
  return createHash('sha1').update(`blob ${content.length}\0`).update(content).digest('hex')
}

/** Fingerprint of the merge-train code in the working tree `scriptsDir` belongs to. */
export function mergeTrainCodeFingerprint(scriptsDir: string = SCRIPTS_DIR): string {
  const root = dirname(scriptsDir)
  const lines = mergeTrainCodePaths(scriptsDir).map(
    rel => `${gitBlobId(readFileSync(join(root, rel)))} ${rel}\n`,
  )
  return createHash('sha1').update(lines.join('')).digest('hex')
}

/**
 * Record `read()` now as the loaded-code baseline; `check()` re-reads it. An unreadable tree mid-checkout
 * counts as stale (fail closed: the restarted consumer re-reads a settled tree).
 */
export function createCodeFreshness(read: () => string, log: (msg: string) => void): CodeFreshness {
  const loaded = read()
  return {
    check() {
      let now: string
      try {
        now = read()
      } catch (err) {
        log(`code fingerprint unreadable: ${(err as Error).message}`)
        now = 'unreadable'
      }
      if (now === loaded) return { stale: false }
      const verdict = {
        stale: true,
        old: loaded.slice(0, SHORT),
        new: now.slice(0, SHORT),
      } as const
      log(`CONSUMER_CODE_STALE old=${verdict.old} new=${verdict.new}`)
      return verdict
    },
  }
}

/** This process's freshness tracker: baseline taken when the merge-train queue module loads. */
export const processCodeFreshness: CodeFreshness = createCodeFreshness(
  () => mergeTrainCodeFingerprint(),
  msg => process.stderr.write(`merge-train: ${msg}\n`),
)
