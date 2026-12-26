/**
 * What an integration-branch sync that stays unsynced says on the job's result line: the failed check, the exact
 * retry command and the conflicting files.
 *
 *   - `readFailedCheck`: the check a resolver child's own `PREFLIGHT_GATE_CAUSE` line names (its full stderr is read;
 *     kovo-dispatch-target-branch.mts `spawnResolverDispatch`).
 *   - `writeResolverRetry`: `<resolver dir>/retry.sh`, the resolver's exact argv. The dir (with its brief) is kept only
 *     after a failure, so `bash <dir>/retry.sh` resumes the kept `agents/<stream>` branch.
 *   - `targetSyncJobDetail`: the row detail of a job that never launched because its target stayed unsynced. The check
 *     and the command come before the file list: a clipped table row loses file names first, and the
 *     `TARGET_SYNC_FAILED` log line always carries all three in full.
 */
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import type { TargetSync } from './kovo-dispatch-target-branch.mts'
import { shellQuote } from './shell-quote.mts'

/** The failed phase and / or test that `line` names for `stream`, or null when it is no cause line of that job. */
export function readFailedCheck(line: string, stream: string): string | null {
  const at = line.indexOf(`PREFLIGHT_GATE_CAUSE job=${stream} `)
  if (at < 0) return null
  const fields = line.slice(at)
  const phase = /\bphase="((?:[^"\\]|\\.)*)"/.exec(fields)?.[1]
  const check = /\bcheck="((?:[^"\\]|\\.)*)"/.exec(fields)?.[1]
  const test = /\btest=(\S+)/.exec(fields)?.[1]
  const named = [phase ?? check, test].filter(Boolean).join(' ')
  return named || `unparsed gate output,${/ log=\S+/.exec(fields)?.[0] ?? ' no log'}`
}

/** Write the resolver's exact relaunch script into its dir; returns the command that runs it. */
export function writeResolverRetry(dir: string, repoRoot: string, argv: readonly string[]): string {
  const file = join(dir, 'retry.sh')
  const cmd = [process.execPath, ...argv].map(a => shellQuote(a)).join(' ')
  writeFileSync(file, `#!/usr/bin/env bash\ncd ${shellQuote(repoRoot)} && exec ${cmd}\n`, {
    mode: 0o700,
  })
  return `bash ${shellQuote(file)}`
}

/** `check="..." retry="..." files=a,b` of an unresolved sync. */
export function unresolvedFields(u: {
  readonly failedCheck: string
  readonly retry: string
  readonly files: readonly string[]
}): string {
  return `check=${JSON.stringify(u.failedCheck)} retry=${JSON.stringify(u.retry)} files=${u.files.join(',')}`
}

/** Row detail of a job whose integration branch could not be synced (it never launched). */
export function targetSyncJobDetail(s: Extract<TargetSync, { ok: false }>): string {
  switch (s.status) {
    case 'unresolved':
      return `target-branch ${unresolvedFields(s)}`
    case 'conflict': {
      // An external --repo holds: no resolver can land, so the retry is the merge itself.
      const retry = `git merge --no-edit ${s.upstream.sha}`
      return `target-branch ${unresolvedFields({ failedCheck: 'merge conflict', retry, files: s.files })}`
    }
    case 'failed':
      return `target-branch ${s.line}`
    default: {
      const never: never = s
      throw new Error(`unknown target sync failure ${JSON.stringify(never)}`)
    }
  }
}
