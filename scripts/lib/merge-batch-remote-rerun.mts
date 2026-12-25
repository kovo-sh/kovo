/**
 * Remote placement of the MAIN_RED / FLAKY base re-run (FLAKY-TESTS rule a): the failing files re-run on a pool
 * node (`pool-scheduler.mjs` runRemoteJob: base SHA bundled + checked out in a remote worktree) through the base's
 * own scoped runner, so red confirmation never competes with the local merge gate for CPU.
 *
 * The remote command prints `KOVO_BASE_RERUN_EXIT=<rc>` after the scoped runner and always exits 0, so a test
 * failure (runner rc 1) is told apart from a killed / timed-out run (no sentinel, or rc 124/137 from `timeout`):
 * only a completed run is conclusive, and a non-zero rc that names no per-file verdict for some file is not
 * (scoped-rerun-verdict.mts; a leaked handle after an all-pass exit is a clean verdict, a wall-cap hang is none). An unreachable node (exit 75) hands the re-run to the next distinct picked node; no
 * eligible node / every one unreachable falls back to `local` (`rerunTestsOnBase`, which itself places the re-run on
 * a pool node, never this host, when the pool registry disables `local`); every other remote fault is inconclusive
 * (never memoized, never blame). A second-host confirmation (`scope.kind === 'other_than'`) skips the hosts that
 * ran the first N/N; each run that executed reports its host through `req.ranOn`.
 */
import { SCOPED_FILE_TIMEOUT_SEC } from './fast-test-hang-classifier.mts'
import { type BaseRerun, type RerunOnBase, scopedRerunCases } from './merge-batch-main-red.mts'
import {
  type InfraVerdict,
  childVerdict,
  conclusive,
  inconclusive,
  shellExit,
} from './merge-infra-verdict.mts'
import { shellQuote } from './pool-remote-run.mts'
import type { FailedCases } from './scoped-rerun-verdict.mts'

export const BASE_RERUN_SENTINEL = 'KOVO_BASE_RERUN_EXIT='
const UNREACHABLE_EXIT = 75

export interface RemoteJobResult {
  readonly ok: boolean
  readonly exitCode: number
  readonly reason?: string
  readonly error?: string
}
export type RunRemoteJob = (req: {
  readonly host: string
  readonly cmd: string
  readonly repoDir: string
  readonly baseRef: string
  readonly jobName: string
  readonly jobKind: string
  readonly stdout: { write(chunk: string | Uint8Array): unknown }
  readonly stderr: { write(chunk: string | Uint8Array): unknown }
}) => Promise<RemoteJobResult>

/** The remote runner's own wall cap for `files` (one scoped-file budget per file, plus one), in seconds. Pure. */
const remoteRerunWallSec = (files: readonly string[]): number =>
  (files.length + 1) * SCOPED_FILE_TIMEOUT_SEC

/**
 * The remote re-run's wall budget in ms: the runner's `timeout -s KILL` cap plus `shipMs` (bundle ship, ssh round trip,
 * pull back). Bounds the blocking `remote-exec` and the lease held across it (pool-lease-hold). Pure.
 */
export function remoteRerunBudgetMs(files: readonly string[], shipMs: number): number {
  return remoteRerunWallSec(files) * 1000 + shipMs
}

/** The remote shell command: wall-capped scoped runner, then the completion sentinel. Pure. */
export function remoteRerunCmd(files: readonly string[]): string {
  const wallSec = remoteRerunWallSec(files)
  const runner = `timeout -s KILL ${wallSec} bash scripts/run-fast-tests.sh --files ${shellQuote(files.join(','))} 2>&1`
  return `${runner}; echo "${BASE_RERUN_SENTINEL}$?"; exit 0`
}

/** Parse one remote re-run's captured output into a conclusive / inconclusive BaseRerun. Pure. */
export function parseRemoteRerun(out: string, files: readonly string[], host: string): BaseRerun {
  const m = new RegExp(`^${BASE_RERUN_SENTINEL}(\\d+)$`, 'm').exec(out)
  if (!m)
    return inconclusive('no_verdict', `remote re-run @${host} ended without a completion sentinel`)
  const label = `remote re-run @${host}`
  return childVerdict(shellExit(Number(m[1])), label, rc => scopedRerunCases(rc, out, files))
}

export function makeRemoteRerunOnBase(deps: {
  /** Pool hosts for the re-run, tried in order (`local` skipped; exit 75 = next); null / none = local re-run. */
  readonly pickHosts: () => Promise<readonly string[] | null>
  readonly runRemoteJob: RunRemoteJob
  readonly local: RerunOnBase
  /** `files` present at `baseSha`, or an inconclusive fault (merge-batch-base-rerun-io `probeBaseFiles`): a git fault
   *  or a base that is not a commit here is never "absent on base". */
  readonly probe: (
    repo: string,
    baseSha: string,
    files: readonly string[],
  ) => InfraVerdict<readonly string[]>
  readonly say: (line: string) => void
  /** Every re-run's host (`local` for the worktree re-run), the base it ran on, the files present there and its
   *  verdict (lib/gate-worker-health-evidence.mts: a failure here withholds host-specific blame from the gate host;
   *  a pass is never evidence against a gate of another tree). */
  readonly observe: (o: {
    readonly host: string
    readonly sha: string
    readonly files: readonly string[]
    readonly verdict: BaseRerun
  }) => void
}): RerunOnBase {
  return async req => {
    // A file absent on base (added by the batch) can never reproduce there. A probe fault, or a base that is not a
    // commit here, is inconclusive: never "absent on base", which would read as a clean re-run of nothing.
    const probe = deps.probe(req.repo, req.baseSha, req.files)
    if (probe.kind === 'inconclusive') return probe
    const present = probe.value
    const seen = (host: string, verdict: BaseRerun): BaseRerun => {
      deps.observe({ host, sha: req.baseSha, files: present, verdict })
      return verdict
    }
    // A second-host confirmation (scope other_than) skips the first host(s); `deps.local` honours the scope itself.
    const excluded = req.scope.kind === 'other_than' ? req.scope.hosts : []
    const picked = [...new Set((await deps.pickHosts()) ?? [])].filter(h => h !== 'local')
    const hosts = picked.filter(h => !excluded.includes(h))
    if (!hosts.length) return seen('local', await deps.local(req))
    if (!present.length) return conclusive<FailedCases>({})
    for (const [i, host] of hosts.entries()) {
      const chunks: string[] = []
      const sink = {
        write: (c: string | Uint8Array) =>
          chunks.push(typeof c === 'string' ? c : Buffer.from(c).toString('utf8')),
      }
      let res: RemoteJobResult
      try {
        res = await deps.runRemoteJob({
          host,
          cmd: remoteRerunCmd(present),
          repoDir: req.repo,
          baseRef: req.baseSha,
          jobName: `base-rerun-${req.baseSha.slice(0, 8)}`,
          jobKind: 'merge-gate',
          stdout: sink,
          stderr: sink,
        })
      } catch (err) {
        const message = String((err as Error)?.message ?? err)
        return childVerdict<FailedCases>(
          { kind: 'spawn_error', message },
          `remote re-run @${host}`,
          () => null,
        )
      }
      if (res.exitCode === UNREACHABLE_EXIT) {
        const next = hosts[i + 1]
        const then = next ? `trying ${next}` : 'falling back to the local re-run'
        deps.say(
          `merge-batch: base re-run host ${host} unreachable (${res.reason ?? res.error ?? 'exit 75'}); ${then}`,
        )
        continue
      }
      if (!res.ok)
        return inconclusive(
          'crash',
          `remote re-run @${host} ${res.reason ?? 'failed'}: ${res.error ?? ''}`,
        )
      req.ranOn(host)
      return seen(host, parseRemoteRerun(chunks.join(''), present, host))
    }
    return seen('local', await deps.local(req))
  }
}
