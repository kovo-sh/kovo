/**
 * A registry row tool's OWN exit on the post-job remote route (merge-train-manifest-conflict.mts `runOnRowHost`).
 *
 * `pool-scheduler.mjs remote-exec`'s process status is the transport's, not the tool's: a bundle ship error, an
 * out.bundle / pull-back failure, a fatal throw, a missing resultSha (post-job-remote-offload.mts) and an ssh 75 / null
 * code (`remoteJobExitCode`) exit INFRA_FAULT_EXIT, yet a `sh -c` wrapper status is not the tool's. So the remote command runs the tool
 * under `sh -c` that prints `<nonce><rc>` on stderr the moment the tool exits (a fresh random nonce per run, so tool
 * output cannot forge it). Only that attested rc is the tool's exit; a failed remote run without it named no verdict
 * and reads as INFRA_FAULT_EXIT (merge-infra-verdict: inconclusive in both `childVerdict` fences and `gateVerdict`).
 *
 * The remote job script exports `KOVO_GATE_BASE_REF` / `KOVO_CONTRACT_BASE` = its checkout commit (the offload
 * snapshot), so a row tool that reads the base (a shrink-only ratchet check, ratchet-base-compare.ts) would compare
 * the tree against itself, or name a ref the node never had. `rowToolBasePins` pins the caller's own base env
 * (check-base-reads.mts `BASE_REF_ENV_KEYS`) for the remote run: each set key resolved HERE to its commit sha, each
 * unset key unset, so the remote tool reads exactly the base a local run would. The snapshot's parent is the row
 * worktree's HEAD, so a base in its history rides the offload bundle (pool-scheduler `shipBundle`); a base outside it
 * stays unresolvable there and the tool's own exit 2 (with its stderr) names it: fail closed, never a pass.
 */
import { randomBytes } from 'node:crypto'
import { BASE_REF_ENV_KEYS } from './check-base-reads.mts'
import { gitVerdict, trainGit } from './merge-infra-git.mts'
import { type ChildExit, INFRA_FAULT_EXIT, shellExit } from './merge-infra-verdict.mts'

type Env = Record<string, string | undefined>

/**
 * Runs `"$@"`, then reports its status behind the nonce (`$0`) on stderr and exits with it. The tool's stdout goes to
 * stderr too: one stream keeps its order, so all the tool printed is before its status.
 */
const ATTEST_SCRIPT = `"$@" >&2; rc=$?; printf '\\n%s%s\\n' "$0" "$rc" >&2; exit "$rc"`

export interface AttestedRowTool {
  /** The remote argv: the tool wrapped in the attesting `sh -c` (argv[0] = this node -> `node` on the remote). */
  readonly argv: readonly string[]
  /** A FAILED remote run's exit: the attested tool rc, else INFRA_FAULT_EXIT (the transport named no verdict). */
  readonly remoteExit: (stderr: string) => ChildExit
  /** All the tool printed in a remote run: everything before its attested rc line (the transport's tail cut off). */
  readonly toolStderr: (stderr: string) => string
}

/** The remote base env: an `env` argv prefix pinning every base key, or why the local base does not resolve. */
export type RowToolBasePins =
  | { readonly kind: 'pinned'; readonly prefix: readonly string[] }
  | { readonly kind: 'unresolved'; readonly detail: string }

/** `env`'s base keys resolved in `wt` (a set key -> `KEY=<sha>`, an unset / empty key -> `-u KEY`). */
export function rowToolBasePins(wt: string, env: Env): RowToolBasePins {
  const unset: string[] = []
  const set: string[] = []
  for (const key of BASE_REF_ENV_KEYS) {
    const ref = (env[key] ?? '').trim()
    if (!ref) {
      unset.push('-u', key)
      continue
    }
    const what = `git rev-parse ${key}=${ref}`
    const rev = gitVerdict(
      trainGit(wt, ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`], env),
      what,
      [0, 1],
    )
    if (rev.kind === 'infra_fault') return { kind: 'unresolved', detail: rev.detail }
    if (rev.code !== 0)
      return { kind: 'unresolved', detail: `${key} ${ref} does not resolve to a commit in ${wt}` }
    set.push(`${key}=${rev.stdout.trim()}`)
  }
  return { kind: 'pinned', prefix: ['env', ...unset, ...set] }
}

/** The remote run of a base this host cannot resolve: the reason on stderr, INFRA_FAULT_EXIT (setup, no verdict). */
const UNRESOLVED_BASE_SCRIPT = `printf '%s\\n' "$1" >&2; exit ${INFRA_FAULT_EXIT}`

/** `argv` attested for the remote route, under the caller's `base` env (an unresolved base never runs the tool). */
export function attestRowTool(argv: readonly string[], base: RowToolBasePins): AttestedRowTool {
  const nonce = `KOVO_ROW_TOOL_EXIT_${randomBytes(12).toString('hex')}=`
  const [head = '', ...rest] = argv
  const pinned = (prefix: readonly string[]) => [
    ...prefix,
    head === process.execPath ? 'node' : head,
    ...rest,
  ]
  const tool =
    base.kind === 'pinned'
      ? pinned(base.prefix)
      : [
          'sh',
          '-c',
          UNRESOLVED_BASE_SCRIPT,
          'kovo-row-tool-base',
          `gate base unresolved: ${base.detail}`,
        ]
  const lastRcLine = (stderr: string) => stderr.lastIndexOf(`\n${nonce}`)
  return {
    argv: ['sh', '-c', ATTEST_SCRIPT, nonce, ...tool],
    toolStderr: stderr => {
      const at = lastRcLine(stderr)
      return at < 0 ? stderr : stderr.slice(0, at)
    },
    remoteExit: stderr => {
      const line = stderr
        .split('\n')
        .map(l => l.trim())
        .findLast(l => l.startsWith(nonce))
      const rc = line === undefined ? '' : line.slice(nonce.length)
      const code = rc === '' ? Number.NaN : Number(rc)
      // rc 0 + a failed transport (e.g. the readback commit or pull-back failed): the tool passed, no verdict here.
      return Number.isSafeInteger(code) && code > 0
        ? shellExit(code)
        : { kind: 'exited', code: INFRA_FAULT_EXIT }
    },
  }
}
