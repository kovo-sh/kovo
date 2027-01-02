/**
 * The result of a remote job: the commits it finished. The node that ran the job holds it, in the job's
 * `kovo-remote-*` folder, and the host keeps no list of its own. What the folder holds is the state:
 *   - `out.kept`, no `out.bundle`: the bundle step has not ended. The worktree is the only copy, and nobody removes it.
 *   - `out.bundle` and `out.json`: finished. `out.json` says whose it is and where the commits belong.
 *   - `out.bundle` alone: a job from before `out.json`. Only its row in remote-stranded-bundles.mts tells where it belongs.
 *   - no folder: brought home. The commits have a ref here before the folder goes.
 * The dispatcher of a job brings its result home. If it ended first, the next job on that node does (`collectResults`).
 */
import { existsSync, readFileSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { isErr, err, ok, type Result, tryResult } from '../../src/server/core/fx/result.ts'
import {
  type AnyOf,
  events,
  ignore,
  liveMachine,
  nothing,
  oneOf,
  states,
  words,
} from '../../src/server/interlock/machine.ts'
import { keep } from '../../src/server/interlock/memory.ts'
import { ownerAlive, parseOwnerRecord } from './boot-safe-lock.mts'
import type { SshExec } from './pool-node-probe.mts'
import type { PoolLayout } from './pool-registry.mts'
import { removeRemoteTmp, sshConnectArgs, type ExecCmd } from './pool-remote-run.mts'
import {
  buildRemoteResultListScript,
  parseRemoteResultList,
  validateBranchName,
} from './pool-remote-script.mts'
import { TRANSIENT_FETCH_GIT_CONFIG, transientBundleFetchArgv } from './remote-bundle-fetch.mts'

/** Who the dispatcher named in `out.json` is, seen from here. */
const Owner = words({
  Gone: 'its dispatcher has ended',
  Self: 'this process dispatched it',
  Alive: 'its dispatcher still runs',
  Foreign: 'its dispatcher is on another machine',
  Missing: 'it names no dispatcher',
  Nowhere: 'it does not say on which machine its dispatcher is',
})

/** What this process does with a result. */
const Use = states('scripts.remote-job-result.Use', {
  None: {},
  /** Our own job: it runs, or its result is on the way. */
  Pulling: {},
  /** Somebody else's job, or an earlier one of ours. */
  Collecting: {},
})
const On = events('scripts.remote-job-result.On', {
  Launched: {},
  /** The node has it, finished. */
  Found: { owner: oneOf(Owner) },
  /** Brought home, or given up: the node says which. */
  Ended: {},
})
type Found = Extract<AnyOf<typeof On>, { kind: 'Found' }>
const IN_USE = 'this process is at work on it'

const found = (_: unknown, { owner }: Found) =>
  owner === 'Gone' || owner === 'Self' ? Use.Collecting() : Owner.say(owner)
const inUse = {
  work: nothing,
  on: { Launched: IN_USE, Found: IN_USE, Ended: () => Use.None() },
} as const
const uses = keep(
  liveMachine<typeof Use, typeof On, string, object>(Use, On, {
    None: { work: nothing, on: { Launched: () => Use.Pulling(), Found: found, Ended: ignore } },
    Pulling: inUse,
    Collecting: inUse,
  }),
  {
    born: Use.None(),
    together: () => {},
    tools: {},
    crashed: (_, error) => {
      throw error
    },
  },
)

/** Our own job `runId` starts: nobody in this process collects its result until the returned function is called. */
export function holdResult(runId: string): () => void {
  const held = uses.send(runId, On.Launched())
  if (isErr(held)) throw new Error(`remote job ${runId}: ${held.error}`)
  return () => void uses.send(runId, On.Ended())
}

/** A finished bundle on a node, and the branch its commits belong to. */
export type BundleOnNode = {
  readonly runId: string
  readonly remoteTmp: string
  readonly branch: string
  readonly sha: string
}
interface JobResult extends BundleOnNode {
  readonly repoDir: string
  readonly owner: Found['owner']
}

export const RUN_ID_RE = /^[A-Za-z0-9._-]+$/
export const SHA_RE = /^[0-9a-f]{40}$/
/** The branches a job works on. The node writes the note, so it must not be able to move any other branch here. */
const JOB_BRANCH_RE = /^(?:agents|kovo-remote|kovo-post-job)\//

const MACHINE_ID_FILE = '/etc/machine-id'
/** The id of this machine, or '' where there is none (macOS). A host name does not do: our workers share one. */
export const machineId = (): string =>
  existsSync(MACHINE_ID_FILE) ? readFileSync(MACHINE_ID_FILE, 'utf8').trim() : ''

function ownerOf(text: string, machine: unknown): Found['owner'] {
  const rec = parseOwnerRecord(text)
  if (rec === null || rec.owner === null) return Owner.Missing
  const here = machineId()
  if (!machine || !here) return Owner.Nowhere
  if (machine !== here) return Owner.Foreign
  if (!ownerAlive(rec.pid, rec.owner)) return Owner.Gone
  return rec.pid === process.pid ? Owner.Self : Owner.Alive
}

function readResult(remoteTmp: string, text: string): JobResult {
  const { runId, branch, repoDir, sha, machine } = JSON.parse(text) as Record<string, unknown>
  if (typeof runId !== 'string' || !RUN_ID_RE.test(runId)) throw new Error('no run id')
  if (typeof sha !== 'string' || !SHA_RE.test(sha)) throw new Error('no commit')
  if (typeof repoDir !== 'string') throw new Error('no repository')
  if (!JOB_BRANCH_RE.test(String(branch))) throw new Error(`not the branch of a job: ${branch}`)
  return {
    runId,
    remoteTmp,
    branch: validateBranchName(branch),
    sha,
    repoDir,
    owner: ownerOf(text, machine),
  }
}

export interface CollectIo {
  readonly host: string
  readonly repoDir: string
  readonly localTmp: string
  readonly sshTimeoutMs: number
  readonly sshBin: string
  readonly scpBin: string
  readonly execCmd: ExecCmd
  readonly env: NodeJS.ProcessEnv
  readonly say: (line: string) => void
}

/**
 * Ask the node for finished results of this repository, and bring home those whose dispatcher is surely gone. A node
 * that does not answer is an error: it may hold what the caller is about to do again.
 */
export async function collectResults(
  io: CollectIo & { readonly sshProbe: SshExec; readonly layout: PoolLayout },
): Promise<Result<void, string>> {
  const script = buildRemoteResultListScript(io.layout)
  const res = await io.sshProbe(io.host, script, { sshTimeoutMs: io.sshTimeoutMs })
  const rows = res.code === 0 ? parseRemoteResultList(res.stdout) : null
  if (rows === null) return err(res.error ?? 'ssh_result_list_failed')
  for (const { remoteTmp, text } of rows) {
    const leave = (why: string) =>
      io.say(`[pool-scheduler] REMOTE_RESULT_LEFT ${io.host}:${remoteTmp} (${why})`)
    const read = tryResult(() => readResult(remoteTmp, text), String)
    if (isErr(read)) {
      leave(`its note is unreadable: ${read.error}`)
      continue
    }
    const result = read.value
    if (result.repoDir !== io.repoDir) continue // what is this repository's, its own jobs collect
    const taken = uses.send(result.runId, On.Found({ owner: result.owner }))
    if (isErr(taken)) {
      leave(taken.error)
      continue
    }
    try {
      await bringHome(io, result)
    } finally {
      uses.send(result.runId, On.Ended())
    }
  }
  return ok(undefined)
}

/** Where the commits are now. */
export interface Home {
  readonly outcome: 'fetched' | 'parked'
  readonly ref: string
}

/**
 * Copy a bundle here, give its commits a ref, and only then remove the folder on the node. Stopped anywhere, it can be
 * done again. The branch only moves forward; one that went elsewhere stays, and the commits get a ref of their own.
 */
export async function bringHome(io: CollectIo, b: BundleOnNode): Promise<Result<Home, 'not_yet'>> {
  const tag = `host=${io.host} run=${b.runId} branch=${b.branch} sha=${b.sha.slice(0, 8)}`
  const local = join(io.localTmp, `stranded-${b.runId}.bundle`)
  const git = (...args: string[]) => io.execCmd('git', ['-C', io.repoDir, ...args], { env: io.env })
  const fetched = async (): Promise<Result<Home, 'not_yet'>> => {
    // Who was stopped after the fetch left the folder behind. The branch may have moved on, or landed and gone.
    const has = ['refs/heads', 'refs/remotes', 'refs/tags', 'refs/kovo-stranded']
    const here = await git(
      'for-each-ref',
      '--count=1',
      '--format=%(refname)',
      `--contains=${b.sha}`,
      ...has,
    )
    const ref = here.stdout.trim()
    if (here.code === 0 && ref) return ok({ outcome: 'fetched', ref })
    const from = `${io.host}:${b.remoteTmp}/out.bundle`
    const scpArgs = ['-q', ...sshConnectArgs(io.sshTimeoutMs), '--', from, local]
    const scp = await io.execCmd(io.scpBin, scpArgs, { env: io.env })
    if (scp.code !== 0) {
      io.say(`[pool-scheduler] stranded bundle copy failed ${tag}: ${scp.stderr || scp.error}`)
      return err('not_yet')
    }
    const outRef = `refs/kovo-out/${b.runId}`
    const branchRef = `refs/heads/${b.branch}`
    // No `--force` / `+`: a branch that moved elsewhere meanwhile is never rewound.
    const ffArgs = [...TRANSIENT_FETCH_GIT_CONFIG, 'fetch', '--quiet', '--no-tags', local]
    const ff = await git(...ffArgs, `${outRef}:${branchRef}`)
    if (ff.code === 0) return ok({ outcome: 'fetched', ref: branchRef })
    const parkRef = `refs/kovo-stranded/${b.runId}`
    const parkArgs = transientBundleFetchArgv(io.repoDir, local, [`+${outRef}:${parkRef}`])
    const park = await io.execCmd('git', parkArgs, { env: io.env })
    if (park.code !== 0) {
      io.say(`[pool-scheduler] stranded bundle fetch failed ${tag}: ${park.stderr || park.error}`)
      return err('not_yet')
    }
    io.say(
      `[pool-scheduler] stranded bundle ${tag}: ${branchRef} not fast-forwardable (${ff.stderr.trim()})`,
    )
    return ok({ outcome: 'parked', ref: parkRef })
  }
  try {
    const home = await fetched()
    if (isErr(home)) return home
    const rm = await removeRemoteTmp({ ...io, remoteTmp: b.remoteTmp })
    const kept = rm.code === 0 ? '' : ` (remote dir not removed: ${rm.stderr || rm.error})`
    io.say(
      `[pool-scheduler] REMOTE_BUNDLE_RECOVERED ${tag} outcome=${home.value.outcome} ref=${home.value.ref}${kept}`,
    )
    return home
  } finally {
    rmSync(local, { force: true })
  }
}
