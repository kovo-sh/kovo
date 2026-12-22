/**
 * Pool placement of the async R3-05 kernel post-review reviewer session (`DECISION: DEVBOX-LOAD: a`). Six or seven
 * concurrent reviewer sessions (dispatch-worker + the reviewer's own `node --test` probes) held ~3.9 GB on the dispatch
 * host; policy says tests never run there. The kernel review loop's orchestration stays on the host (git plumbing, the
 * static `check-kernel-review.ts` scan, the pool-placed preflight); every dispatch-worker session it starts runs on
 * ONE pool node through the gate's own placement (post-land-pool-verifier `poolRemoteRun`: `pick --exclude-node local`,
 * the pick's lease held across `remote-exec --base-ref <worktree HEAD>`, then released). Admission is the
 * scheduler's node headroom (`admissionFloor`, REVIEW-LIMIT-2): a `wait` pick re-picks inside the session's own wall
 * clock (`--dispatch-timeout-ms`), never a count here.
 *
 * Wire: the host ships one gzip tarball (the node-side driver kernel-post-review-node-session.mts + its runner
 * modules + the host-built prompt) inside the remote command; the node runs the same dispatch-worker argv in its
 * remote worktree at the loop's HEAD and sends back the session's files (stdout, dispatch log, verdict) as bounded
 * nonce-framed part lines, then one small frame `{ code, timedOut, ended, files: { <file>: { bytes, parts, sha256 } } }`
 * (kernel-post-review-node-session.mts). The host rebuilds each file, checks it against the frame, writes it
 * where the local run would have (the loop's log dir), and fast-forwards its worktree to the
 * commit remote-exec pulled back (`resultSha`, e.g. the reviewer's corpus-pin commit), so the loop's approval gates,
 * the verdict, the ledger rows, the branch and the enqueue are unchanged.
 *
 * Fail closed: no pool node, a transport fault, a missing / malformed frame, a session file whose parts do not
 * rebuild the frame's byte count and sha256 (cut or garbled in transit), a driver fault or a failed fast-forward
 * returns the infra exit (75, no verdict: the loop stops `inconclusive`) and is recorded in `faults`; the caller
 * ledgers it as `review_error { errorClass: transport_failed }` (re-dispatched on the next landing). So is a placed
 * session that timed out after the pool wait left it less than its full `--dispatch-timeout-ms`: the shortened clock,
 * not the review, ended it. There is no local fallback.
 */
import { spawnSync } from 'node:child_process'
import { appendFileSync, existsSync, readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { redact, writeGeneratedBrief } from './log-redact.mts'
import { homedir } from 'node:os'
import { basename, dirname, join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  SESSION_FILES,
  SESSION_FRAME,
  SESSION_PART,
  type SessionFileDigest,
  type SessionFileName,
  sha256Hex,
} from './kernel-post-review-node-session.mts'
import { CYBER_ENV_MISSING_REASON, PROXY_MODEL_MISMATCH_REASON } from './dispatch-cyber-env.mts'
import type { SessionLaunch } from './kernel-review-launcher.mts'
import { REVIEWER_SAFETY_STOP_EXIT, parseOpusQuotaOutage } from './kernel-review-route.mts'
import { REMOTE_PATH_PREFIX } from './kovo-paths.mts'
import {
  type ChildExit,
  INFRA_FAULT_EXIT,
  childVerdict,
  closeExit,
  foldInfraVerdict,
} from './merge-infra-verdict.mts'
import { ANTHROPIC_ENV_FILE } from './post-job-remote-session.mts'
import { type VerifierPool, poolRemoteRun } from './post-land-pool-verifier.mts'
import { foldLedger, ledgerPath, readLedger, resolveStateDir } from './post-merge-review-ledger.mts'
import {
  type DoneFileWatch,
  OUTPUT_TAIL_BYTES,
  type RunEnded,
  type RunProcessResult,
} from './kernel-review-dispatch-process.mts'

const LIB_DIR = dirname(fileURLToPath(import.meta.url))
const LOOP = pathToFileURL(join(dirname(LIB_DIR), 'kernel-review-loop.mjs')).href
/** Shipped to the node: the driver and the runner modules it imports (relative `./` imports, one flat dir). */
const SHIPPED = [
  'kernel-post-review-node-session.mts',
  'kernel-review-dispatch-process.mts',
  'log-redact.mts',
  'merge-infra-verdict.mts',
]
const ENDED: readonly RunEnded[] = ['close', 'exit', 'timeout', 'done_file', 'spawn_error']
const isEnded = (x: unknown): x is RunEnded => ENDED.some(e => e === x)
const shellQuote = (v: string): string => `'${v.replace(/'/g, `'\\''`)}'`
const isJs = (bin: string): boolean => /\.(?:m?js|ts|mts)$/.test(bin)

/** One session the kernel review loop starts (`kernel-review-loop.mjs` `runDispatch`, kernel-review-launcher.mts). */
interface RedblueDispatchSpec {
  readonly command: string
  readonly prefix: readonly string[]
  /** The repo-relative program the node runs (dispatch-worker). */
  readonly program: string
  readonly route: SessionLaunch['route']
  /** Program flags before `--worktree` (tier, mode, Cyber's model pin). */
  readonly flags: readonly string[]
  /** Program flags after `--log` (the reviewer-only args). */
  readonly tail: readonly string[]
  readonly worktree: string
  readonly promptFile: string
  readonly dispatchLog: string
  readonly stdoutLog: string
  readonly timeoutMs: number
  readonly doneFile: DoneFileWatch | null
  readonly env: NodeJS.ProcessEnv
  /** The session's own env (role, round, `KOVO_REDBLUE_VERDICT_FILE`). */
  readonly extraEnv: Readonly<Record<string, string>>
}
type RedblueDispatch = (spec: RedblueDispatchSpec) => Promise<RunProcessResult>

/** The node's result frame: the run's typed end; the session's files arrive beside it as part lines. */
interface SessionFrame {
  readonly code: number
  readonly timedOut: boolean
  readonly ended: RunEnded
}
/** The session's files, rebuilt on the host; `stdout` is always sent, the others only when the node had them. */
interface SessionFiles {
  readonly stdout: string
  readonly dispatchLog: string | null
  readonly verdict: string | null
}
/** Why a node's output carries no usable session: every kind is an infra fault (retried), never a verdict. */
type SessionFault = 'no_frame' | 'unparsable_frame' | 'malformed_frame' | 'incomplete_file'
type SessionRead =
  | { readonly kind: 'session'; readonly frame: SessionFrame; readonly files: SessionFiles }
  | { readonly kind: 'fault'; readonly fault: SessionFault; readonly detail: string }

const sessionFault = (fault: SessionFault, detail: string): SessionRead => ({
  kind: 'fault',
  fault,
  detail,
})

function isDigest(x: unknown): x is SessionFileDigest {
  if (typeof x !== 'object' || x === null) return false
  const { bytes, parts, sha256 } = x as Record<string, unknown>
  const count = (n: unknown) => typeof n === 'number' && Number.isSafeInteger(n) && n >= 0
  return count(bytes) && count(parts) && typeof sha256 === 'string' && /^[0-9a-f]{64}$/.test(sha256)
}

/** One file's part lines, in index order, checked whole against its frame digest; a gap or mismatch is a fault. */
function rebuildFile(
  parts: ReadonlyMap<string, string>,
  name: SessionFileName,
  digest: SessionFileDigest,
): string | { fault: string } {
  const chunks: Buffer[] = []
  for (let i = 0; i < digest.parts; i += 1) {
    const b64 = parts.get(`${name} ${i}`)
    if (b64 === undefined) return { fault: `${name} part ${i}/${digest.parts} missing` }
    chunks.push(Buffer.from(b64, 'base64'))
  }
  const data = Buffer.concat(chunks)
  if (data.length !== digest.bytes || sha256Hex(data) !== digest.sha256)
    return { fault: `${name} rebuilt ${data.length}/${digest.bytes} bytes, sha256 mismatch` }
  return data.toString('utf8')
}

/** The node's session: the LAST nonce frame, and every file it names rebuilt from its part lines. */
function readSession(output: string, nonce: string): SessionRead {
  const framePrefix = `${SESSION_FRAME} ${nonce} `
  const partPrefix = `${SESSION_PART} ${nonce} `
  const parts = new Map<string, string>() // `<file> <index>` -> base64
  let line: string | undefined
  for (const l of output.split('\n')) {
    if (l.startsWith(framePrefix)) line = l
    else if (l.startsWith(partPrefix)) {
      const [name, index, b64] = l.slice(partPrefix.length).split(' ')
      if (name !== undefined && index !== undefined && b64 !== undefined)
        parts.set(`${name} ${index}`, b64.trim())
    }
  }
  if (line === undefined) return sessionFault('no_frame', 'no session frame in the node output')
  let doc: unknown
  try {
    doc = JSON.parse(Buffer.from(line.slice(framePrefix.length).trim(), 'base64').toString('utf8'))
  } catch (err) {
    return sessionFault('unparsable_frame', `unparsable session frame (${(err as Error).message})`)
  }
  const d = (typeof doc === 'object' && doc !== null ? doc : {}) as Record<string, unknown>
  const { code, timedOut, ended, files } = d
  const f = (typeof files === 'object' && files !== null ? files : {}) as Record<string, unknown>
  if (
    typeof code !== 'number' ||
    !Number.isInteger(code) ||
    typeof timedOut !== 'boolean' ||
    !isEnded(ended) ||
    !isDigest(f.stdout) ||
    SESSION_FILES.some(n => f[n] !== null && !isDigest(f[n]))
  )
    return sessionFault('malformed_frame', 'malformed session frame')
  const text: Record<SessionFileName, string | null> = {
    stdout: '',
    dispatchLog: null,
    verdict: null,
  }
  for (const name of SESSION_FILES) {
    const digest = f[name]
    if (!isDigest(digest)) continue // null: the node had no such file
    const got = rebuildFile(parts, name, digest)
    if (typeof got !== 'string') return sessionFault('incomplete_file', `session file ${got.fault}`)
    text[name] = got
  }
  const { stdout, dispatchLog, verdict } = text
  return {
    kind: 'session',
    frame: { code, timedOut, ended },
    files: { stdout: stdout ?? '', dispatchLog, verdict },
  }
}

/** The remote-exec summary (the last stdout line): the branch / sha of the commits it pulled back, if any. */
function pulledBack(output: string): { sha: string; branch: string } | null {
  const last = output.trim().split('\n').at(-1) ?? ''
  if (!last.startsWith('{')) return null
  let d: Record<string, unknown>
  try {
    d = JSON.parse(last) as Record<string, unknown>
  } catch (err) {
    process.stderr.write(
      `[kernel-post-review] unparsable remote-exec summary: ${(err as Error).message}\n`,
    )
    return null
  }
  return typeof d.resultSha === 'string' && typeof d.resultBranch === 'string'
    ? { sha: d.resultSha, branch: d.resultBranch }
    : null
}

/**
 * Why a node's driver failed, in its own words: every output line but the nonce-framed ones (session part lines, the
 * result frame and the transport's rc line carry payload, never a diagnosis), redacted, as one line.
 */
function nodeDiagnostics(output: string, nonce: string): string {
  const said = output
    .split('\n')
    .map(l => l.trim())
    .filter(l => l !== '' && !l.includes(` ${nonce} `))
  return said.length === 0 ? '(no node output)' : redact(said.join(' | '))
}

/** A spawnSync result as a ChildExit: a spawn failure, a signal or an unknown (null) status is never a clean exit. */
const syncExit = (r: {
  readonly error?: Error
  readonly status: number | null
  readonly signal: NodeJS.Signals | null
}): ChildExit =>
  r.error ? { kind: 'spawn_error', message: r.error.message } : closeExit(r.status, r.signal, '')

/** `git -C cwd …`: ok only on a conclusive exit 0; a spawn failure, kill or non-zero exit is not ok (with the why). */
function git(cwd: string, args: readonly string[]): { ok: boolean; out: string } {
  const r = spawnSync('git', ['-C', cwd, ...args], { encoding: 'utf8' })
  const out = `${r.stdout ?? ''}${r.stderr ?? ''}`.trim()
  return foldInfraVerdict<string, { ok: boolean; out: string }>(
    childVerdict(syncExit(r), `git ${args[0]}`, code => (code === 0 ? out : null)),
    {
      conclusive: value => ({ ok: true, out: value }),
      inconclusive: (_fault, detail) => ({ ok: false, out: out ? `${detail}: ${out}` : detail }),
    },
  )
}

/** The node-side command (POSIX sh in the remote worktree): unpack, the dispatch env, the driver, cleanup. */
function nodeCommand(
  spec: RedblueDispatchSpec,
  o: { nonce: string; tgz: string; timeoutMs: number },
) {
  const hook = spec.env.KOVO_REDBLUE_DISPATCH_BIN?.trim() // the loop's session stand-in (tests)
  const bin = hook ? (isJs(hook) ? ['node', hook] : [hook]) : ['node', spec.program]
  const hostVerdict = spec.extraEnv.KOVO_REDBLUE_VERDICT_FILE ?? null
  const env = Object.entries(spec.extraEnv).filter(([k]) => k !== 'KOVO_REDBLUE_VERDICT_FILE')
  const q = (args: readonly string[]) => args.map(shellQuote).join(' ')
  const verdictArgs =
    hostVerdict === null
      ? ''
      : ` --verdict-file "$D/verdict.json" --prompt-verdict-path ${shellQuote(hostVerdict)}` +
        ` --grace-ms ${spec.doneFile?.graceMs ?? 0}`
  return [
    `D="$(dirname "$PWD")/r305-session-${o.nonce}"`,
    'rm -rf "$D" && mkdir -p "$D" || exit 75',
    `printf '%s' ${shellQuote(o.tgz)} | base64 -d | tar -xz -C "$D" || exit 75`,
    `PATH="${REMOTE_PATH_PREFIX}:$PATH"; export PATH`,
    `if [ -f "${ANTHROPIC_ENV_FILE}" ]; then . "${ANTHROPIC_ENV_FILE}"; fi`,
    'if [ -z "${KOVO_DISPATCH_CLAUDE_BIN:-}" ]; then KOVO_DISPATCH_CLAUDE_BIN="$(command -v claude || echo claude)"; export KOVO_DISPATCH_CLAUDE_BIN; fi',
    ...env.map(([k, v]) => `${k}=${shellQuote(v)}; export ${k}`),
    ...(hostVerdict === null
      ? []
      : ['KOVO_REDBLUE_VERDICT_FILE="$D/verdict.json"; export KOVO_REDBLUE_VERDICT_FILE']),
    `node "$D/${SHIPPED[0]}" --dir "$D" --nonce ${o.nonce} --prompt "$D/prompt.md" --timeout-ms ${o.timeoutMs}${verdictArgs}` +
      ` -- ${q([...bin, ...spec.flags])} --worktree "$PWD" --prompt-file "$D/prompt.md" --log "$D/dispatch.log" ${q(spec.tail)}`,
    'rc=$?',
    'rm -rf "$D"',
    'exit $rc',
  ].join('\n')
}

/** The shipped tarball (driver + runner modules + `prompt.md`), gzip + base64. */
function shippedTarball(promptFile: string): string | { fault: string } {
  const stage = dirname(promptFile)
  const prompt = join(stage, 'prompt.md')
  // The loop's log dir holds `<tag>.prompt.md`; the node reads it as `prompt.md`.
  writeGeneratedBrief(prompt, readFileSync(promptFile, 'utf8'))
  const tar = spawnSync(
    'tar',
    ['-czf', '-', '-C', LIB_DIR, ...SHIPPED, '-C', stage, basename(prompt)],
    {
      maxBuffer: 64 << 20,
    },
  )
  return foldInfraVerdict<string, string | { fault: string }>(
    childVerdict(syncExit(tar), 'tar', code => (code === 0 ? tar.stdout.toString('base64') : null)),
    {
      conclusive: tgz => tgz,
      inconclusive: (_fault, detail) => ({
        fault: `${detail}: ${String(tar.stderr ?? '').trim()}`,
      }),
    },
  )
}

/**
 * The tier outage a failed Opus / Cyber session proved: a typed 429/503 API error, or (Cyber) the node's custody
 * file is missing (dispatch-worker's own `cyber-env-missing` refusal) or pins a model other than the reviewer model
 * the session command carried (`proxy-model-mismatch`): never a verdict, never a review on another model.
 */
function sessionOutage(route: SessionLaunch['route'], files: SessionFiles): string | null {
  const text = `${files.stdout}\n${files.dispatchLog ?? ''}`
  const typed = parseOpusQuotaOutage(text)
  if (typed !== null || route === 'opus') return typed
  const refusal = [CYBER_ENV_MISSING_REASON, PROXY_MODEL_MISMATCH_REASON].find(r =>
    text.includes(`[dispatch-worker] ${r}`),
  )
  return refusal ?? null
}

/** The loop's dispatch placed on a pool node (see the module doc); faults are pushed to `faults`. */
function poolRedblueDispatch(o: {
  readonly pool: VerifierPool
  readonly faults: string[]
  /** Typed Opus outages (`parseOpusQuotaOutage`, or Cyber's missing custody file) an Opus / Cyber reviewer hit. */
  readonly opusOutages: string[]
  /** Reviewer sessions that exited 42 (dispatch-worker safety stop / model handoff). */
  readonly safetyStops: string[]
  readonly say: (line: string) => void
}): RedblueDispatch {
  return async spec => {
    const fault = (detail: string): RunProcessResult => {
      o.faults.push(detail)
      o.say(`[kernel-post-review] R305_POOL_REVIEW_FAULT ${detail}`)
      const output = `[kernel-post-review] pool reviewer session: ${detail}`
      appendFileSync(spec.stdoutLog, `${output}\n`)
      return { code: INFRA_FAULT_EXIT, output, timedOut: false, ended: 'spawn_error' }
    }
    const head = git(spec.worktree, ['rev-parse', '--verify', 'HEAD^{commit}'])
    if (!head.ok) return fault(`cannot resolve the review worktree HEAD (${head.out})`)
    const tgz = shippedTarball(spec.promptFile)
    if (typeof tgz !== 'string') return fault(tgz.fault)
    const role = spec.extraEnv.KOVO_REDBLUE_ROLE ?? 'session'
    // One wall clock: a saturated pool's wait and the placed session share `--dispatch-timeout-ms`.
    const deadlineMs = o.pool.now() + spec.timeoutMs
    let grantedMs = spec.timeoutMs // what the placed session actually got (set when the node command is built)
    const job = {
      cmd: (nonce: string) => {
        grantedMs = Math.max(1, deadlineMs - o.pool.now())
        return nodeCommand(spec, { nonce, tgz, timeoutMs: grantedMs })
      },
      jobName: `r305-${role}-${head.out.slice(0, 12)}-${Date.now()}`,
      sha: head.out,
      tag: 'R305_POOL_REVIEW',
      deadlineMs,
    }
    const run = await poolRemoteRun(spec.worktree, o.pool, job)
    if (run.kind === 'defer') return fault(`not placed (${run.reason})`)
    if (run.kind === 'error') return fault(run.detail)
    if (run.rc !== 0)
      return fault(
        `node session driver exited ${run.rc} on ${run.node}: ${nodeDiagnostics(run.output, run.nonce)}`,
      )
    const session = readSession(run.output, run.nonce)
    if (session.kind === 'fault')
      return fault(`session_${session.fault}: ${session.detail} from ${run.node}`)
    const { frame, files } = session
    appendFileSync(spec.stdoutLog, files.stdout)
    if (files.dispatchLog !== null) writeFileSync(spec.dispatchLog, files.dispatchLog)
    const outage = frame.code === 0 ? null : sessionOutage(spec.route, files)
    if (outage !== null) {
      o.opusOutages.push(outage)
      o.say(
        `[kernel-post-review] R305_OPUS_REVIEWER_OUTAGE role=${role} node=${run.node} ${outage} reviewer=${spec.route}`,
      )
    }
    if (role === 'reviewer' && frame.code === REVIEWER_SAFETY_STOP_EXIT) {
      const stop = `reviewer=${spec.route} node=${run.node} exit=${REVIEWER_SAFETY_STOP_EXIT} ended=${frame.ended}`
      o.safetyStops.push(stop)
      o.say(`[kernel-post-review] R305_REVIEWER_SAFETY_STOP ${stop}`)
    }
    // Pool wait shortened its clock: a timeout is the placement's fault, never the review's (no verdict, no pull-back).
    if (frame.timedOut && grantedMs < spec.timeoutMs)
      return fault(
        `session timed out on ${run.node} after ${grantedMs}ms of its ${spec.timeoutMs}ms --dispatch-timeout-ms (pool wait)`,
      )
    const hostVerdict = spec.extraEnv.KOVO_REDBLUE_VERDICT_FILE
    if (hostVerdict !== undefined && files.verdict !== null)
      writeFileSync(hostVerdict, files.verdict)
    const back = pulledBack(run.output)
    if (back !== null) {
      const ff = git(spec.worktree, ['merge', '--ff-only', '--quiet', back.sha])
      if (!ff.ok)
        return fault(
          `cannot fast-forward to ${back.sha.slice(0, 12)} pulled back from ${run.node} (kept on ${back.branch}): ${ff.out}`,
        )
      const drop = git(spec.worktree, ['branch', '-D', back.branch])
      if (!drop.ok)
        o.say(`[kernel-post-review] R305_POOL_REVIEW_PULL_REF_KEPT ${back.branch}: ${drop.out}`)
    }
    o.say(
      `[kernel-post-review] R305_POOL_REVIEW_SESSION role=${role} reviewer=${spec.route} node=${run.node} code=${frame.code} ended=${frame.ended}`,
    )
    const output = files.stdout.slice(-OUTPUT_TAIL_BYTES)
    return { code: frame.code, output, timedOut: frame.timedOut, ended: frame.ended }
  }
}

interface LoopModule {
  runRedBlueLoop: (
    argv: readonly string[],
    deps: { env: NodeJS.ProcessEnv; dispatch: RedblueDispatch },
  ) => Promise<{ exitCode: number; status: string }>
}

/**
 * One kernel review loop run (in process) whose sessions are pool-placed: `transportFault` = the first placement fault,
 * `opusOutage` = the first typed Opus / Cyber outage a reviewer session hit, `safetyStop` = the first reviewer
 * session exit 42 (kernel-review-route.mts `classifyReviewerSessionEnd` / `recordReviewerSessionEnd`).
 */
export async function runPooledRedblue(o: {
  readonly argv: readonly string[]
  readonly env: NodeJS.ProcessEnv
  readonly pool: VerifierPool
  readonly say: (line: string) => void
}): Promise<{
  status: string
  exit: number
  transportFault: string | null
  opusOutage: string | null
  safetyStop: string | null
}> {
  const loop = (await import(LOOP)) as LoopModule
  const [faults, opusOutages, safetyStops]: [string[], string[], string[]] = [[], [], []]
  const dispatch = poolRedblueDispatch({
    pool: o.pool,
    faults,
    opusOutages,
    safetyStops,
    say: o.say,
  })
  const res = await loop.runRedBlueLoop(o.argv, { env: o.env, dispatch })
  const transportFault = faults[0] ?? null
  return {
    status: res.status,
    exit: res.exitCode,
    transportFault,
    opusOutage: opusOutages[0] ?? null,
    safetyStop: safetyStops[0] ?? null,
  }
}

/** Where the async review child creates its `<id>-<epoch>` review worktrees. */
export const reviewWorktreeRoot = (env: NodeJS.ProcessEnv): string =>
  join(env.HOME ?? homedir(), '.cache', 'kovo', 'r305-post-merge')

/**
 * Remove the finished run's own worktree `own` and every `<root>/<id>-<epoch>` review worktree whose `kernel-<id>`
 * review is not in flight in the ledger (branches stay: an approved closer is enqueued by branch), then
 * `git worktree prune`. Runs before the run's terminal ledger row, so nothing outlives it. A failed removal is
 * reported, never hidden.
 */
export function pruneSettledReviewWorktrees(o: {
  readonly repoDir: string
  readonly own: string
  readonly env: NodeJS.ProcessEnv
  readonly say: (line: string) => void
}): void {
  const root = reviewWorktreeRoot(o.env)
  if (!existsSync(root)) return
  const records = readLedger(ledgerPath(resolveStateDir(o.env))).records
  const pending = new Set(
    foldLedger(records)
      .reviews.filter(r => r.state === 'pending')
      .map(r => r.reviewId),
  )
  let removed = 0
  for (const name of readdirSync(root)) {
    const id = name.replace(/-\d+$/, '') // the child mints `<id>-<epoch seconds>`
    const wt = join(root, name)
    if (wt !== o.own && (id === name || pending.has(`kernel-${id}`))) continue
    const r = git(o.repoDir, ['worktree', 'remove', '--force', '--force', wt])
    if (r.ok) removed += 1
    else o.say(`[kernel-post-merge-review] R305_POST_MERGE_PRUNE_FAILED ${wt}: ${r.out}`)
  }
  const prune = git(o.repoDir, ['worktree', 'prune'])
  if (!prune.ok)
    o.say(`[kernel-post-merge-review] R305_POST_MERGE_PRUNE_FAILED worktree prune: ${prune.out}`)
  if (removed) o.say(`[kernel-post-merge-review] R305_POST_MERGE_PRUNED worktrees=${removed}`)
}
