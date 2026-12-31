/**
 * The host repro gate (kernel-review-repro-gate.mts) for the synchronous pre-landing R3-05 chain
 * (kovo-dispatch-kernel-review-pass.mts): one `node` child per rejected or annotated verdict.
 *
 * Wire: `ReproGateRequest` JSON on stdin, one `ReproGateAnswer` JSON line on stdout, exit 0. Any other end is a fault: the
 * caller fails the review closed (never a pass, never a verified finding). With a packed request as its argument it is the
 * same gate on a pool node (pool-op-main.mts).
 */
import type { spawnSync as nodeSpawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { capInvocation, type CappedInvocation } from './child-mem-cap.mts'
import { runProcess } from './kernel-review-dispatch-process.mts'
import { gateRepros } from './kernel-review-repro-gate.mts'
import { parseVerdict, renderFindings } from './kernel-review-verdict.mts'
import { hostPackagesMissing } from './link-worktree-deps.mts'
import { KERNEL_REVIEW_CHILD_TIMEOUT_MS } from './merge-train-kernel-review.mts'
import { type PoolOpPorts, poolOpPorts, runPoolOp } from './pool-op.mts'
import { poolOpMain } from './pool-op-main.mts'
import { withoutBusOverrides } from './session-bus-env.mts'

const SELF = fileURLToPath(import.meta.url)
/** Bound of the gate's own `git ls-tree` probe of the base. */
const GIT_PROBE_TIMEOUT_MS = 60_000

interface ReproGateRequest {
  readonly approved: boolean
  /** The verdict line's raw `findings[]`. */
  readonly findings: readonly unknown[]
  readonly worktree: string
  /** The tree without the change (the branch's merge-base). */
  readonly base: string
  /** Where the host writes the scripts it runs. */
  readonly logDir: string
}
interface ReproGateAnswer {
  /** Findings whose script answered differently with and without the change (sanitized, one line each). */
  readonly blocking: readonly string[]
  /** Every other finding: non-blocking notes on the change. */
  readonly notes: readonly string[]
}
export type ReproGateOutcome =
  | ({ readonly kind: 'gated' } & ReproGateAnswer)
  | { readonly kind: 'fault'; readonly detail: string }

/** A pool node's answer: the lines, plus every script it ran (file name -> text) for this host's `logDir`. */
interface RemoteAnswer extends ReproGateAnswer {
  readonly scripts: Readonly<Record<string, string>>
}

const linesOf = (v: unknown): v is readonly string[] =>
  Array.isArray(v) && v.every(l => typeof l === 'string')

function remoteAnswer(v: unknown): RemoteAnswer | null {
  const { blocking, notes, scripts } = (v ?? {}) as Partial<Record<keyof RemoteAnswer, unknown>>
  if (!linesOf(blocking) || !linesOf(notes) || !scripts || typeof scripts !== 'object') return null
  const files = Object.entries(scripts)
  return files.every(([name, text]) => basename(name) === name && typeof text === 'string')
    ? { blocking, notes, scripts: Object.fromEntries(files) }
    : null
}

/**
 * Judge a session's findings against the branch worktree and `base`. The scripts import the kernel, so they need its
 * packages: a parked host runs the gate on a pool node (pool-op.mts). No answer is a `fault`, never a note.
 */
export function gateSessionFindings(
  req: ReproGateRequest,
  deps: { env: NodeJS.ProcessEnv; spawnSync: typeof nodeSpawnSync },
  ports: PoolOpPorts = poolOpPorts(deps.env),
): ReproGateOutcome {
  if (req.findings.length === 0) return { kind: 'gated', blocking: [], notes: [] }
  const { approved, findings, base, logDir } = req
  const r = runPoolOp<ReproGateOutcome>(
    {
      label: 'kernel-repro-gate',
      script: 'scripts/lib/kernel-review-repro-gate-cli.mts',
      input: { approved, findings, base, logDir },
      repo: req.worktree,
      tree: 'worktree',
      refs: [base],
      waitForCapacity: true,
      timeoutMs: KERNEL_REVIEW_CHILD_TIMEOUT_MS,
      here: () => gateInChild(req, deps),
      decode: v => {
        const answer = remoteAnswer(v)
        if (!answer) return null
        mkdirSync(logDir, { recursive: true, mode: 0o700 })
        for (const [name, text] of Object.entries(answer.scripts))
          writeFileSync(join(logDir, name), text)
        return { kind: 'gated', blocking: answer.blocking, notes: answer.notes }
      },
    },
    ports,
  )
  if (r.kind === 'answered') return r.value
  return {
    kind: 'fault',
    detail: `host repro gate reached no verdict (infrastructure): ${r.reason}`,
  }
}

/** The gate in one memory-capped child of this process (it awaits its scripts; the chain is synchronous). */
function gateInChild(
  req: ReproGateRequest,
  { env, spawnSync }: { env: NodeJS.ProcessEnv; spawnSync: typeof nodeSpawnSync },
): ReproGateOutcome {
  let cap: CappedInvocation
  try {
    cap = capInvocation(
      {
        command: process.execPath,
        args: [SELF],
        // The gate caps its scripts itself: it keeps the address of the bus its own scope turns off.
        env: { ...env, ...withoutBusOverrides(env) },
      },
      { role: 'repro-gate', cwd: req.worktree, hostEnv: env, capKills: 'scope' },
    )
  } catch (err) {
    return {
      kind: 'fault',
      detail: `host repro gate has no usable memory cap: ${(err as Error).message}`,
    }
  }
  const r = spawnSync(cap.command, cap.args, {
    env: cap.env,
    input: JSON.stringify(req),
    encoding: 'utf8',
    maxBuffer: 64 << 20,
  })
  const memKill = cap.finish({ exitCode: r.status, signal: r.signal })
  const fault = (why: string): ReproGateOutcome => ({
    kind: 'fault',
    detail: `host repro gate reached no verdict (exit=${r.status ?? r.signal ?? 'signal'}): ${why}`,
  })
  if (r.status !== 0 && memKill) return fault(memKill)
  if (r.status !== 0)
    return fault(
      String(r.stderr ?? r.error?.message ?? '')
        .trim()
        .slice(-400),
    )
  try {
    const { blocking, notes } = JSON.parse(String(r.stdout)) as ReproGateAnswer
    if (Array.isArray(blocking) && Array.isArray(notes)) return { kind: 'gated', blocking, notes }
    return fault('answer lacks blocking / notes')
  } catch (err) {
    return fault((err as Error).message)
  }
}

/**
 * The gate itself, for every route. In a worktree without packages no script can import the kernel, which would read as
 * "not reproduced" and let the change pass: it throws before it judges anything.
 */
async function answerFindings(req: ReproGateRequest): Promise<ReproGateAnswer> {
  if (hostPackagesMissing(req.worktree))
    throw new Error(`${req.worktree} has no node_modules: no repro can run`)
  const verdict = req.approved ? 'APPROVED' : 'REJECTED'
  const parsed = parseVerdict({
    verdictFileText: JSON.stringify({ verdict, findings: req.findings }),
  })
  if (!parsed) throw new Error('unreadable findings')
  mkdirSync(req.logDir, { recursive: true, mode: 0o700 })
  const { verdict: gated } = await gateRepros(parsed, {
    run: runProcess,
    worktree: req.worktree,
    base: req.base,
    logDir: req.logDir,
    round: 1,
    env: process.env,
    gitTimeoutMs: GIT_PROBE_TIMEOUT_MS,
  })
  return { blocking: renderFindings(gated.findings), notes: renderFindings(gated.advisories) }
}

/** The gate in a pool node's checkout `worktree`; its answer names each script by its path on the asking host. */
async function answerOnNode(
  worktree: string,
  req: Omit<ReproGateRequest, 'worktree'>,
): Promise<RemoteAnswer> {
  const scratch = mkdtempSync(join(realpathSync(tmpdir()), 'kovo-repro-'))
  try {
    const { blocking, notes } = await answerFindings({ ...req, worktree, logDir: scratch })
    const onHost = (l: string) => l.replaceAll(scratch, req.logDir)
    const names = readdirSync(scratch)
    const scripts = Object.fromEntries(names.map(n => [n, readFileSync(join(scratch, n), 'utf8')]))
    return { blocking: blocking.map(onHost), notes: notes.map(onHost), scripts }
  } finally {
    rmSync(scratch, { recursive: true, force: true })
  }
}

const invoked = process.argv[1]
if (process.argv[2] !== undefined) poolOpMain(import.meta.url, answerOnNode)
else if (invoked && existsSync(invoked) && realpathSync(invoked) === realpathSync(SELF)) {
  try {
    const answer = await answerFindings(JSON.parse(readFileSync(0, 'utf8')) as ReproGateRequest)
    process.stdout.write(`${JSON.stringify(answer)}\n`)
  } catch (err) {
    process.stderr.write(`${(err as Error).message}\n`) // the caller quotes the end of it
    process.exitCode = 1
  }
}
