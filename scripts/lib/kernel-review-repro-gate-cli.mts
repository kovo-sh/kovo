/**
 * The host repro gate (kernel-review-repro-gate.mts) for the synchronous pre-landing R3-05 chain
 * (kovo-dispatch-kernel-review-pass.mts): one `node` child per rejected or annotated verdict.
 *
 * Wire: `ReproGateRequest` JSON on stdin, one `ReproGateAnswer` JSON line on stdout, exit 0. Any other end is a fault: the
 * caller fails the review closed (never a pass, never a verified finding).
 */
import type { spawnSync as nodeSpawnSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, realpathSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { runProcess } from './kernel-review-dispatch-process.mts'
import { gateRepros } from './kernel-review-repro-gate.mts'
import { parseVerdict, renderFindings } from './kernel-review-verdict.mts'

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

/** Judge a session's findings: the scripts run on this host, against the branch worktree and `base`. */
export function gateSessionFindings(
  req: ReproGateRequest,
  { env, spawnSync }: { env: NodeJS.ProcessEnv; spawnSync: typeof nodeSpawnSync },
): ReproGateOutcome {
  if (req.findings.length === 0) return { kind: 'gated', blocking: [], notes: [] }
  const r = spawnSync(process.execPath, [SELF], {
    env,
    input: JSON.stringify(req),
    encoding: 'utf8',
    maxBuffer: 64 << 20,
  })
  const fault = (why: string): ReproGateOutcome => ({
    kind: 'fault',
    detail: `host repro gate reached no verdict (exit=${r.status ?? r.signal ?? 'signal'}): ${why}`,
  })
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

async function main(): Promise<void> {
  const req = JSON.parse(readFileSync(0, 'utf8')) as ReproGateRequest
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
  const answer: ReproGateAnswer = {
    blocking: renderFindings(gated.findings),
    notes: renderFindings(gated.advisories),
  }
  process.stdout.write(`${JSON.stringify(answer)}\n`)
}

const invoked = process.argv[1]
if (invoked && existsSync(invoked) && realpathSync(invoked) === realpathSync(SELF)) await main()
