/**
 * Single lease-widened retry for EVERY kovo-dispatch implement stream (FIX-NO-COMMITS: a).
 *
 * A worker that stops without committing because it needs files beyond its brief ends its final result with one
 * `LEASE_WIDEN: <repo-relative path>` line per file (plain, bulleted, backticked or `**bold**`:
 * post-merge-review-p0.mts `parseLeaseWidenRequest`). Before this module only `fix-p0-*` streams read those lines
 * (post-merge-p0-widen.mts); every other stream's request was dropped. `retryLeaseWiden` runs after the dispatch rows
 * settle (kovo-dispatch.mjs `executeDispatch`) and, for each implement row whose job-done detail decodes to the typed
 * `blocked_lease` outcome (no-commits-outcome.mts `noCommitsKindOfDetail`) and whose relayed
 * RESULT carries a request:
 *
 *  - any requested path inside the HARD FENCE (`isHardFencedPath`: kernel / parity fence + agent docs) -> never
 *    auto-widened: `LEASE_WIDEN_HARD_FENCE` names every requested and fenced path, and the row's detail becomes
 *    `blocked-lease: lease-widen-needed=<paths>` so the coordinator re-leases exactly those. A kernel job's own new
 *    parity cases are not fenced ({@link isOwnNewParityCase});
 *  - otherwise the request is admitted with the P0 supervisor's own bounds (`p0WidenLease`: literal repo paths only,
 *    inside the repo, existing parent directory, never `.git` / autofix-owned / already leased) and the stream is
 *    re-dispatched ONCE (`noLeaseWidenRetry` on the retry: no loop) with the widened lease and a host-appended brief
 *    section (`SOFT_LEASE_WIDENED_RETRY`); a refusal logs `LEASE_WIDEN_REFUSED` and keeps the row.
 *
 * `fix-p0-*` streams stay with their supervisor (it ledgers the retry and the needs-owner row), so a P0 never gets
 * two widened retries. Every decision on a requesting row logs exactly one line; rows without a request are silent.
 */
import { existsSync, mkdirSync } from 'node:fs'
import { writeGeneratedBrief } from './log-redact.mts'
import { join } from 'node:path'
import { isAgentDocPath } from './agent-docs-dispatch.mts'
import { isKernelFencedPath } from './dispatch-lease-overrun.mts'
import { type LeaseOrigin, OWNER_LEASE_ORIGIN } from './merge-train-lease-source.mts'
import { BLOCKED_LEASE_SLUG, noCommitsKindOfDetail } from './no-commits-outcome.mts'
import { p0IdOfStream } from './post-merge-p0-superseded.mts'
import {
  LEASE_WIDEN_PREFIX,
  type P0WidenRejection,
  p0WidenLease,
  parseLeaseWidenRequest,
} from './post-merge-review-p0.mts'
import { withGeneratedRawFactsLine } from './raw-facts-justification.mts'

/** Hard fence a `LEASE_WIDEN:` request never crosses automatically (a directory request counts as its contents). */
export function isHardFencedPath(raw: string): boolean {
  const path = raw.trim().replace(/^(?:\.\/)+/, '')
  const fenced = (p: string) => isKernelFencedPath(p) || isAgentDocPath(p)
  return fenced(path) || fenced(`${path.replace(/\/+$/, '')}/x`)
}

const PARITY_CASE_RE = /^tests\/parity\/(?:corpus|pin-signatures)\/[\w.-]+\.json$/

/**
 * A parity case that does not exist yet, asked for by a job that already holds kernel code. Every kernel fix has to add
 * such cases and its kernel review reads them; a case that exists stays behind the fence.
 */
function isOwnNewParityCase(path: string, lease: readonly string[], repo: string): boolean {
  return (
    PARITY_CASE_RE.test(path) && lease.some(isKernelFencedPath) && !existsSync(join(repo, path))
  )
}

export type LeaseWidenJobResult =
  | { kind: 'result'; text: string }
  | { kind: 'missing'; reason: string }

export type LeaseWidenDecision =
  | { kind: 'not-applicable' }
  | { kind: 'p0-supervised' }
  | { kind: 'no-result'; reason: string }
  | { kind: 'no-request' }
  | { kind: 'hard-fence'; requested: string[]; fenced: string[] }
  | { kind: 'refused'; requested: string[]; reason: string; rejected: P0WidenRejection[] }
  | {
      kind: 'widen'
      requested: string[]
      added: string[]
      lease: string[]
      rejected: P0WidenRejection[]
    }

export interface LeaseWidenRowFacts {
  stream: string
  mode: string
  detail: string | null
  /** The job's run-batch log (carries the relayed RESULT marker, local or remote). */
  log: string | null
}

export interface LeaseWidenDecideDeps {
  repo: string
  readResult: (jobLog: string) => LeaseWidenJobResult
  inLease: (file: string, lease: readonly string[]) => boolean
}

/** Decide one settled row. `lease` = the stream's DAG lease ([] for a lease-less single-job dispatch). */
export function decideLeaseWiden(
  row: LeaseWidenRowFacts,
  lease: readonly string[],
  deps: LeaseWidenDecideDeps,
): LeaseWidenDecision {
  if (row.mode !== 'implement' || noCommitsKindOfDetail(row.detail) !== 'blocked_lease')
    return { kind: 'not-applicable' }
  if (p0IdOfStream(row.stream) !== null) return { kind: 'p0-supervised' }
  if (!row.log) return { kind: 'no-result', reason: 'row has no job log' }
  const result = deps.readResult(row.log)
  if (result.kind === 'missing') return { kind: 'no-result', reason: result.reason }
  const request = parseLeaseWidenRequest(result.text)
  if (request.kind === 'none') return { kind: 'no-request' }
  const requested = request.paths
  const fenced = requested.filter(
    p => isHardFencedPath(p) && !isOwnNewParityCase(p, lease, deps.repo),
  )
  if (fenced.length) return { kind: 'hard-fence', requested, fenced }
  const plan = p0WidenLease(lease, requested, {
    repo: deps.repo,
    leadId: row.stream,
    // Hard-fenced requests never reach planning; an original kernel lease keeps its own `allowKernel` grant.
    isKernel: () => false,
    isAgentDoc: isAgentDocPath,
    inLease: deps.inLease,
  })
  if (plan.kind === 'refused')
    return { kind: 'refused', requested, reason: plan.reason, rejected: plan.rejected }
  return { kind: 'widen', requested, added: plan.added, lease: plan.lease, rejected: plan.rejected }
}

/** Host-appended section of the widened retry brief (the original brief stays verbatim above it). */
export function leaseWidenRetrySection(stream: string, added: readonly string[]): string {
  return [
    `## Lease-widened retry on stream \`${stream}\` (host-generated)`,
    '',
    `Your previous attempt stopped without committing and requested these files with \`${LEASE_WIDEN_PREFIX}\`.`,
    'They are now part of your file area; edit them as needed:',
    '',
    ...added.map(p => `- \`${p}\``),
    '',
    'This is the single widened retry: another request is not honoured. Finish the task and commit.',
  ].join('\n')
}

const pathList = (paths: readonly string[]): string => paths.join(',')
const rejectedText = (r: readonly P0WidenRejection[]): string =>
  r.length ? ` rejected=${r.map(x => `${x.path}:${x.reason.replace(/\s+/g, '-')}`).join(',')}` : ''

/** The one log line of a decision on a requesting row (null = silent: no request or not applicable). */
export function leaseWidenLine(stream: string, d: LeaseWidenDecision): string | null {
  const head = `[kovo-dispatch] LEASE_WIDEN`
  switch (d.kind) {
    case 'not-applicable':
    case 'no-request':
      return null
    case 'p0-supervised':
      return `${head}_SKIPPED job=${stream} reason=p0-supervisor-owns-widen`
    case 'no-result':
      return `${head}_SKIPPED job=${stream} reason=no-result detail=${JSON.stringify(d.reason)}`
    case 'hard-fence':
      return (
        `${head}_HARD_FENCE job=${stream} outcome=lease-widen-needed fenced=${pathList(d.fenced)} ` +
        `requested=${pathList(d.requested)} action=re-lease`
      )
    case 'refused':
      return `${head}_REFUSED job=${stream} reason=${JSON.stringify(d.reason)}${rejectedText(d.rejected)}`
    case 'widen':
      return `${head}_RETRY job=${stream} added=${pathList(d.added)}${rejectedText(d.rejected)} (1/1)`
    default:
      return assertNever(d)
  }
}

const assertNever = (x: never): never => {
  throw new Error(`unhandled lease-widen decision ${JSON.stringify(x)}`)
}

/** Minimal dispatch shapes this module reads (kovo-dispatch.mjs opts / DAG nodes / settled rows). */
export interface LeaseWidenJob {
  stream: string
  promptFile: string
  /** A single job's `--lease` (a DAG job's lease sits on its node). */
  lease?: readonly string[]
}
export interface LeaseWidenDagNode<J extends LeaseWidenJob> {
  job?: J
  lease?: string[]
  /** Present exactly when `lease` is (kovo-dispatch-dag.mjs `parseDagEntry`). */
  leaseOrigin?: LeaseOrigin
}
export interface LeaseWidenOpts<J extends LeaseWidenJob, N extends LeaseWidenDagNode<J>> {
  jobs: J[]
  dag?: N[] | null
  noLeaseWidenRetry?: boolean
}
export interface LeaseWidenRow extends LeaseWidenRowFacts {
  exit: number
}

export type LeaseWidenRerun<R> = { kind: 'row'; row: R } | { kind: 'refused'; reason: string }

export interface LeaseWidenRetryDeps<J, O, R> extends LeaseWidenDecideDeps {
  /** Directory for the widened retry brief (kovo tmp, never the repo). */
  briefDir: string
  readPrompt: (file: string) => string
  /** Brief lint of the widened retry job (same rules as the first dispatch); false refuses the retry. */
  lintBrief: (job: J) => boolean
  /** Plan + execute the retry dispatch: its single settled row, or why it could not be planned / run. */
  rerun: (opts: O) => Promise<LeaseWidenRerun<R>>
  say: (line: string) => void
}

/**
 * Run at most one lease-widened retry per requesting `blocked-lease` row. Returns the rows (retried rows replaced and
 * tagged `retried: 'lease-widen'`; hard-fenced rows carry `lease-widen-needed=<paths>`) and whether any changed.
 */
export async function retryLeaseWiden<
  J extends LeaseWidenJob,
  N extends LeaseWidenDagNode<J>,
  O extends LeaseWidenOpts<J, N>,
  R extends LeaseWidenRow,
>(
  rows: R[],
  opts: O,
  deps: LeaseWidenRetryDeps<J, O, R>,
): Promise<{ rows: Array<R | (R & { retried: 'lease-widen' })>; changed: boolean }> {
  if (opts.noLeaseWidenRetry) return { rows, changed: false }
  let changed = false
  const out: Array<R | (R & { retried: 'lease-widen' })> = [...rows]
  for (const [i, row] of rows.entries()) {
    const job = opts.jobs.find(j => j.stream === row.stream)
    if (!job) continue
    const node = opts.dag?.find(n => n.job?.stream === row.stream)
    const decision = decideLeaseWiden(row, node?.lease ?? job.lease ?? [], deps)
    const line = leaseWidenLine(row.stream, decision)
    if (line) deps.say(line)
    if (decision.kind === 'hard-fence') {
      out[i] = {
        ...row,
        detail: `${BLOCKED_LEASE_SLUG}: lease-widen-needed=${pathList(decision.requested)}`,
      }
      changed = true
      continue
    }
    if (decision.kind !== 'widen') continue
    mkdirSync(deps.briefDir, { recursive: true, mode: 0o700 })
    const promptFile = join(deps.briefDir, `${row.stream}-${process.pid}-lease-widen.prompt.md`)
    const brief = `${deps.readPrompt(job.promptFile).trimEnd()}\n\n${leaseWidenRetrySection(row.stream, decision.added)}\n`
    // The widened lease may enter a raw-facts scope dir the original brief never had to justify.
    writeGeneratedBrief(promptFile, withGeneratedRawFactsLine(brief, 'repair'))
    const leased = job.lease ? { lease: decision.lease } : {}
    const retryJob: J = { ...job, promptFile, ...leased }
    if (!deps.lintBrief(retryJob)) {
      deps.say(
        `[kovo-dispatch] LEASE_WIDEN_REFUSED job=${row.stream} reason="widened brief fails the brief lint"`,
      )
      continue
    }
    // A DAG node carries its own lease, a `--lease` single job carries it on the job; a lease-less single job just gets the widened brief. A lease-less node (e.g. an
    // `--append` entry without "lease") gains its first lease here: the worker's own widen request, so the owner's
    // origin (the DAG default `parseLeaseOrigin` gives an absent key); a leased node keeps its origin.
    const dag = opts.dag?.map(n =>
      n === node
        ? {
            ...n,
            job: retryJob,
            lease: decision.lease,
            leaseOrigin: n.leaseOrigin ?? OWNER_LEASE_ORIGIN,
          }
        : n,
    )
    const retryOpts: O = {
      ...opts,
      jobs: [retryJob],
      ...(dag ? { dag } : {}),
      noLeaseWidenRetry: true,
    }
    const next = await deps.rerun(retryOpts)
    if (next.kind === 'refused') {
      deps.say(
        `[kovo-dispatch] LEASE_WIDEN_REFUSED job=${row.stream} reason=${JSON.stringify(next.reason)}`,
      )
      continue
    }
    deps.say(`[kovo-dispatch] LEASE_WIDEN_RETRY_DONE job=${row.stream} exit=${next.row.exit}`)
    out[i] = { ...next.row, retried: 'lease-widen' as const }
    changed = true
  }
  return { rows: out, changed }
}
