/**
 * What the kernel review loop (`scripts/kernel-review-loop.mjs`) will run and accept: the `--dry-run` plan (sessions,
 * timeouts, approval gates) and the file checks of the approval gate on the reviewer's parity corpus case and its
 * signature pin.
 */
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { isRejectingFpCase } from './kernel-post-review.ts'
import {
  AUTHOR_LAUNCH,
  type SessionLaunch,
  proxyModelRefusal,
  resolveDispatchCommand,
  reviewerLaunch,
} from './kernel-review-launcher.mts'
import {
  GIT_STEP_TIMEOUT_MS,
  HANDOFF_EXIT_CODE,
  RedBlueUsageError,
  type ReviewLoopOptions,
  USAGE_EXIT_CODE,
} from './kernel-review-loop-options.mts'
import { POOL_PREFLIGHT_GATE } from './kernel-review-pool-preflight.mts'
import { CORPUS_DIR, PIN_SIGNATURES_DIR } from './kernel-review-prompts.mts'

/** The host's TP-invariance baseline refresh for a new TP corpus case. */
export const TP_BASELINE_UPDATE = ['scripts/kernel-tp-invariance-fuzzer.mts', '--update-baseline']

type ReadText = (path: string) => string

/** `err.code` of a failed read, else `parse error`. */
const readFault = (err: unknown): string =>
  (err as NodeJS.ErrnoException | null)?.code ?? 'parse error'

export type CorpusCheck =
  | { readonly ok: true; readonly reason: null }
  | { readonly ok: false; readonly reason: string }

/** Validate the reviewer-authored corpus case with the gate's single predicate (`isRejectingFpCase`). */
export function checkCorpusCase(
  worktree: string,
  bypassId: string,
  readFile: ReadText = p => readFileSync(p, 'utf8'),
): CorpusCheck {
  const rel = `${CORPUS_DIR}/${bypassId}.json`
  let doc: { id?: unknown; signature?: unknown } | null
  try {
    doc = JSON.parse(readFile(join(worktree, rel)))
  } catch (err) {
    return { ok: false, reason: `${rel} missing or not valid JSON (${readFault(err)})` }
  }
  if (!isRejectingFpCase(doc))
    return {
      ok: false,
      reason: `${rel} must be a rejecting case: side=fp with expected.confirmed=false`,
    }
  if (doc?.id !== undefined && doc.id !== bypassId)
    return { ok: false, reason: `${rel} id ${String(doc.id).slice(0, 80)} != ${bypassId}` }
  return { ok: true, reason: null }
}

/** The case's `{ id, signature }` pin: kernel-parity-pin tests fail every unpinned FP case, so the loop fails fast on it. */
export function checkPinSignature(
  worktree: string,
  bypassId: string,
  readFile: ReadText,
): string | null {
  const rel = `${PIN_SIGNATURES_DIR}/${bypassId}.json`
  let doc: { id?: unknown; signature?: unknown } | null
  try {
    doc = JSON.parse(readFile(join(worktree, rel)))
  } catch (err) {
    return (
      `${rel} missing or not valid JSON (${readFault(err)}): scaffold it with node scripts/scaffold-parity-pin.mts` +
      ` --from CLOSEST_FP_CASE --id ${bypassId} --covers KERNEL_FILES`
    )
  }
  const ok = doc?.id === bypassId && typeof doc?.signature === 'string' && doc.signature !== ''
  return ok
    ? null
    : `${rel} must carry id ${bypassId} and the non-empty signature the parity pin test prints`
}

export function buildPlan(
  opts: ReviewLoopOptions,
  {
    worktree,
    env = process.env,
    logDir,
  }: { readonly worktree: string; readonly env?: NodeJS.ProcessEnv; readonly logDir: string },
) {
  const review = reviewerLaunch(opts)
  if (typeof review === 'string') throw new RedBlueUsageError(review)
  const launches = { review, author: AUTHOR_LAUNCH } satisfies Record<string, SessionLaunch>
  const session = (role: 'review' | 'author') => {
    const l = launches[role]
    const { command, prefix } = resolveDispatchCommand(env, l)
    return {
      command,
      args: [
        ...prefix,
        ...l.flags,
        '--worktree',
        worktree,
        '--prompt-file',
        `<logDir>/${role}-r<N>.prompt.md`,
        '--log',
        `<logDir>/${role}-r<N>.dispatch.log`,
        ...l.tail,
      ],
    }
  }
  return {
    tool: 'kernel-redblue-loop',
    worktree,
    base: opts.base,
    bypassId: opts.bypassId,
    maxRounds: opts.maxRounds,
    maxFuzzFixes: opts.maxFuzzFixes,
    reviewerModel: opts.reviewerModel,
    reviewId: opts.reviewId ?? null,
    logDir,
    timeoutsMs: {
      dispatch: opts.dispatchTimeoutMs,
      step: opts.stepTimeoutMs,
      git: GIT_STEP_TIMEOUT_MS,
    },
    dispatchRoute: {
      kind: launches.review.route,
      refusal: proxyModelRefusal(launches.review, opts.reviewerModel, env),
    },
    corpusCase: `${CORPUS_DIR}/${opts.bypassId}.json`,
    fuzzGate: opts.fuzzAttested
      ? { attested: opts.fuzzAttested }
      : { command: process.execPath, args: ['--test', opts.fuzzTest], cwd: worktree },
    reviewer: session('review'),
    author: session('author'),
    approvalGates: [
      `corpus case ${CORPUS_DIR}/${opts.bypassId}.json (expected.confirmed=false)`,
      `pin signature ${PIN_SIGNATURES_DIR}/${opts.bypassId}.json (fail fast before the pool preflight)`,
      `Reviewed-by: ${opts.reviewerModel} ${opts.bypassId} trailer in ${opts.base}..HEAD`,
      ...(opts.reviewId
        ? [
            `Closes-post-review: ${opts.reviewId} trailer on the same reviewer commit`,
            `node scripts/check-kernel-review.ts --list-pending --json reports ${opts.reviewId} closed`,
          ]
        : []),
      'reviewer commits touch only tests/parity/** or tests/path-parity.test.ts',
      'clean worktree',
      `node scripts/check-kernel-review.ts --base ${opts.base}`,
      `node ${TP_BASELINE_UPDATE.join(' ')} + host commit, only when ${opts.base}..HEAD adds a side=tp corpus case`,
      `${POOL_PREFLIGHT_GATE} on a pool node at ${opts.recutFrom ? `${opts.recutFrom}..HEAD recut onto main` : 'HEAD'} (never this host)`,
    ],
    exitCodes: { approved: 0, notApproved: 1, usage: USAGE_EXIT_CODE, handoff: HANDOFF_EXIT_CODE },
  }
}
