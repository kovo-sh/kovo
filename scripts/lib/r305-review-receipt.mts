/**
 * Host-precomputed deterministic check receipt for the R3-05 kernel reviewer brief (CUT-TOKEN-AND-CACHE-WASTE b).
 *
 * Profiling of Opus R3-05 reviews showed the reviewer session idling 6–15 minutes inside its own turn (full
 * `kernel-parity-pin` / `kernel-property-fn-fp-fuzzer` runs, `sleep 420` polling loops), so the 5-minute prompt-cache
 * TTL expired and the whole prefix was re-written. The host now runs the deterministic checks BEFORE it spawns the
 * reviewer and hands the compact pass/fail receipt into the initial prompt:
 *   - pre-merge lane (`kovo-dispatch-kernel-review.mjs`): the clean-twin + TP-invariance fuzz pre-check verdicts plus the
 *     kernel fast guard (`runKernelFastGuard`: the guard registry checks + `kernel-parity-pin` / TP-scenario / binding suites) at
 *     the pre-review head; the host re-runs the same guard on the reviewer's commits after it exits;
 * The receipt never restricts testing: the reviewer stays free to run targeted short `node --test` pins for every
 * counterexample probe it builds. It only forbids long `sleep` / polling inside a review turn.
 *
 * `R305_PROMPT_CACHE_TTL` is the `scripts/dispatch-worker.mjs --prompt-cache-ttl` value the lane passes for a Claude
 * reviewer session (the installed Claude Code CLI's `ENABLE_PROMPT_CACHING_1H=1`).
 */
import type { spawnSync as nodeSpawnSync } from 'node:child_process'
import { existsSync } from 'node:fs'
import { join } from 'node:path'

import { CLEAN_TWIN_FUZZER_REL, TP_INVARIANCE_FUZZER_REL } from './kernel-clean-twin-precheck.mts'
import { KERNEL_GUARD_CHECK_IDS, KERNEL_GUARD_SUITES } from './pre-enqueue-guard-suites.mts'
import { type KernelFastGuardVerdict, runKernelFastGuard } from './pre-enqueue-static-ratchets.mts'

/** dispatch-worker `--prompt-cache-ttl` for Claude R3-05 reviewer sessions (gaps between turns can exceed 5m). */
export const R305_PROMPT_CACHE_TTL = '1h'

/** One deterministic check the host ran before the reviewer session started. */
export type PrecomputedOutcome =
  | { readonly kind: 'pass'; readonly detail: string }
  | { readonly kind: 'fail'; readonly detail: string }
  /** The check could not reach a verdict (crash, timeout, unreadable registry): the merge gate stays authoritative. */
  | { readonly kind: 'fault'; readonly detail: string }
  /** It runs beside the session, on the same head. */
  | { readonly kind: 'running'; readonly detail: string }
  /** Nothing to run in this tree (e.g. a branch cut before the check existed). */
  | { readonly kind: 'not-applicable'; readonly detail: string }

export interface PrecomputedCheck {
  readonly label: string
  /** The exact command (as the reviewer would type it) whose verdict this entry records. */
  readonly command: string
  /** Where it ran: `local host`, `pool node`, `pool-attested`. */
  readonly where: string
  readonly outcome: PrecomputedOutcome
}

function assertNever(value: never): never {
  throw new Error(`unhandled precomputed outcome: ${JSON.stringify(value)}`)
}

function outcomeTag(o: PrecomputedOutcome): string {
  switch (o.kind) {
    case 'pass':
      return 'PASS'
    case 'fail':
      return 'FAIL'
    case 'fault':
      return 'NO VERDICT'
    case 'running':
      return 'RUNNING'
    case 'not-applicable':
      return 'NOT RUN'
    default:
      return assertNever(o)
  }
}

const oneLine = (s: string): string => s.replace(/\s+/g, ' ').trim()

/** The turn-hygiene rules every R3-05 reviewer brief carries (testing stays unrestricted). */
export function reviewerTurnHygieneLines(): string[] {
  return [
    '## Turn hygiene (prompt-cache TTL)',
    '- NEVER run `sleep` longer than 15s, `sleep N && check` loops, or any multi-minute polling / waiting inside a',
    '  review turn: an idle turn expires the prompt cache and re-bills the whole brief. Run each command in the',
    '  foreground and read its result directly.',
    '- Do NOT re-run a full suite listed as PASS or RUNNING in the receipt above for the same head: the host runs it and',
    '  re-runs the post-review gates on your commits after you exit.',
    '- Testing stays unrestricted: run targeted short pins for every bypass probe you build, e.g.',
    "  `node --test --test-name-pattern '<pattern>' <test file>` or your own throwaway test file. Re-run a full suite",
    '  once, in the foreground, only after you changed a file it covers.',
    '',
  ]
}

const receiptLine = (c: PrecomputedCheck): string =>
  `- ${outcomeTag(c.outcome)} \`${c.command}\` (${c.label}; ${c.where}): ${oneLine(c.outcome.detail)}`

/** The receipt section for the reviewer's initial prompt (`head` = the commit the checks judged). */
export function formatPrecomputedReceipt(
  head: string,
  checks: readonly PrecomputedCheck[],
): string[] {
  if (checks.length === 0) throw new Error('formatPrecomputedReceipt: no precomputed checks')
  return [
    `## Host-precomputed deterministic checks (receipt at \`${head.slice(0, 12)}\`)`,
    'The host ran these BEFORE starting this session; their verdicts are recorded facts, not claims to re-derive:',
    ...checks.map(receiptLine),
    '',
    ...reviewerTurnHygieneLines(),
  ]
}

/** The receipt of a session whose checks run beside it (kovo-dispatch-kernel-steps.mts): no verdict is claimed. */
export function besideReviewReceiptLines(worktree: string, head: string): string[] {
  const detail = 'no verdict yet; the host ends this session if it fails'
  const running = (c: PrecomputedCheck): PrecomputedCheck => ({
    ...c,
    where: 'host, beside this session',
    outcome: c.outcome.kind === 'not-applicable' ? c.outcome : { kind: 'running', detail },
  })
  const guard = kernelFastGuardCheck({ kind: 'pass', checks: 0, suites: 0 })
  return [
    `## Deterministic checks the host runs beside this session (on \`${head.slice(0, 12)}\`)`,
    'They started with this session, and your verdict counts only if they pass. Do NOT run them yourself:',
    ...[...fuzzPrecheckReceipts(worktree), guard].map(running).map(receiptLine),
    '',
    ...reviewerTurnHygieneLines(),
  ]
}

/** The receipt entry of a kernel fast guard verdict (`runKernelFastGuard`). */
export function kernelFastGuardCheck(verdict: KernelFastGuardVerdict): PrecomputedCheck {
  const label = `kernel fast guard (${[...KERNEL_GUARD_CHECK_IDS].join(', ')} + suites)`
  const command = `node --test ${KERNEL_GUARD_SUITES.join(' ')}`
  const outcome = ((): PrecomputedOutcome => {
    switch (verdict.kind) {
      case 'pass':
        return {
          kind: 'pass',
          detail: `${verdict.checks} check(s) and ${verdict.suites} suite(s) green`,
        }
      case 'fail':
        return { kind: 'fail', detail: verdict.failure.firstError }
      case 'fault':
        return { kind: 'fault', detail: verdict.detail }
      case 'not-applicable':
        return { kind: 'not-applicable', detail: 'no guard check or suite in this tree' }
      default:
        return assertNever(verdict)
    }
  })()
  return { label, command, where: 'local host', outcome }
}

/** The receipt entries of a fuzz pre-check that let the review proceed (`cleanTwinFuzzPrecheck` → null). */
export function fuzzPrecheckReceipts(worktree: string): PrecomputedCheck[] {
  const where = 'kernel check placement (pool node unless local is admitted)'
  const entry = (label: string, rel: string, args: string, detail: string): PrecomputedCheck => ({
    label,
    command: `node ${rel}${args}`,
    where,
    outcome: existsSync(join(worktree, rel))
      ? { kind: 'pass', detail }
      : { kind: 'not-applicable', detail: 'fuzzer absent on this branch' },
  })
  return [
    entry(
      'clean-twin fuzz pre-check',
      CLEAN_TWIN_FUZZER_REL,
      ' --fast',
      '0 adversarial clean-twin mutants confirmed through the branch kernel',
    ),
    entry(
      'TP-invariance fuzz pre-check',
      TP_INVARIANCE_FUZZER_REL,
      '',
      '0 mirror-decoy FPs and 0 baseline TP cells dropped through the branch kernel',
    ),
  ]
}

/**
 * Pre-merge lane: the fast guard at the pre-review head plus the fuzz pre-check entries, as the reviewer receipt. A red or
 * faulted guard does not stop the review (the reviewer may fix it; the host's post-review guard decides).
 */
export function preReviewReceiptLines(o: {
  readonly worktree: string
  readonly base: string
  readonly head: string
  readonly env: NodeJS.ProcessEnv
  readonly spawnSync: typeof nodeSpawnSync
}): string[] {
  const guard = kernelFastGuardCheck(runKernelFastGuard(o.worktree, o.base, o.env, o.spawnSync))
  return formatPrecomputedReceipt(o.head, [...fuzzPrecheckReceipts(o.worktree), guard])
}
