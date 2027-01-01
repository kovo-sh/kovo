/**
 * The recorded gate failures of a pre-enqueue check whose tests are selected on a pool node. Only the coordinator holds
 * the train state (gate-failure-history.mts), so it resolves the history for the checked branch once and sends the
 * result as one `--gate-failures <json>` argument of the node's plan and unsharded `tree` commands:
 * `{"overlap":[<test file>...],"recent":[<test file>...],"recentOnce":[<test file>...],"unreadable":<n>}`.
 * Test file names only: never ledger rows, branch names or host paths.
 *
 * The node checks every name with the shard list's path rule (`parseShardTestList`); a malformed argument is a usage
 * error, never an empty history. A node that got the argument never reads its own state. A checkout older than the
 * argument ignores it (both node CLIs look up only the flags they know) and selects as it did before.
 *
 * An empty `recentOnce` is left out, and an absent one reads as empty. A coordinator older than the field sends none: its
 * `recent` holds every recent failure, and all of them stay must-run.
 *
 * `"ownGateFailed":true` is sent when the branch has an open merge-gate failure of its own: the plan then names the affected
 * tests over its budget too (`ShardPlan.extra`, pre-enqueue-extra-tests.mts).
 */
import { parseShardTestList } from './gate-batch-dispatch.mts'
import {
  hasOpenGateFailure,
  promotableGateFailures,
  readGateFailureHistory,
  type GateFailureHistory,
  type SentGateFailures,
} from './gate-failure-history.mts'
import { assertNever } from './merge-infra-verdict.mts'
import { shellQuote } from './shell-quote.mts'

type Env = Readonly<Record<string, string | undefined>>

const FLAG = '--gate-failures'

/** The source a tree's selection takes its history from: sent by the coordinator, or this host's own state. */
export type GateFailureSource = SentGateFailures | { readonly kind: 'own-state' }
export const OWN_STATE: GateFailureSource = { kind: 'own-state' }

/**
 * Coordinator: the history of `repoRoot`'s train state for `branch` changing `changed`. A recorded name the node would
 * refuse is left out and counted as unreadable, so one bad record never fails every check.
 */
export function resolveSentGateFailures(
  repoRoot: string,
  env: Env,
  branch: string,
  changed: readonly string[],
): SentGateFailures {
  const checked = { kind: 'branch', branch } as const
  const history = readGateFailureHistory(repoRoot, env, undefined, checked)
  const found = promotableGateFailures(history, changed)
  const safe = (t: string) => parseShardTestList(JSON.stringify([t])) !== null
  const refused = new Set(
    [...found.overlap, ...found.recent, ...found.recentOnce].filter(t => !safe(t)),
  )
  return {
    kind: 'sent',
    overlap: found.overlap.filter(safe),
    recent: found.recent.filter(safe),
    recentOnce: found.recentOnce.filter(safe),
    unreadable: found.unreadable + refused.size,
    ...(hasOpenGateFailure(env, branch) ? { ownGateFailed: true as const } : {}),
  }
}

/** The argv words handing `source` to a node CLI (none for its own state). */
export function gateFailureArgs(source: GateFailureSource): string[] {
  switch (source.kind) {
    case 'own-state':
      return []
    case 'sent': {
      const { overlap, recent, recentOnce, unreadable } = source
      const once = recentOnce.length > 0 ? { recentOnce } : {}
      const own = source.ownGateFailed ? { ownGateFailed: true } : {}
      return [FLAG, JSON.stringify({ overlap, recent, ...once, unreadable, ...own })]
    }
    default:
      return assertNever(source)
  }
}

/** `gateFailureArgs` as shell text, with its leading space. */
export const gateFailureShellArgs = (sent: SentGateFailures): string =>
  gateFailureArgs(sent)
    .map(a => ` ${shellQuote(a)}`)
    .join('')

/** A sent history's fields back into a SentGateFailures; null when malformed or naming an unsafe path. */
export function parseSentGateFailures(v: unknown): SentGateFailures | null {
  if (!v || typeof v !== 'object') return null
  // Absent when empty, or from a coordinator older than the field (module doc); a present malformed list is still refused.
  const fields = v as Record<string, unknown>
  const { overlap, recent, recentOnce = [], unreadable, ownGateFailed } = fields
  const names = (list: unknown) =>
    Array.isArray(list) ? parseShardTestList(JSON.stringify(list), true) : null
  const [byOverlap, byRecent, byOnce] = [names(overlap), names(recent), names(recentOnce)]
  if (!byOverlap || !byRecent || !byOnce) return null
  if (typeof unreadable !== 'number' || !Number.isSafeInteger(unreadable) || unreadable < 0)
    return null
  if (ownGateFailed !== undefined && ownGateFailed !== true) return null
  const sent = { kind: 'sent', overlap: byOverlap, recent: byRecent, recentOnce: byOnce } as const
  return { ...sent, unreadable, ...(ownGateFailed ? { ownGateFailed } : {}) }
}

/** Node: the source `argv` names; null when its argument is malformed (the caller's usage error). */
export function gateFailureSource(argv: readonly string[]): GateFailureSource | null {
  const at = argv.indexOf(FLAG)
  if (at === -1) return OWN_STATE
  let body: unknown
  try {
    body = JSON.parse(argv[at + 1] ?? '')
  } catch {
    return null // not JSON: reported by the caller as a usage error
  }
  return parseSentGateFailures(body)
}

/** The history `source` stands for in the checkout `root`. */
export function gateFailuresFrom(
  source: GateFailureSource,
  root: string,
  env: Env,
): GateFailureHistory {
  switch (source.kind) {
    case 'sent':
      return source
    case 'own-state':
      return readGateFailureHistory(root, env)
    default:
      return assertNever(source)
  }
}
