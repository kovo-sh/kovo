/**
 * C39-W2-A1 — durable hand-off of the seam run's earned-completion ledger (`rt.coverage`) through the run's ONE
 * `FrontierStore`: the store `closeRunSession` summarizes into `reports.body.coverageSummary` (settled rows per outcome
 * class + attested `settledTier`; open rows saved as `openFrontierSnapshot`) and that `--resume-run` /
 * `budget_paused` resumption re-hydrates (`hydrateResumeRunFrontier`) before the session opens.
 *
 *   - close   `mirrorCoverageToFrontier`: every ledger obligation is upserted as one `lead`-lane row keyed by its exact
 *             obligation key; its status is the ledger outcome verbatim (`open` rows are never in the pull window).
 *   - open    `resumeCoverageFromFrontier`: every NON-TERMINAL mirrored row (`open`, `transient_error`,
 *             `blocked_missing_prereq`) re-registers its exact signature + tier on the fresh ledger with its prior
 *             outcome and attempt count, so resumed work is owed again and settled work is never re-probed.
 *
 * Rows are recognised by the host-minted item-key namespace and a fail-closed payload validator — never by content.
 */
import type {
  CoverageObligation,
  CoverageObligationSignature,
  ObligationTier,
  ResumedObligationState,
  RuntimeCoveragePort,
} from '../../core/ports/kovo-scan-runtime.ts'
import { isTerminalOutcome } from '../../core/coverage/coverage-summary.ts'
import { hasStaticAssetExtension } from '../../core/discovery/harvest-route-class.ts'
import { coverageObligationKey } from '../../core/coverage/prove-outcome-classifier.ts'
import {
  FrontierStore,
  frontierProtocol,
  type FrontierItem,
  type FrontierStoreOptions,
} from '../../storage/repos/frontier-store.ts'

/** The pullable-obligation lane `collectRunCoverageSummary` counts. */
const OBLIGATION_LANE = 'lead'
/** Host-minted item-key namespace of mirrored ledger obligations. */
const ITEM_KEY_PREFIX = 'coverage:'
/** Feature `collectRunCoverageSummary` reads to attribute a settled row to its tier. */
const SETTLED_TIER_FEATURE = 'settledTier'
/** Non-terminal ledger outcomes: still owed (`open`, `transient_error`) or waiting (`blocked_missing_prereq`). */
const RESUMABLE_STATUSES: ReadonlySet<string> = new Set<ResumedObligationState['outcome']>([
  'open',
  'transient_error',
  'blocked_missing_prereq',
])
const isResumableStatus = (s: string): s is ResumedObligationState['outcome'] =>
  RESUMABLE_STATUSES.has(s)
const isAttemptCount = (v: unknown): v is number => Number.isSafeInteger(v) && (v as number) >= 0

interface MirroredObligationPayload extends CoverageObligationSignature {
  readonly tier: ObligationTier
}

function toFrontierItem(o: CoverageObligation): FrontierItem<MirroredObligationPayload> {
  const { origin, method, pathTemplate, actorRole, oracleFamily, paramOrBodyShapeHash, tier } = o
  const payload = {
    origin,
    method,
    pathTemplate,
    actorRole,
    oracleFamily,
    paramOrBodyShapeHash,
    tier,
  }
  return {
    itemKey: `${ITEM_KEY_PREFIX}${o.key}`,
    lane: OBLIGATION_LANE,
    protocol: frontierProtocol(`${o.method} ${o.pathTemplate}`),
    origin: o.origin,
    classSig: o.oracleFamily,
    status: o.outcome,
    score: 0,
    tieKey: o.key,
    features: isTerminalOutcome(o.outcome) ? { [SETTLED_TIER_FEATURE]: o.tier } : {},
    payload,
    attempts: o.attempts,
  }
}

const isTier = (v: unknown): v is ObligationTier => v === 0 || v === 1 || v === 2
const isText = (v: unknown): v is string => typeof v === 'string' && v.length > 0
const isRecord = (v: unknown): v is Readonly<Record<string, unknown>> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

/** Untrusted (resumed) payload -> signature + tier; `null` on any malformed field (fail closed). */
function parsePayload(payload: unknown): MirroredObligationPayload | null {
  if (!isRecord(payload)) return null
  const { origin, method, pathTemplate, actorRole, oracleFamily, paramOrBodyShapeHash, tier } =
    payload
  if (!isText(origin) || !isText(method) || !isText(pathTemplate) || !isText(actorRole)) return null
  if (!isText(oracleFamily) || !isText(paramOrBodyShapeHash) || !isTier(tier)) return null
  return { origin, method, pathTemplate, actorRole, oracleFamily, paramOrBodyShapeHash, tier }
}

/** Upsert every ledger obligation onto the run's durable frontier in one transaction; returns rows written. */
export function mirrorCoverageToFrontier(
  options: FrontierStoreOptions,
  obligations: readonly CoverageObligation[],
): number {
  if (obligations.length === 0) return 0
  const frontier = new FrontierStore<MirroredObligationPayload>(options)
  try {
    return frontier.transaction(() => {
      for (const o of obligations) frontier.put(toFrontierItem(o))
      return obligations.length
    })
  } finally {
    frontier.close()
  }
}

export interface CoverageResumeResult {
  readonly resumed: number
  /**
   * Mirrored open rows whose payload failed validation, whose signature the ledger refused, or that name a static
   * build asset (never an obligation surface; a pre-filter run may have mirrored one).
   */
  readonly rejected: number
}

/**
 * Re-register the run frontier's NON-TERMINAL mirrored obligations on a fresh ledger (resumed / `budget_paused` runs),
 * carrying each row's prior outcome + attempt count so a resume never resets retry history.
 */
export function resumeCoverageFromFrontier(
  options: FrontierStoreOptions,
  port: Pick<RuntimeCoveragePort, 'register'>,
): CoverageResumeResult {
  const frontier = new FrontierStore(options)
  let resumed = 0
  let rejected = 0
  try {
    for (const row of frontier.scan({ lane: OBLIGATION_LANE })) {
      if (!row.itemKey.startsWith(ITEM_KEY_PREFIX) || !isResumableStatus(row.status)) continue
      const parsed = parsePayload(row.payload)
      if (
        parsed === null ||
        !isAttemptCount(row.attempts) ||
        hasStaticAssetExtension(parsed.pathTemplate)
      ) {
        rejected += 1
        continue
      }
      const { tier, ...signature } = parsed
      // Only a payload whose exact key matches its row is re-owed (no key / a drifted key never mints an obligation).
      if (`${ITEM_KEY_PREFIX}${coverageObligationKey(signature) ?? ''}` !== row.itemKey) {
        rejected += 1
        continue
      }
      port.register(signature, tier, { outcome: row.status, attempts: row.attempts })
      resumed += 1
    }
  } finally {
    frontier.close()
  }
  return { resumed, rejected }
}
