/**
 * C39-W2-A1 — durable hand-off of the seam run's earned-completion ledger (`rt.coverage`) through the run's ONE
 * `FrontierStore`: the store `closeRunSession` summarizes into `reports.body.coverageSummary` (settled rows per outcome
 * class + attested `settledTier`; open rows saved as `openFrontierSnapshot`) and that `--resume-run` /
 * `budget_paused` resumption re-hydrates (`hydrateResumeRunFrontier`) before the session opens.
 *
 *   - close   `mirrorCoverageToFrontier`: every ledger obligation is upserted as one `lead`-lane row keyed by its exact
 *             obligation key; its status is the ledger outcome verbatim (`open` rows are never in the pull window).
 *   - open    `resumeCoverageFromFrontier`: every mirrored row re-registers its exact signature + tier on the fresh
 *             ledger with its prior outcome, attempt count and (`confirmed`) receipt id BEFORE any `/surface/` seed, so
 *             owed work is owed again and a settled row stays settled (the idempotent seed never re-mints it `open`).
 *
 * Rows are recognised by the host-minted item-key namespace and a fail-closed payload validator — never by content.
 */
import type {
  CoverageObligation,
  CoverageObligationSignature,
  ObligationTier,
  RuntimeCoveragePort,
} from '../../core/ports/kovo-scan-runtime.ts'
import { isTerminalOutcome, resumedObligationState } from '../../core/coverage/coverage-summary.ts'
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
interface MirroredObligationPayload extends CoverageObligationSignature {
  readonly tier: ObligationTier
  /** Host-minted receipt id of a `confirmed` row (the resumed ledger keeps the witness), else `null`. */
  readonly receiptId: string | null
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
    receiptId: o.receiptId,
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

interface ParsedMirroredRow {
  readonly signature: CoverageObligationSignature
  readonly tier: ObligationTier
  readonly receiptId: string | null
}

/**
 * Untrusted (resumed) payload -> signature + tier + receipt id; `null` on any malformed field (fail closed). A payload
 * mirrored before receipt ids were persisted has none (`null`): its owed rows still resume, a confirmation is rejected.
 */
function parsePayload(payload: unknown): ParsedMirroredRow | null {
  if (!isRecord(payload)) return null
  const { origin, method, pathTemplate, actorRole, oracleFamily, paramOrBodyShapeHash, tier } =
    payload
  if (!isText(origin) || !isText(method) || !isText(pathTemplate) || !isText(actorRole)) return null
  if (!isText(oracleFamily) || !isText(paramOrBodyShapeHash) || !isTier(tier)) return null
  const receiptId = payload.receiptId ?? null
  if (receiptId !== null && !isText(receiptId)) return null
  const signature = { origin, method, pathTemplate, actorRole, oracleFamily, paramOrBodyShapeHash }
  return { signature, tier, receiptId }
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
  /** Owed rows (`open`, `transient_error`, `blocked_missing_prereq`) re-registered with their retry history. */
  readonly resumed: number
  /** Settled rows re-registered as their terminal witness, so the post-resume seed never re-owes them. */
  readonly settled: number
  /**
   * Mirrored rows whose payload, status or attempt count failed validation (incl. a receipt-less `confirmed`), whose
   * signature the ledger refused, or that name a static build asset (a pre-filter run may have mirrored one).
   */
  readonly rejected: number
}

/**
 * Re-register EVERY mirrored obligation of the run frontier on a fresh ledger (resumed / `budget_paused` runs) before
 * any seed: owed rows keep their outcome + attempt count, settled rows stay settled (`resumedObligationState`).
 */
export function resumeCoverageFromFrontier(
  options: FrontierStoreOptions,
  port: Pick<RuntimeCoveragePort, 'register'>,
): CoverageResumeResult {
  const frontier = new FrontierStore(options)
  let resumed = 0
  let settled = 0
  let rejected = 0
  try {
    for (const row of frontier.scan({ lane: OBLIGATION_LANE })) {
      if (!row.itemKey.startsWith(ITEM_KEY_PREFIX)) continue
      const parsed = parsePayload(row.payload)
      const state =
        parsed === null ? null : resumedObligationState(row.status, row.attempts, parsed.receiptId)
      if (
        parsed === null ||
        state === null ||
        hasStaticAssetExtension(parsed.signature.pathTemplate)
      ) {
        rejected += 1
        continue
      }
      const { signature, tier } = parsed
      // Only a payload whose exact key matches its row is re-owed (no key / a drifted key never mints an obligation).
      if (`${ITEM_KEY_PREFIX}${coverageObligationKey(signature) ?? ''}` !== row.itemKey) {
        rejected += 1
        continue
      }
      port.register(signature, tier, state)
      if (isTerminalOutcome(state.outcome)) settled += 1
      else resumed += 1
    }
  } finally {
    frontier.close()
  }
  return { resumed, settled, rejected }
}
