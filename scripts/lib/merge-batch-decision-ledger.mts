/**
 * Durable ledger of merge-batch split decisions: `<state>/merge-batch-decisions.jsonl`, one JSON row per decision a
 * red batch takes (blame ejection, ambiguous blame, static attribution rounds, solo fan-out and its per-member
 * results, rolling landings, binary splits, and smart triage's verdicts / ejections / re-gate / fallback). Rows are a discriminated union on `kind`;
 * readers switch on it with `assertNever`. The same decisions still print to the consumer's stdout/stderr; the
 * ledger is what the live view reads when that stream went to a dead socket. A failed append prints
 * `BATCH_DECISION_LEDGER_WRITE_FAILED` to stderr and never throws: the ledger never stops a landing.
 */
import { appendFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import type { MemberReachSummary, TestOwnership } from './merge-batch-blame.mts'
import { failingTestFilesFromGateLog } from './merge-batch-main-red.mts'
import { gateRunMs } from './merge-batch-regate.mts'
import type { BinarySplitRecord, FanoutSlot, SplitOutcome } from './merge-batch-solo-fanout.mts'
import { assertNever } from './merge-infra-verdict.mts'

export const BATCH_DECISION_LEDGER_FILE = 'merge-batch-decisions.jsonl'

export type TriageVerdictKind = 'culprit' | 'safe' | 'unsure'
export type TriageConfidence = 'high' | 'med' | 'low'

/**
 * How the short run of a lone culprit ended (merge-batch-smart-triage): `failed_alone` settles it GATE_FAILED; every
 * other end is why its whole gate decides instead.
 */
export type ShortRunOutcome =
  | 'failed_alone'
  | 'green'
  /** It does not compose alone on the base, or its own commits broke a train-owned row there. */
  | 'conflict'
  | 'branch_defect'
  | 'machine_fault'
  /** Already in the base, or its tree holds none of the failed test files. */
  | 'nothing_gated'
  | 'main_red'
  | 'main_unknown'
  | 'flaky'
  /** Red without a failing test file or a failed check to hold against the branch. */
  | 'unnamed_red'

/** One smart-triage decision (merge-batch-smart-triage). `batch` is the gated tip of the red batch. */
export type TriageDecision =
  | {
      readonly kind: 'triage_verdict'
      readonly batch: string
      readonly branch: string
      readonly verdict: TriageVerdictKind
      readonly confidence: TriageConfidence
      readonly evidence: string
    }
  | {
      readonly kind: 'triage_eject'
      readonly batch: string
      readonly branch: string
      readonly evidence: string
    }
  | {
      readonly kind: 'triage_regate'
      readonly batch: string
      readonly branches: readonly string[]
      readonly outcome: 'pass' | 'fail'
    }
  | {
      /** The lone culprit gated on just the `files` that failed the batch, beside the rest's gate. */
      readonly kind: 'triage_short_run'
      readonly batch: string
      readonly branch: string
      readonly files: readonly string[]
      readonly outcome: ShortRunOutcome
      /** Its compose + gate wall. */
      readonly runMs: number
    }
  | {
      readonly kind: 'triage_fallback'
      readonly batch: string
      readonly reason: string
    }
  | {
      /** The model named the carried `origin/<base>` member a culprit; it is never ejectable, so the claim is dropped. */
      readonly kind: 'refused_base_member'
      readonly batch: string
      readonly branch: string
      readonly evidence: string
    }

/** One attributed round of a typecheck / static-only red gate (merge-batch-static-attribution). */
export interface StaticAttributedDecision {
  readonly kind: 'static_attributed'
  /** Members the red gate of this round gated. */
  readonly batch: number
  /** 1 = the batch gate itself; each later round is the red re-gate without the culprits before it. */
  readonly round: number
  readonly by: 'line' | 'rerun'
  readonly branches: readonly string[]
  readonly phases: readonly string[]
}

/** One split decision (the `attributeFailingTests` result rides on the blame rows). */
export type BatchDecision =
  | TriageDecision
  | StaticAttributedDecision
  | {
      readonly kind: 'blame_eject'
      readonly owners: readonly {
        readonly branch: string
        readonly tests: readonly string[]
        readonly exclusive: readonly string[]
      }[]
      readonly tests: readonly string[]
    }
  | {
      readonly kind: 'blame_ambiguous'
      readonly reason: string
      readonly reach: readonly MemberReachSummary[]
    }
  | {
      readonly kind: 'solo_fanout'
      readonly members: readonly string[]
      readonly nodes: readonly string[]
    }
  | {
      readonly kind: 'solo_result'
      readonly branch: string
      readonly passed: boolean
      readonly gateMs: number
      readonly failingTests: readonly string[]
    }
  | {
      readonly kind: 'rolling_land'
      readonly branches: readonly string[]
      readonly landedSha: string
    }
  | {
      /** A red group split into two halves gated concurrently (`depth` 0 = the first split of a red group). */
      readonly kind: 'binary_split'
      readonly depth: number
      readonly group: readonly string[]
      readonly halves: readonly [readonly string[], readonly string[]]
      readonly outcomes: readonly [SplitOutcome, SplitOutcome]
    }
  | {
      readonly kind: 'batch_fail'
      readonly members: readonly string[]
      readonly failingTests: readonly string[]
      readonly baseRed: readonly string[]
    }

export type BatchDecisionRow = BatchDecision & {
  readonly at: string
  readonly batchId: string
  readonly baseSha: string
}

/** Append one row; a failed write is one stderr line, never a throw. */
export function appendBatchDecision(stateDir: string, row: BatchDecisionRow): void {
  try {
    mkdirSync(stateDir, { recursive: true })
    appendFileSync(join(stateDir, BATCH_DECISION_LEDGER_FILE), `${JSON.stringify(row)}\n`)
  } catch (err) {
    process.stderr.write(
      `BATCH_DECISION_LEDGER_WRITE_FAILED kind=${row.kind} batch=${row.batchId}: ${(err as Error)?.message ?? err}\n`,
    )
  }
}

/** The ledger row body of an attribution result. */
export function blameDecision(own: TestOwnership<{ readonly name: string }>): BatchDecision {
  switch (own.kind) {
    case 'eject':
      return {
        kind: 'blame_eject',
        owners: own.owners.map(o => ({
          branch: o.member.name,
          tests: o.tests,
          exclusive: o.exclusive,
        })),
        tests: own.tests,
      }
    case 'ambiguous':
      return { kind: 'blame_ambiguous', reason: own.reason, reach: own.reach }
    default:
      return assertNever(own)
  }
}

/** The fields of a merge-batch.mjs `test()` result the ledger reads. */
export interface LedgerGateResult {
  readonly group: readonly { readonly name: string }[]
  readonly pass: boolean
  readonly baseSha?: string
  readonly logPath?: string
  readonly timing?: Readonly<Record<string, number | undefined>>
}

/** Failing test files a gate log names (missing / unreadable log: none named). */
function logFailing(logPath: string | undefined): string[] {
  if (!logPath || !existsSync(logPath)) return []
  try {
    return failingTestFilesFromGateLog(readFileSync(logPath, 'utf8'))
  } catch (err) {
    process.stderr.write(
      `BATCH_DECISION_LEDGER_WRITE_FAILED log=${logPath}: ${(err as Error)?.message ?? err}\n`,
    )
    return []
  }
}

type Named = { readonly name: string }
const names = (group: readonly Named[]) => group.map(b => b.name)

export interface BatchDecisionLedgerOpts {
  readonly stateDir: string
  readonly batchId: string
  /** Dry runs land nothing: their decisions stay on stderr only. */
  readonly dryRun: boolean
  readonly now: () => number
  /** The base the decision is taken on when the result carries none. */
  readonly base: () => string
}

/** The merge-batch.mjs recorder: one method per decision site, each appending one row. */
export function createBatchDecisionLedger(o: BatchDecisionLedgerOpts) {
  const record = (decision: BatchDecision, baseSha = o.base()) => {
    if (o.dryRun) return
    const at = new Date(o.now()).toISOString()
    appendBatchDecision(o.stateDir, { ...decision, at, batchId: o.batchId, baseSha })
  }
  return {
    triage: (decision: TriageDecision, baseSha?: string) => record(decision, baseSha),
    blame: (own: TestOwnership<{ readonly name: string }>, baseSha?: string) =>
      record(blameDecision(own), baseSha),
    staticAttributed: (decision: StaticAttributedDecision, baseSha: string) =>
      record(decision, baseSha),
    batchFail: (res: LedgerGateResult, baseRed: readonly string[]) =>
      record(
        {
          kind: 'batch_fail',
          members: names(res.group),
          failingTests: logFailing(res.logPath),
          baseRed,
        },
        res.baseSha,
      ),
    soloFanout: (members: readonly { readonly name: string }[], slots: readonly FanoutSlot[]) =>
      record({
        kind: 'solo_fanout',
        members: names(members),
        nodes: slots.map(s => s.host || s.hint),
      }),
    /** One solo gate settled (conflict / NOOP drops gated nothing: no row); returns `res` for chaining. */
    solo: <R extends LedgerGateResult>(res: R): R => {
      const b = res.group[0]
      if (!b) return res
      const failingTests = res.pass ? [] : logFailing(res.logPath)
      const gateMs = gateRunMs(res.timing ?? {})
      record(
        { kind: 'solo_result', branch: b.name, passed: res.pass, gateMs, failingTests },
        res.baseSha,
      )
      return res
    },
    rollingLand: (landed: readonly LedgerGateResult[]) =>
      record({
        kind: 'rolling_land',
        branches: landed.flatMap(r => names(r.group)),
        landedSha: o.base(),
      }),
    binarySplit: (s: BinarySplitRecord<Named>) =>
      record({
        kind: 'binary_split',
        depth: s.depth,
        group: names(s.group),
        halves: [names(s.halves[0]), names(s.halves[1])],
        outcomes: s.outcomes,
      }),
  }
}
