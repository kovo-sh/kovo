// The one money meter of a run: no model call starts unless the most it can cost still fits the budget.
//
// The run row holds two sums: `spentUsd` (charged) and `reservedUsd` (set aside). A reservation is one conditional
// UPDATE, so `spentUsd + reservedUsd` never passes `budgetUsd`, however many calls start at once. `reservedUsd` covers the
// calls under way and what an ended call may still be charged for: a call that was cut off, or that a dead process left
// behind, keeps its money set aside. A restart therefore needs no repair step.
//
// Only this process knows which reservations are still under way, so it alone decides between waiting for one to settle
// and refusing. A settlement the store refuses (SQLITE_BUSY, disk full) stays in a backlog that the next write folds in;
// its hold is still on the row meanwhile, so the budget stays safe.
//
// The main part of the scan leaves the money kept back for judging (`judging-money.ts`): the same UPDATE checks both. Judging
// spends from the same row, so there is one meter.
import type {
  CountedInput,
  JudgingConversation,
  LlmCallAsk,
  LlmCallHold,
  LlmCallOverBudget,
  LlmCharge,
  LlmCostShare,
  LlmListedHosts,
  LlmPriceList,
  LlmReservation,
  LlmSpendMeter,
  LlmSpendPart,
  MainPartMoney,
  ProviderCallPurpose,
} from '../core/ports/llm-spend.ts'
import { OUTPUT_CEILING_LOWERED_EVENT, PRICE_LOOKUP_FAILED_EVENT } from '../core/ports/llm-spend.ts'
import { err, ok, type Err } from '../core/fx/result.ts'
import { assertNever } from '../../shared/run-status.ts'
import { hiddenText, hideSecrets, type RunEventWriter } from '../core/redact/hidden-text.ts'
import type { Store, StorePart } from '../store.ts'
import { JudgingMoney, type JudgingAnswer, type JudgingPrices } from './judging-money.ts'

/** Live-trace counter: an LLM spend write the run store refused (its hold stays set aside until a write lands). */
export const LLM_SPEND_PERSIST_FAILED_COUNTER = 'llm.spend.persist_failed'

/** Structured, secret-free detail of one refused spend write (error class / driver code only, never the message). */
export type LlmSpendPersistFailure = {
  readonly errorName: string
  readonly errorCode: string | null
  readonly unpersistedUsd: number
}

export interface RunSpendMeterOptions {
  readonly part: LlmSpendPart
  /** Turns one charged call adds to the run's turn count (a worker turn: 1; a judge or patch call: 0). */
  readonly turnsPerCall: 0 | 1
  readonly onPersistFailure?: (failure: LlmSpendPersistFailure) => void
}

type SpendWrite = Required<NonNullable<Parameters<Store['recordLlmSpend']>[1]>>

/** What the meters of one run share in this process. */
interface RunHolds {
  underWayUsd: number
  underWay: number
  readonly waiting: Set<() => void>
  backlog: SpendWrite
  readonly known: Map<string, LlmListedHosts>
  readonly asking: LlmPriceList['asking']
  /** The failed look-ups the run already has a trace of. */
  readonly tracedLookups: Set<string>
  readonly counted: Map<string, CountedInput>
  /** The longest reply of the main part, per kind of call. */
  readonly longestReply: Map<ProviderCallPurpose, number>
  /** The kinds of call the run already has a trace of a lowered output ceiling for. */
  readonly tracedCeilings: Set<string>
  readonly judging: JudgingMoney
  /** What the first call of an agent of the main part was set aside at, or refused at; `0`: none asked yet. */
  firstCallUsd: number
}

const NOTHING: SpendWrite = {
  ...{ usd: 0, judgingUsd: 0, tokens: 0, turns: 0, releaseUsd: 0 },
  shares: [],
}

/** One share per origin, so a backlog the store keeps refusing grows with the origins, not with the calls. */
function mergeShares(shares: readonly LlmCostShare[]): readonly LlmCostShare[] {
  const byOrigin = new Map<string, LlmCostShare>()
  for (const share of shares) {
    const key = JSON.stringify([share.upstreamProvider, share.costSource])
    const sum = byOrigin.get(key)
    byOrigin.set(key, {
      ...share,
      calls: share.calls + (sum?.calls ?? 0),
      usd: share.usd + (sum?.usd ?? 0),
      cachedInputTokens: share.cachedInputTokens + (sum?.cachedInputTokens ?? 0),
    })
  }
  return [...byOrigin.values()]
}

/** The holds of every run with a model call in this process. */
class RunHoldsRegistry {
  private readonly byRun = new Map<string, RunHolds>()

  of(runId: string): RunHolds {
    const known = this.byRun.get(runId)
    if (known) return known
    const listed = new Map<string, LlmListedHosts>()
    const holds: RunHolds = {
      underWayUsd: 0,
      underWay: 0,
      waiting: new Set(),
      backlog: NOTHING,
      known: listed,
      asking: new Map(),
      tracedLookups: new Set(),
      counted: new Map(),
      longestReply: new Map(),
      tracedCeilings: new Set(),
      judging: new JudgingMoney(listed),
      firstCallUsd: 0,
    }
    this.byRun.set(runId, holds)
    return holds
  }

  dispose(runId: string): void {
    this.byRun.delete(runId)
  }
}

const runHolds = new RunHoldsRegistry()

/** Drop what this process remembers of a run's calls (registered as a run disposer by the composition root). */
export function disposeRunSpendHolds(runId: string): void {
  runHolds.dispose(runId)
}

function describeError(err: unknown): { errorName: string; errorCode: string | null } {
  const errorName = err instanceof Error ? err.name : typeof err
  const code = err && typeof err === 'object' ? (err as { code?: unknown }).code : undefined
  return {
    errorName,
    errorCode: typeof code === 'string' || typeof code === 'number' ? String(code) : null,
  }
}

/** Resolves when any call of the run settled; rejects with the signal's reason when it aborts first. */
function nextSettlement(holds: RunHolds, signal: AbortSignal | undefined): Promise<void> {
  return new Promise((resolve, reject) => {
    const done = (): void => {
      holds.waiting.delete(done)
      signal?.removeEventListener('abort', aborted)
      resolve()
    }
    const aborted = (): void => {
      holds.waiting.delete(done)
      reject(signal?.reason)
    }
    if (signal?.aborted) return aborted()
    holds.waiting.add(done)
    signal?.addEventListener('abort', aborted, { once: true })
  })
}

const costOf = ({ inputUsd, usdPerOutputToken }: LlmCallAsk, outputTokens: number): number =>
  inputUsd + outputTokens * usdPerOutputToken

/** What kind of conversation a judging call belongs to: only the check of claims asks as a judge of duplicates. */
const judgingKindOf = (purpose: ProviderCallPurpose): JudgingConversation['kind'] =>
  purpose === 'dedupe-judge' ? 'check' : 'judge'

/** The money columns of a run row. */
interface RunMoneyRow {
  readonly budgetUsd: number
  readonly spentUsd: number
  readonly reservedUsd: number
}

/** What no call has spent or set aside yet, whoever may have it. */
const unclaimedUsd = (row: RunMoneyRow): number => row.budgetUsd - row.spentUsd - row.reservedUsd

const overBudget = (
  maxUsd: number,
  keepUsd: number,
  at: LlmReservation & { kind: 'over_budget' },
): Err<LlmCallOverBudget> =>
  err({
    kind: 'over_budget',
    message:
      `The next model call may cost up to $${maxUsd.toFixed(4)}, and the run has ` +
      `$${Math.max(0, unclaimedUsd(at)).toFixed(4)} left` +
      (keepUsd > 0 ? `, $${keepUsd.toFixed(4)} of it kept back to judge the findings.` : '.'),
  })

/** Every change of what is left wakes the waiting calls, and answers the cases that ask to be judged. */
function moneyChanged(storage: StorePart<'run'>, runId: string, holds: RunHolds): void {
  const { judging } = holds
  if (judging.isAsked) judging.answerAsking(freeForJudging(storage, runId, holds), holds.underWay)
  for (const waiter of [...holds.waiting]) waiter()
}

/** What judging may count on: its own calls under way are part of it, those of the main part are not. */
function freeForJudging(storage: StorePart<'run'>, runId: string, holds: RunHolds): number {
  return unclaimedUsd(storage.run(runId)) + holds.judging.underWayUsd
}

/** What the main part may spend now: a call of it that costs more is refused, or waits for one under way to settle. */
export function mainPartMoney(runId: string, row: RunMoneyRow): MainPartMoney {
  const { budgetUsd } = row
  if (!(budgetUsd > 0) || !Number.isFinite(budgetUsd)) return { kind: 'unlimited' }
  const keptUsd = runHolds.of(runId).judging.keptUsd()
  return { kind: 'limited', leftUsd: Math.max(0, unclaimedUsd(row) - keptUsd), budgetUsd }
}

/** What this run's own meter says of the least budget it needed (`scan-least-budget.ts`). */
export function openingMoneyOf(runId: string, model: string) {
  const { judging, known, firstCallUsd } = runHolds.of(runId)
  return {
    ...{ keptUsd: judging.leastUsd(), listed: known.get(model) ?? null, firstCallUsd },
    hasCases: judging.hasCases,
  }
}

/** The money kept back for judging one run, as the review coordinator and the close use it. */
export interface JudgingAccount {
  /** From now on the main part leaves money for judging. */
  readonly begin: (prices: JudgingPrices) => void
  /** The found cases no judging is open for, with their request bytes; it replaces the ones named before. */
  readonly setWaiting: (cases: ReadonlyMap<string, number>) => void
  /**
   * Whether found cases are being opened right now: the main part waits for them, as for judgings under way. Must end
   * `false`, whatever was opened.
   */
  readonly setOpening: (isOpening: boolean) => void
  /** Open a judging now, beside the main part. `false`: what is left does not pay for it. */
  readonly tryOpen: (caseId: string, requestBytes: number) => boolean
  /** Open a judging once it can be paid, lower `rank` first. */
  readonly open: (
    caseId: string,
    requestBytes: number,
    rank: number,
    signal: AbortSignal,
  ) => Promise<JudgingAnswer>
  readonly ended: (caseId: string) => void
  /** The run judges nothing more: nothing is kept back. */
  readonly stop: () => void
}

export function judgingAccount(storage: StorePart<'run'>, runId: string): JudgingAccount {
  const holds = runHolds.of(runId)
  const { judging } = holds
  const changed = (): void => moneyChanged(storage, runId, holds)
  return {
    begin: prices => judging.begin(prices),
    setWaiting(cases) {
      judging.setWaiting(cases)
      changed()
    },
    setOpening(isOpening) {
      judging.isOpening = isOpening
      if (!isOpening) changed()
    },
    tryOpen: (caseId, requestBytes) =>
      judging.tryOpen(caseId, requestBytes, freeForJudging(storage, runId, holds)),
    open: (caseId, requestBytes, rank, signal) =>
      new Promise(resolve => {
        if (signal.aborted) return resolve('aborted')
        const withdraw = (): void => judging.withdraw(asking)
        const asking = {
          ...{ caseId, requestBytes, rank },
          answer: (answer: JudgingAnswer): void => {
            signal.removeEventListener('abort', withdraw)
            resolve(answer)
          },
        }
        signal.addEventListener('abort', withdraw, { once: true })
        judging.ask(asking)
        changed()
      }),
    ended(caseId) {
      judging.ended(caseId)
      changed()
    },
    stop() {
      judging.stop()
      changed()
    },
  }
}

/** The run's meter for one kind of caller; every meter of a run shares the run row and the calls under way. */
export function runSpendMeter(
  storage: StorePart<'recordLlmSpend' | 'reserveLlmSpend' | 'run'> & RunEventWriter,
  runId: string,
  { part, turnsPerCall, onPersistFailure }: RunSpendMeterOptions,
): LlmSpendMeter {
  const holds = runHolds.of(runId)
  const { judging } = holds
  const isMain = part === 'main'
  const conversation = typeof part === 'object' ? part : null
  const keepUsd = (): number => (isMain ? judging.keptUsd() : 0)

  const write = (delta: SpendWrite): void => {
    const { backlog } = holds
    const pending: SpendWrite = {
      usd: backlog.usd + delta.usd,
      judgingUsd: backlog.judgingUsd + delta.judgingUsd,
      tokens: backlog.tokens + delta.tokens,
      turns: backlog.turns + delta.turns,
      releaseUsd: backlog.releaseUsd + delta.releaseUsd,
      shares: mergeShares([...backlog.shares, ...delta.shares]),
    }
    try {
      storage.recordLlmSpend(runId, pending)
      holds.backlog = NOTHING
    } catch (err) {
      holds.backlog = pending
      onPersistFailure?.({ ...describeError(err), unpersistedUsd: pending.usd })
    }
  }

  const wake = (): void => moneyChanged(storage, runId, holds)

  /** The least output worth asking for: the longest reply calls like it had. `null`: none has had one yet. */
  const leastOutputOf = (purpose: ProviderCallPurpose): number | null =>
    isMain
      ? (holds.longestReply.get(purpose) ?? null)
      : judging.longestReplyOf(judgingKindOf(purpose))

  const noteReply = (purpose: ProviderCallPurpose, outputTokens: number): void => {
    if (outputTokens <= 0) return
    if (!isMain) return judging.replied(judgingKindOf(purpose), outputTokens)
    const longest = Math.max(outputTokens, holds.longestReply.get(purpose) ?? 0)
    holds.longestReply.set(purpose, longest)
  }

  const traceLowered = ({ purpose, outputTokens }: LlmCallAsk, paidTokens: number): void => {
    const kind = JSON.stringify([isMain, purpose])
    if (holds.tracedCeilings.has(kind)) return
    holds.tracedCeilings.add(kind)
    const call = hiddenText`a call that may use ${outputTokens}`
    try {
      storage.event(
        runId,
        OUTPUT_CEILING_LOWERED_EVENT,
        hiddenText`What is left of the budget pays for ${paidTokens} output tokens of ${call}, so it asks for no more.`,
        { purpose, part: isMain ? 'main' : 'judging', outputTokens, paidTokens },
      )
    } catch (err) {
      onPersistFailure?.({ ...describeError(err), unpersistedUsd: 0 })
    }
  }

  const holdOf = (ask: LlmCallAsk, outputTokens: number): LlmCallHold => {
    let heldUsd = costOf(ask, outputTokens)
    let state: 'held' | 'sent' | 'settled' = 'held'
    /** What the settled call was charged, until the upstream that served it is known. */
    let unnamed: LlmCostShare | null = null
    const underWay = (usd: number): void => {
      holds.underWayUsd = holds.underWay === 0 ? 0 : holds.underWayUsd + usd
      if (!isMain) judging.underWayUsd = Math.max(0, judging.underWayUsd + usd)
    }
    holds.underWay += 1
    underWay(heldUsd)
    const settle = (charge: LlmCharge): void => {
      if (state === 'settled') return
      state = 'settled'
      holds.underWay -= 1
      underWay(-heldUsd)
      switch (charge.kind) {
        case 'not_charged':
          write({ ...NOTHING, releaseUsd: heldUsd })
          break
        case 'known':
        case 'unknown': {
          const usd = Math.max(0, charge.usd)
          const releaseUsd = charge.kind === 'known' ? heldUsd : Math.min(heldUsd, usd)
          const judgingUsd = isMain ? 0 : usd
          const tokens = Math.max(0, charge.tokens)
          if (conversation !== null) judging.charged(conversation, usd)
          if (charge.kind === 'known') noteReply(ask.purpose, charge.outputTokens)
          const share: LlmCostShare = { ...charge.origin, calls: 1, usd }
          if (share.upstreamProvider === null) unnamed = share
          write({ usd, judgingUsd, tokens, turns: turnsPerCall, releaseUsd, shares: [share] })
          break
        }
        default:
          assertNever(charge, 'LlmCharge')
      }
      wake()
    }
    return {
      outputTokens,
      resize(maxUsd) {
        const growUsd = maxUsd - heldUsd
        if (state !== 'held' && state !== 'sent') return ok(undefined)
        if (growUsd > 0) {
          const keep = keepUsd()
          const answer = storage.reserveLlmSpend(runId, growUsd, keep)
          if (answer.kind === 'over_budget') return overBudget(maxUsd, keep, answer)
        } else if (growUsd < 0) write({ ...NOTHING, releaseUsd: -growUsd })
        heldUsd = maxUsd
        underWay(growUsd)
        if (growUsd < 0) wake()
        return ok(undefined)
      },
      sent() {
        if (state === 'held') state = 'sent'
      },
      settle,
      servedBy(upstreamProvider) {
        if (unnamed === null) return
        const { calls, usd, cachedInputTokens } = unnamed
        const taken = {
          ...{ ...unnamed, calls: -calls, usd: -usd },
          cachedInputTokens: -cachedInputTokens,
        }
        write({ ...NOTHING, shares: [taken, { ...unnamed, upstreamProvider }] })
        unnamed = null
      },
      release() {
        if (state === 'held') settle({ kind: 'not_charged' })
      },
    }
  }

  return {
    prices: {
      known: holds.known,
      asking: holds.asking,
      lookupFailed(model, why) {
        // One trace per cause: every later call asks again, and may fail again.
        const cause = JSON.stringify([model, why])
        if (holds.tracedLookups.has(cause)) return
        holds.tracedLookups.add(cause)
        const unread = hiddenText`OpenRouter's prices for ${hideSecrets(model, [])} could not be read (${hideSecrets(why, [])})`
        try {
          storage.event(
            runId,
            PRICE_LOOKUP_FAILED_EVENT,
            hiddenText`${unread}. Until they can, calls go at the price of the model profile and no dearer.`,
            { model, why },
          )
        } catch (err) {
          onPersistFailure?.({ ...describeError(err), unpersistedUsd: 0 })
        }
      },
    },
    counted: holds.counted,
    async reserve(ask, signal) {
      const maxUsd = costOf(ask, ask.outputTokens)
      if (isMain && ask.purpose === 'worker' && holds.firstCallUsd === 0)
        holds.firstCallUsd = maxUsd
      for (;;) {
        signal?.throwIfAborted()
        const keep = keepUsd()
        const answer = storage.reserveLlmSpend(runId, maxUsd, keep)
        if (answer.kind === 'reserved') return ok(holdOf(ask, ask.outputTokens))
        const { spentUsd, reservedUsd, budgetUsd } = answer
        const settledUsd = spentUsd + reservedUsd - holds.underWayUsd
        const leastKeepUsd = isMain ? judging.leastUsd() : 0
        const canGiveBack = holds.underWay > 0 || (isMain && judging.canGiveBack)
        /** Whether everything under way coming back for free would make room. */
        const mayFit = (usd: number): boolean =>
          canGiveBack && settledUsd + usd + leastKeepUsd <= budgetUsd
        if (!mayFit(maxUsd)) {
          // With its full ceiling this call never fits: what is left decides how much it may answer.
          const least = leastOutputOf(ask.purpose)
          if (least === null || least >= ask.outputTokens) return overBudget(maxUsd, keep, answer)
          const leftUsd = unclaimedUsd(answer) - keep
          // One token less than the money pays for, so that no rounding of the sum refuses it.
          const paid = Math.floor((leftUsd - ask.inputUsd) / ask.usdPerOutputToken) - 1
          const outputTokens = Math.min(ask.outputTokens, paid)
          if (outputTokens >= least) {
            const { kind } = storage.reserveLlmSpend(runId, costOf(ask, outputTokens), keep)
            if (kind === 'over_budget') continue // another process took some of it meanwhile
            traceLowered(ask, outputTokens)
            return ok(holdOf(ask, outputTokens))
          }
          const leastUsd = costOf(ask, least)
          if (!mayFit(leastUsd)) return overBudget(leastUsd, keep, answer)
        }
        await nextSettlement(holds, signal)
      }
    },
  }
}
