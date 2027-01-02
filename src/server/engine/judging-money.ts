// The money a run keeps back to judge what it found. State only: `llm-spend-ledger.ts` reads it when a call of the main
// part asks for money, and answers the cases that ask to be judged.
//
// What is kept is an estimate, and no bound: every call of a judging is set aside at the most it can cost when it is made. A
// judging is priced at what judgings of this run have cost, and until one ended at what recorded runs used
// (`RECORDED_JUDGING_USE`), but never below what its first call needs to be let go at all. One further judging and one check
// are always kept beside the cases that wait. That is also what is kept before the first case is found.
import { RECORDED_JUDGING_USE } from '../core/budgets/run-safety-budgets-llm.ts'
import type { JudgingConversation, LlmCallRates } from '../core/ports/llm-spend.ts'

/** What judging costs at the prices of the model that judges. */
export interface JudgingPrices {
  /** Under which the run keeps the listed prices of the profile that judges (`provider-routing.ts#priceKey`). */
  readonly priceKey: string
  /** The request of a judging without a case: the instructions every one of them carries. */
  readonly emptyRequestBytes: number
  /** `RECORDED_JUDGING_USE`, priced: one judging without its check, and one check. */
  readonly recordedUsd: Readonly<Record<JudgingConversation['kind'], number>>
  /** The most one judging call can cost whose reply is no longer than `outputTokens`. */
  readonly callUsd: (
    requestBytes: number,
    outputTokens: number,
    listed: LlmCallRates | null,
  ) => number
}

/** `not_paid`: what is left cannot pay for the case. */
export type JudgingAnswer = 'paid' | 'not_paid' | 'aborted'

interface AskingCase {
  readonly caseId: string
  readonly requestBytes: number
  /** Lower is asked first. */
  readonly rank: number
  readonly answer: (answer: JudgingAnswer) => void
}

const sum = (values: Iterable<number>): number => [...values].reduce((n, v) => n + v, 0)

/** Where a found case is in the account, with the bytes of its first request. */
type Place = { readonly kind: 'waiting' | 'open'; readonly requestBytes: number }

/** What one judging, its check, and the checks per judging are taken to use. */
interface Uses {
  readonly prices: JudgingPrices
  readonly judgeUsd: number
  readonly checkUsd: number
  readonly checksPerJudging: number
}

/** The conversations of one kind that were charged, and what for. */
class Charged {
  private readonly byId = new Map<string, number>()

  add(id: string, usd: number): void {
    this.byId.set(id, this.of(id) + usd)
  }

  of(id: string): number {
    return this.byId.get(id) ?? 0
  }

  /** How many of `ids` were charged, and their mean. */
  meanOf(ids: Iterable<string>): { readonly count: number; readonly usd: number } {
    const charged = [...ids].map(id => this.of(id)).filter(usd => usd > 0)
    return { count: charged.length, usd: sum(charged) / Math.max(1, charged.length) }
  }

  ids(): Iterable<string> {
    return this.byId.keys()
  }
}

export class JudgingMoney {
  /** Set aside for judging calls under way: already on the run row, so it is not kept a second time. */
  underWayUsd = 0
  /** Found cases are being read and opened right now, so those that wait will be under way in a moment. */
  isOpening = false
  /** `null`: the run judges nothing, so nothing is kept. */
  private prices: JudgingPrices | null = null
  /** The found cases money is kept for. */
  private readonly places = new Map<string, Place>()
  /** Cases whose judging is over. */
  private readonly judged = new Set<string>()
  /** Request bytes of the case opened last: the next one found is taken to be as large. */
  private lastOpenedBytes = 0
  private readonly charges: Readonly<Record<JudgingConversation['kind'], Charged>> = {
    judge: new Charged(),
    check: new Charged(),
  }
  private readonly longestReply: Record<JudgingConversation['kind'], number> = {
    judge: RECORDED_JUDGING_USE.judge.longestReplyTokens,
    check: RECORDED_JUDGING_USE.check.longestReplyTokens,
  }
  private readonly asking: AskingCase[] = []
  private readonly listed: ReadonlyMap<string, LlmCallRates>

  constructor(listed: ReadonlyMap<string, LlmCallRates>) {
    this.listed = listed
  }

  begin(prices: JudgingPrices): void {
    this.prices ??= prices
  }

  /** The run judges nothing more. */
  stop(): void {
    this.prices = null
    this.isOpening = false
    this.places.clear()
    for (const { answer } of this.asking.splice(0)) answer('not_paid')
  }

  /** The cases found and not yet opened, replacing those named before. */
  setWaiting(cases: ReadonlyMap<string, number>): void {
    for (const [caseId] of this.at('waiting')) this.places.delete(caseId)
    for (const [caseId, requestBytes] of cases)
      if (!this.places.has(caseId)) this.places.set(caseId, { kind: 'waiting', requestBytes })
  }

  /** Whether judgings are under way, or about to be: each gives back what it did not need once it ends. */
  get canGiveBack(): boolean {
    return this.at('open').length > 0 || this.isOpening
  }

  /** Whether the run has found anything to judge so far. */
  get hasCases(): boolean {
    return this.places.size + this.judged.size > 0
  }

  /** One call of a judging was charged. */
  charged(conversation: JudgingConversation, usd: number): void {
    const id = conversation.kind === 'judge' ? conversation.caseId : conversation.checkId
    this.charges[conversation.kind].add(id, usd)
  }

  replied(kind: JudgingConversation['kind'], outputTokens: number): void {
    this.longestReply[kind] = Math.max(this.longestReply[kind], outputTokens)
  }

  /** The longest reply to reckon with: a call that cannot pay for it is not worth making. */
  longestReplyOf(kind: JudgingConversation['kind']): number {
    return this.longestReply[kind]
  }

  /** Kept whatever ends or settles: one judging and its check, for the next case to be found. */
  leastUsd(): number {
    const uses = this.uses()
    return uses === null ? 0 : this.nextUsd(uses)
  }

  /** What the main part must leave now. */
  keptUsd(): number {
    const uses = this.uses()
    if (uses === null) return 0
    const waiting = sum(this.at('waiting').map(([, bytes]) => this.caseUsd(uses, bytes)))
    return this.nextUsd(uses) + waiting + Math.max(0, this.openUsd(uses) - this.underWayUsd)
  }

  /** Open the case now if `freeUsd` pays for it beside the open ones. */
  tryOpen(caseId: string, requestBytes: number, freeUsd: number): boolean {
    if (!this.fits(requestBytes, freeUsd)) return false
    this.judged.delete(caseId)
    this.places.set(caseId, { kind: 'open', requestBytes })
    this.lastOpenedBytes = requestBytes
    return true
  }

  ask(asking: AskingCase): void {
    const later = this.asking.findIndex(a => a.rank > asking.rank)
    this.asking.splice(later < 0 ? this.asking.length : later, 0, asking)
  }

  withdraw(asking: AskingCase): void {
    const at = this.asking.indexOf(asking)
    if (at < 0) return
    this.asking.splice(at, 1)
    asking.answer('aborted')
  }

  get isAsked(): boolean {
    return this.asking.length > 0
  }

  /** Answer the asking cases in rank order; one that does not fit waits while anything may still give money back. */
  answerAsking(freeUsd: number, callsUnderWay: number): void {
    for (let next = this.asking[0]; next !== undefined; next = this.asking[0]) {
      const paid = this.tryOpen(next.caseId, next.requestBytes, freeUsd)
      if (!paid && (this.at('open').length > 0 || callsUnderWay > 0)) return
      this.asking.shift()
      if (!paid) this.places.delete(next.caseId)
      next.answer(paid ? 'paid' : 'not_paid')
    }
  }

  /** The case needs no money any more: its judging is over, or it will not be judged. */
  ended(caseId: string): void {
    if (this.places.get(caseId)?.kind === 'open') this.judged.add(caseId)
    this.places.delete(caseId)
  }

  /** The cases at one place, with their request bytes. */
  private at(kind: Place['kind']): readonly (readonly [caseId: string, requestBytes: number])[] {
    return [...this.places].flatMap(([id, p]) => (p.kind === kind ? [[id, p.requestBytes]] : []))
  }

  private fits(requestBytes: number, freeUsd: number): boolean {
    if (freeUsd <= 0) return false // also for a model without a price: a spent budget opens nothing
    const uses = this.uses()
    if (uses === null) return true
    return this.openUsd(uses) + this.judgingUsd(uses, requestBytes) + uses.checkUsd <= freeUsd
  }

  /** What this run's judgings have used; what recorded ones did until it has its own. `null`: the run judges nothing. */
  private uses(): Uses | null {
    const { prices } = this
    if (prices === null) return null
    const judge = this.charges.judge.meanOf(this.judged)
    const check = this.charges.check.meanOf(this.charges.check.ids())
    return {
      prices,
      judgeUsd: judge.count > 0 ? judge.usd : prices.recordedUsd.judge,
      checkUsd: check.count > 0 ? check.usd : prices.recordedUsd.check,
      checksPerJudging:
        judge.count > 0
          ? check.count / (judge.count + this.at('open').length)
          : RECORDED_JUDGING_USE.checksPerJudging,
    }
  }

  private nextUsd(uses: Uses): number {
    const bytes = Math.max(uses.prices.emptyRequestBytes, this.lastOpenedBytes)
    return this.judgingUsd(uses, bytes) + uses.checkUsd
  }

  /** What the open cases still need. */
  private openUsd(uses: Uses): number {
    return sum(
      this.at('open').map(([id, bytes]) => this.caseUsd(uses, bytes, this.charges.judge.of(id))),
    )
  }

  /** One case, with the checks its share of the convictions needs; `spentUsd` of it was charged already. */
  private caseUsd(uses: Uses, requestBytes: number, spentUsd = 0): number {
    return this.judgingUsd(uses, requestBytes, spentUsd) + uses.checksPerJudging * uses.checkUsd
  }

  /** One judging without its check: what is left of its usual cost, or its next call if that is more. */
  private judgingUsd({ prices, judgeUsd }: Uses, requestBytes: number, spentUsd = 0): number {
    const listed = this.listed.get(prices.priceKey) ?? null
    const callUsd = prices.callUsd(requestBytes, this.longestReplyOf('judge'), listed)
    return Math.max(judgeUsd - spentUsd, callUsd)
  }
}
