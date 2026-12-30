// The money a run keeps back to judge what it found. State only: `llm-spend-ledger.ts` reads it when a call of the main
// part asks for money, and answers the cases that ask to be judged.
//
// One judging is priced as its first call is set aside: every byte of its input a token, and the whole output ceiling. The
// calls that follow, and the check a conviction needs, are paid from what the ceilings leave over, so one check and one
// further judging are always kept beside the cases that wait. That is also what is kept before the first case is found.
import type { LlmCallRates } from '../core/ports/llm-spend.ts'

/** What the calls of one judging can cost at most, at the prices of the model that judges. */
export interface JudgingPrices {
  readonly model: string
  /** The request of a judging without a case: the instructions every one of them carries. */
  readonly emptyRequestBytes: number
  readonly callUsd: (requestBytes: number, listed: LlmCallRates | null) => number
  /** The separate check of a conviction's claims, over no more input than the case itself, sent twice: to read, then to report. */
  readonly checkUsd: (requestBytes: number, listed: LlmCallRates | null) => number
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

export class JudgingMoney {
  /** Set aside for judging calls under way: already on the run row, so it is not kept a second time. */
  underWayUsd = 0
  /** Found cases are being read and opened right now, so those that wait will be under way in a moment. */
  isOpening = false
  /** `null`: the run judges nothing, so nothing is kept. */
  private prices: JudgingPrices | null = null
  /** Request bytes per case. */
  private readonly waiting = new Map<string, number>()
  private readonly open = new Map<string, number>()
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
    this.waiting.clear()
    this.open.clear()
    for (const { answer } of this.asking.splice(0)) answer('not_paid')
  }

  /** The cases found and not yet opened, replacing those named before. */
  setWaiting(cases: ReadonlyMap<string, number>): void {
    this.waiting.clear()
    for (const [caseId, bytes] of cases) if (!this.open.has(caseId)) this.waiting.set(caseId, bytes)
  }

  /** Whether judgings are under way, or about to be: each gives back what it did not need once it ends. */
  get canGiveBack(): boolean {
    return this.open.size > 0 || this.isOpening
  }

  /** Kept whatever ends or settles: one judging, for the next case to be found. */
  leastUsd(): number {
    if (this.prices === null) return 0
    return this.callUsd(this.prices.emptyRequestBytes) + this.checkUsd(0)
  }

  /** What the main part must leave now. */
  keptUsd(): number {
    if (this.prices === null) return 0
    const sizes = [...this.waiting.values(), ...this.open.values()]
    const cases = sum(sizes.map(bytes => this.callUsd(bytes)))
    const next = this.callUsd(this.prices.emptyRequestBytes)
    return next + this.checkUsd(Math.max(0, ...sizes)) + Math.max(0, cases - this.underWayUsd)
  }

  /** Open the case now if `freeUsd` pays for it beside the open ones. */
  tryOpen(caseId: string, requestBytes: number, freeUsd: number): boolean {
    if (!this.fits(requestBytes, freeUsd)) return false
    this.waiting.delete(caseId)
    this.open.set(caseId, requestBytes)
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
      if (!paid && (this.open.size > 0 || callsUnderWay > 0)) return
      this.asking.shift()
      if (!paid) this.waiting.delete(next.caseId)
      next.answer(paid ? 'paid' : 'not_paid')
    }
  }

  /** The case needs no money any more: its judging is over, or it will not be judged. */
  ended(caseId: string): void {
    this.open.delete(caseId)
    this.waiting.delete(caseId)
  }

  private fits(requestBytes: number, freeUsd: number): boolean {
    if (freeUsd <= 0) return false // also for a model without a price: a spent budget opens nothing
    if (this.prices === null) return true
    const sizes = [...this.open.values(), requestBytes]
    const calls = sum(sizes.map(bytes => this.callUsd(bytes)))
    return calls + this.checkUsd(Math.max(...sizes)) <= freeUsd
  }

  private rates(): LlmCallRates | null {
    return this.prices === null ? null : (this.listed.get(this.prices.model) ?? null)
  }

  private callUsd(bytes: number): number {
    return this.prices?.callUsd(bytes, this.rates()) ?? 0
  }

  private checkUsd(bytes: number): number {
    const { prices } = this
    return prices?.checkUsd(Math.max(bytes, prices.emptyRequestBytes), this.rates()) ?? 0
  }
}
