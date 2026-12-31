/**
 * With which attributes the app issued the cookies of a sign-in's browser that stays open (`layer: boundary`). The page may
 * renew a cookie at any time, long before Kovo reads the browser again, and only the answer's own `Set-Cookie` line tells its
 * `SameSite` (`issued-same-site.ts`). Of an answer nothing but these lines is kept, and of a cookie only its newest value.
 */
import { CREDENTIAL_PROVENANCE_BUDGET } from '../../core/budgets/run-safety-budgets-auth.ts'
import { reportCustodyFailure } from '../browser/browser-custody-failure.ts'
import type { CapturedExchange } from './credential-provenance.ts'
import { cookieSlotKey, cookiesIssuedBy, type JarCookie } from './issued-same-site.ts'
import type { SignInResponse } from './sign-in-page-activity.ts'

/** The newest value of one cookie, once for each `SameSite` it was issued with. */
interface Issued {
  /** The place of its answer among all answers: the headers of a later one may be read first. */
  readonly at: number
  readonly cookies: readonly JarCookie[]
}

export class OpenPageIssuedCookies {
  readonly #bySlot = new Map<string, Issued>()
  readonly #reading = new Set<Promise<void>>()
  #answers = 0

  /** `signIn`: the answers of the sign-in, the last of which may have come after its cookies were read. */
  constructor(signIn: readonly CapturedExchange[]) {
    for (const exchange of signIn) this.#note(++this.#answers, exchange)
  }

  onResponse(response: SignInResponse): void {
    const at = ++this.#answers
    const read = async (): Promise<void> => {
      // The browser tells a `Set-Cookie` line only among all headers.
      const responseHeaders = (await response.allHeaders?.()) ?? response.headers()
      this.#note(at, { url: response.request().url(), responseHeaders })
    }
    const reading: Promise<void> = read()
      .catch(reportCustodyFailure('page_settle'))
      .finally(() => this.#reading.delete(reading))
    this.#reading.add(reading)
  }

  /** The number of answers so far: what they issued, the browser holds by now. */
  mark(): number {
    return this.#answers
  }

  /**
   * What was issued, for the cookies read since `mark`: they then carry what the answers before it said, and only the later
   * ones are kept. An answer whose headers do not come in time attests nothing yet.
   */
  async take(mark: number): Promise<JarCookie[]> {
    if (this.#reading.size > 0) {
      const late = Promise.withResolvers<void>()
      const timer = setTimeout(late.resolve, CREDENTIAL_PROVENANCE_BUDGET.settleDeadlineMs)
      try {
        await Promise.race([Promise.all(this.#reading), late.promise])
      } finally {
        clearTimeout(timer)
      }
    }
    const issued = [...this.#bySlot.values()].flatMap(({ cookies }) => cookies)
    for (const [slot, { at }] of this.#bySlot) if (at <= mark) this.#bySlot.delete(slot)
    return issued
  }

  #note(at: number, answer: Parameters<typeof cookiesIssuedBy>[0][number]): void {
    for (const cookie of cookiesIssuedBy([answer])) {
      const slot = cookieSlotKey(cookie)
      const had = this.#bySlot.get(slot)
      const same = had?.cookies[0]?.value === cookie.value
      if (had !== undefined && !same && had.at > at) continue
      const others = same
        ? had.cookies.filter(({ issuedSameSite }) => issuedSameSite !== cookie.issuedSameSite)
        : []
      this.#bySlot.delete(slot)
      this.#bySlot.set(slot, { at: Math.max(at, had?.at ?? 0), cookies: [...others, cookie] })
      // An app that names its cookies anew each time: the oldest goes, as in the browser, and stays unattested.
      const [oldest] = this.#bySlot.keys()
      if (this.#bySlot.size > CREDENTIAL_PROVENANCE_BUDGET.maxExchanges && oldest !== undefined)
        this.#bySlot.delete(oldest)
    }
  }
}
