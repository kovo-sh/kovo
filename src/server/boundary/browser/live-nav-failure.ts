/**
 * Why a live page's navigation failed, in the error the script catches. Chromium only knows that the host aborted the
 * request (`net::ERR_BLOCKED_BY_CLIENT`) or that it ran out of time, so the refusal or outage the WireTap saw is added
 * to Playwright's own message. A failure with no recorded host cause keeps its message untouched.
 */
import { brokerFailureDetailOf } from '../transport/broker-denial.ts'
import {
  denyReasonText,
  wireHref,
  type DeniedRequest,
  type DenyReason,
  type RootNavAttempt,
} from './wire-tap-nav-ledger.ts'

/** The latest host cause of the navigation now running (one per live page lease). */
export class LiveNavFailure {
  private cause: string | null = null
  private target: string | null = null
  private readonly scrub: (text: string) => string

  constructor(scrub: (text: string) => string) {
    this.scrub = scrub
  }

  noteDenied(denied: DeniedRequest): void {
    const isRoot = denied.navigation.kind === 'top_level_document'
    if (isRoot || this.isTarget(denied.url)) this.cause = denyReasonText(denied.reason)
  }

  /** A hop is waiting for its origin to recover: what a navigation that times out meanwhile was blocked on. */
  noteWait(url: string, err: unknown): void {
    if (this.isTarget(url))
      this.cause = `waiting for the target to recover: ${brokerFailureDetailOf(err)}`
  }

  /** Run one navigation to `href`; its error names the host cause recorded while it ran. */
  async run<T>(href: string, navigate: () => Promise<T>): Promise<T> {
    this.cause = null
    this.target = wireHref(href)
    try {
      return await navigate()
    } catch (err) {
      if (err instanceof Error && this.cause !== null) {
        const [first = '', ...rest] = err.message.split('\n')
        err.message = [`${first} (${this.scrub(this.cause)})`, ...rest].join('\n')
      }
      throw err
    }
  }

  private isTarget(url: string): boolean {
    return this.target !== null && wireHref(url) === this.target
  }
}

const scrubbedReason = (reason: DenyReason, scrub: (text: string) => string): DenyReason =>
  reason.kind === 'broker_failed' ? { ...reason, detail: scrub(reason.detail) } : reason

/** The run event detail of one refused root navigation; every free text is scrubbed. */
export function rootNavAttemptEventOf(attempt: RootNavAttempt, scrub: (text: string) => string) {
  const { denied, ...stamps } = attempt
  return {
    url: scrub(denied.url),
    origin: scrub(denied.origin),
    userinfo: denied.userinfo,
    frame: denied.navigation.kind,
    reason: scrubbedReason(denied.reason, scrub),
    ...stamps,
  }
}
