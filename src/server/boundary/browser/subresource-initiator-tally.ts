/**
 * Best-effort CDP initiator split of an isolated visit's refused subresource origins: a host-side CDP session counts
 * each `Network.requestWillBeSent` initiator type (`parser` = document markup, `script` = a running script inserted it,
 * anything else = `other`) per request origin, and the visit report joins those counts onto its refused origins.
 * Measurement only: it never admits, refuses or gates a request, and a page without a CDP channel reports no split.
 * The counts live and die with the visit (one tally per `runIsolatedVisit`).
 */
import type { RuntimeBrowserSubresources } from '../../core/ports/kovo-scan-runtime.ts'

type DeniedInitiators = NonNullable<RuntimeBrowserSubresources['deniedInitiators']>[number]
type InitiatorCounts = { parser: number; script: number; other: number }

export interface CdpEventSession {
  send(method: string, params?: Record<string, unknown>): Promise<unknown>
  on(event: string, listener: (params: unknown) => void): unknown
}

export function field(value: unknown, key: string): unknown {
  return typeof value === 'object' && value !== null && key in value
    ? (value as Record<string, unknown>)[key]
    : undefined
}

/** The page's host CDP session (`context.newCDPSession(page)`), or `null` when the context exposes none. */
export async function openCdpEventSession(
  context: unknown,
  page: unknown,
): Promise<CdpEventSession | null> {
  const open = field(context, 'newCDPSession')
  if (typeof open !== 'function') return null
  const session: unknown = await open.call(context, page)
  const send = field(session, 'send'),
    on = field(session, 'on')
  if (typeof send !== 'function' || typeof on !== 'function') return null
  return {
    send: (method, params) => send.call(session, method, params),
    on: (event, listener) => on.call(session, event, listener),
  }
}

export class SubresourceInitiatorTally {
  private readonly byOrigin = new Map<string, InitiatorCounts>()
  private attached = false

  /** Count every request the page issues from now on; a failed CDP attach is reported and leaves the split absent. */
  async attach(context: unknown, page: unknown): Promise<void> {
    try {
      const session = await openCdpEventSession(context, page)
      if (session === null) return
      session.on('Network.requestWillBeSent', params => this.observe(params))
      await session.send('Network.enable')
      this.attached = true
    } catch (err) {
      console.warn(
        `subresource initiator tally unavailable: ${err instanceof Error ? err.message : String(err)}`,
      )
    }
  }

  private observe(params: unknown): void {
    const url = field(field(params, 'request'), 'url')
    if (typeof url !== 'string' || !URL.canParse(url)) return
    const parsed = new URL(url)
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return
    const type = field(field(params, 'initiator'), 'type')
    const kind = type === 'parser' || type === 'script' ? type : 'other'
    const counts = this.byOrigin.get(parsed.origin) ?? { parser: 0, script: 0, other: 0 }
    counts[kind] += 1
    this.byOrigin.set(parsed.origin, counts)
  }

  /** `report` plus each refused origin's initiator split; unchanged when no CDP session attached. */
  withDeniedInitiators(report: RuntimeBrowserSubresources): RuntimeBrowserSubresources {
    if (!this.attached) return report
    const deniedInitiators = report.denied.map((d): DeniedInitiators => {
      const counts = this.byOrigin.get(d.origin)
      return {
        origin: d.origin,
        parser: counts?.parser ?? 0,
        script: counts?.script ?? 0,
        other: counts?.other ?? 0,
      }
    })
    return { ...report, deniedInitiators }
  }
}
