/**
 * An explore script's captured live page over a fake Chromium: the REAL grant binder opens the page's capture files
 * (`openLiveCapture`), `drive` pushes its frames and script chunks through the request's own sinks when the page
 * navigates, and closing the page closes the files, rethrowing the first failed write.
 */
import type { BrowserHandle } from '../../src/server/boundary/browser/port.ts'
import type {
  ScopedBrowserRuntime,
  LivePageCapture,
} from '../../src/server/boundary/browser/scoped-browser-grant.ts'
import type {
  LivePageRequest,
  LivePageSession,
} from '../../src/server/boundary/browser/scoped-browser-live-page-types.ts'
import { HOP_LEASE_ONLY } from '../../src/server/boundary/browser/wire-tap.ts'
import type { Grant } from '../../src/server/boundary/transport/broker.ts'
import { CANONICAL_LOGIN } from '../../src/server/broker-session-isolation.ts'
import { PLAIN_LIVE_PAGE, UNUSED_PAGE_MEMBERS } from './live-page-test-fakes.ts'
import { UNGUARDED_REQUESTS } from './unguarded-requests.ts'

type Drive = (req: LivePageRequest, grant: Grant, signal: AbortSignal, url: string) => Promise<void>

/** `BrowserHandle.openLivePage` whose page runs `drive` on every `goto`. */
export function drivenLivePage(drive: Drive): BrowserHandle['openLivePage'] {
  return async (req, grant, signal) => {
    const closed = Promise.withResolvers<void>()
    const page = {
      ...UNUSED_PAGE_MEMBERS,
      goto: async (url: string) => {
        await drive(req, grant, signal, url)
        return null
      },
      close: async () => closed.resolve(),
    }
    return { page, navCustody: {}, closed: closed.promise } as unknown as LivePageSession
  }
}

/** Open a page of `persona`, navigate it to `url` and close it, as an explore script's `newPage` / `goto` / end does. */
export async function visitLivePage(
  runtime: Pick<ScopedBrowserRuntime, 'openLivePage'>,
  persona: string,
  url: string,
  capture: LivePageCapture,
): Promise<void> {
  const page = await runtime.openLivePage(persona, {
    ...PLAIN_LIVE_PAGE,
    capture,
    signal: new AbortController().signal,
    universe: CANONICAL_LOGIN,
    quiesceOf: HOP_LEASE_ONLY,
    requestGuard: UNGUARDED_REQUESTS,
    entry: { kind: 'navigate' },
    jar: { jar: 'lease' },
    dialogNonces: () => [],
  })
  await page.goto(url)
  await page.close()
}
