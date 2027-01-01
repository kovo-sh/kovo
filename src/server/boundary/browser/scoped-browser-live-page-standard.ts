/**
 * Standard Playwright `Page` members every live page answers the same way (`layer: boundary`): title, history, console,
 * page errors and event listeners, shared by the persona page (`scoped-browser-live-page.ts`) and the Mode 2 cross-site
 * page (`cross-site-origin-server.ts`). Text is scrubbed like every other page read. A console message leaves without
 * its `JSHandle` args, and an error as plain text: neither gives a script a way to run code in the page.
 */
import type { PlaywrightLivePage as Page, PlaywrightResponse as Response } from './launch.ts'
import type { LivePageGuards } from './scoped-browser-live-locator.ts'
import type {
  LiveConsoleMessage,
  LiveNavigationOptions,
  LivePageError,
  LivePageEvents,
  ScopedLivePage,
  ScopedLiveResponse,
} from './scoped-browser-live-page-types.ts'
import { assertNever } from '../../../shared/run-status.ts'

type Guards = Pick<LivePageGuards, 'scrub' | 'latch'>
type ConsoleMessage = Awaited<ReturnType<Page['consoleMessages']>>[number]

const consoleMessageOf = (msg: ConsoleMessage, g: Guards): LiveConsoleMessage => {
  const { url, lineNumber, columnNumber } = msg.location()
  const location = Object.freeze({ url: g.scrub(url), lineNumber, columnNumber })
  const [type, text] = [msg.type(), g.scrub(msg.text())]
  return Object.freeze({ type: () => type, text: () => text, location: () => location })
}

const pageErrorOf = (err: Error, g: Guards): LivePageError =>
  Object.freeze({
    name: g.scrub(err.name),
    message: g.scrub(err.message),
    stack: err.stack === undefined ? null : g.scrub(err.stack),
  })

/** What differs between the two live pages: how a navigation is noted and answered, and who hears its dialogs. */
export interface LivePageStandardPorts {
  readonly guards: Guards
  readonly respond: (r: Response | null) => ScopedLiveResponse | null
  /** The script is about to drive a history navigation under `options`, which starts once this settles. */
  readonly onNavigate: (options: LiveNavigationOptions | undefined) => void | Promise<void>
  readonly onDialog: (listener: (dialog: LivePageEvents['dialog']) => unknown) => void
}

export function livePageStandard(
  page: Pick<Page, 'title' | 'goBack' | 'goForward' | 'consoleMessages' | 'pageErrors' | 'on'>,
  { guards: g, respond, onNavigate, onDialog }: LivePageStandardPorts,
): Pick<
  ScopedLivePage,
  'title' | 'goBack' | 'goForward' | 'consoleMessages' | 'pageErrors' | 'on'
> {
  /** Run a script listener outside Playwright's emitter; its failure surfaces on the script's next live call. */
  const deliver = async (run: () => unknown): Promise<void> => {
    try {
      await run()
    } catch (error) {
      g.latch.record(error)
    }
  }
  return {
    title: async () => g.scrub(await g.latch.run(() => page.title())),
    goBack: async options => {
      await onNavigate(options)
      return respond(await g.latch.run(() => page.goBack(options)))
    },
    goForward: async options => {
      await onNavigate(options)
      return respond(await g.latch.run(() => page.goForward(options)))
    },
    consoleMessages: async () =>
      (await g.latch.run(() => page.consoleMessages({ filter: 'all' }))).map(m =>
        consoleMessageOf(m, g),
      ),
    pageErrors: async () =>
      (await g.latch.run(() => page.pageErrors({ filter: 'all' }))).map(e => pageErrorOf(e, g)),
    on: <E extends keyof LivePageEvents>(
      event: E,
      listener: (payload: LivePageEvents[E]) => unknown,
    ): void => {
      const heard = listener as (payload: LivePageEvents[keyof LivePageEvents]) => unknown
      const name: keyof LivePageEvents = event
      switch (name) {
        case 'dialog':
          return onDialog(heard)
        case 'console':
          return void page.on('console', m => void deliver(() => heard(consoleMessageOf(m, g))))
        case 'pageerror':
          return void page.on('pageerror', e => void deliver(() => heard(pageErrorOf(e, g))))
        default:
          return assertNever(name, 'live page event')
      }
    },
  }
}
