/**
 * Popups of one browser context, attached when Chromium creates them (`layer: boundary`).
 *
 * Playwright reports a popup only after its first document committed, too late for a binding or a recorder that must
 * precede that document's scripts. A browser-level CDP session reports the target at creation
 * (`Target.setDiscoverTargets`); the host attaches its own session at once and sends its whole instrumentation without
 * waiting for answers, so Chromium's browser process holds it before the popup's first request is served.
 *
 * It never pauses the target. A second `waitForDebuggerOnStart` client cannot hold a popup (Playwright's own resume ends
 * the wait of an `opener` popup) and strands a `noopener` one (its load never starts, even once the client detaches). A
 * Mode 1 lease holds the popup's first request on {@link PopupTargetWatch.instrumented} instead. Mode 2 intercepts
 * nothing: a popup whose document outran the instrumentation has no sealed load, so nothing is ever confirmed from it.
 */
import { CdpChildChannel } from './cdp-child-channel.ts'
import { custodyErrorDetail, reportCustodyFailure } from './browser-custody-failure.ts'
import { disposeBounded } from './browser-resource-custody.ts'
import { cdpObj, cdpStr } from './browser-witness-wire-ledger.ts'
import { hostCdpSessionOf, type HostCdpSession } from './browser-witness-cdp.ts'

/** Whether the host's session reached a popup at its creation. */
export type PopupAttachState =
  | {
      readonly kind: 'attached_at_creation'
      readonly targetId: string
      readonly session: HostCdpSession
    }
  | { readonly kind: 'attach_failed'; readonly targetId: string; readonly detail: string }

export interface PopupTargetWatch {
  /** Chromium holds the instrumentation of every popup created so far (never waits for a popup's own renderer). */
  instrumented(): Promise<void>
  /** Settles with `page`'s own popup once its `onPopup` ran; `null` for a page this watch never saw created. */
  popupOf(page: object): Promise<PopupAttachState | null>
  /** Stop watching. Never rejects, and settles within the teardown step ceiling even when Chromium answers nothing. */
  close(): Promise<void>
}

interface BrowserSession extends HostCdpSession {
  detach(): Promise<void>
}

async function browserSessionOf(context: unknown): Promise<BrowserSession | null> {
  const { browser: browserOf } = cdpObj(context)
  const browser: unknown =
    typeof browserOf === 'function' ? Reflect.apply(browserOf, context, []) : null
  const { newBrowserCDPSession } = cdpObj(browser)
  if (typeof newBrowserCDPSession !== 'function') return null
  return (await Reflect.apply(newBrowserCDPSession, browser, [])) as BrowserSession
}

/** The CDP target id of an open page (Chromium's id of its main frame). */
export async function pageTargetIdOf(context: unknown, page: object): Promise<string> {
  const session = await hostCdpSessionOf(context, page)
  const info = cdpObj(cdpObj(await session?.send('Target.getTargetInfo')).targetInfo)
  const id = cdpStr(info.targetId)
  if (id === null) throw new Error('page_target_id_unreadable')
  return id
}

/**
 * Watch `context` (its root page already open) for popups. `onPopup` runs once per popup and must send its commands
 * synchronously; what it returns is awaited by {@link PopupTargetWatch.popupOf} alone. `null`: no browser-level CDP
 * session (a structural fake), so no popup of the context is ever instrumented.
 */
export async function watchPopupTargets(
  context: unknown,
  rootPage: object,
  onPopup: (popup: PopupAttachState) => Promise<unknown>,
): Promise<PopupTargetWatch | null> {
  const browser = await browserSessionOf(context)
  if (browser === null) return null
  const rootSession = await hostCdpSessionOf(context, rootPage)
  const rootInfo = cdpObj(cdpObj(await rootSession?.send('Target.getTargetInfo')).targetInfo)
  const contextId = cdpStr(rootInfo.browserContextId)
  const channels = new Map<string, CdpChildChannel>()
  const popups = new Map<
    string,
    { readonly instrumented: Promise<void>; readonly ready: Promise<PopupAttachState> }
  >()

  browser.on('Target.receivedMessageFromTarget', raw => {
    const { sessionId, message } = cdpObj(raw)
    channels.get(cdpStr(sessionId) ?? '')?.receive(message, () => undefined)
  })
  browser.on('Target.detachedFromTarget', raw => {
    const sessionId = cdpStr(cdpObj(raw).sessionId) ?? ''
    channels.get(sessionId)?.detached('popup_target_detached')
    channels.delete(sessionId)
  })

  const attach = async (targetId: string): Promise<CdpChildChannel> => {
    const answer = await browser.send('Target.attachToTarget', { targetId, flatten: false })
    const sessionId = cdpStr(cdpObj(answer).sessionId)
    if (sessionId === null) throw new Error('popup_target_attach_unanswered')
    const channel = new CdpChildChannel(message =>
      browser.send('Target.sendMessageToTarget', { sessionId, message }),
    )
    channels.set(sessionId, channel)
    return channel
  }
  const created = (targetId: string): void => {
    let handled: Promise<unknown> = Promise.resolve()
    const attached = attach(targetId).then(
      channel => {
        const session: HostCdpSession = { send: channel.send, on: channel.on }
        const state = { kind: 'attached_at_creation', targetId, session } as const
        handled = onPopup(state)
        return { state, taken: channel.taken() }
      },
      (err: unknown) => {
        const state = { kind: 'attach_failed', targetId, detail: custodyErrorDetail(err) } as const
        handled = onPopup(state)
        return { state, taken: Promise.resolve() }
      },
    )
    const instrumented = attached.then(({ taken }) => taken)
    const ready = attached.then(async ({ state }) => {
      await handled
      return state
    })
    ready.catch(reportCustodyFailure('popup_instrument'))
    popups.set(targetId, { instrumented, ready })
  }

  // Discovery first reports every target that already exists, before its own answer: none of them is a popup.
  const existing = new Set<string>()
  let discovering = true
  browser.on('Target.targetCreated', raw => {
    const info = cdpObj(cdpObj(raw).targetInfo)
    const targetId = cdpStr(info.targetId)
    if (targetId === null || info.type !== 'page' || info.browserContextId !== contextId) return
    if (discovering) existing.add(targetId)
    else if (!existing.has(targetId) && !popups.has(targetId)) created(targetId)
  })
  await browser.send('Target.setDiscoverTargets', {
    discover: true,
    filter: [{ type: 'page', exclude: false }],
  })
  discovering = false

  return {
    instrumented: async () => {
      await Promise.all([...popups.values()].map(p => p.instrumented))
    },
    popupOf: async page => {
      const targetId = await pageTargetIdOf(context, page)
      return (await popups.get(targetId)?.ready) ?? null
    },
    // Bounded here, for every owner: each has a context or a proxy left to close after it.
    close: async () => {
      await disposeBounded('popup watch', () =>
        browser.detach().catch(reportCustodyFailure('popup_watch_close')),
      )
    },
  }
}
