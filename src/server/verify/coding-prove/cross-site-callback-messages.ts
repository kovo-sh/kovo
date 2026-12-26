/**
 * The witnessed `postMessage` callbacks of a round's cross-site pages (`layer: verify`): which messages can be an SSO
 * callback, and which of those the relying party sent but the host could not read. An unread one is never evidence; it
 * is named in the round's refusal, so an over-ceiling callback does not read as no callback at all.
 */
import type { CrossSiteOriginPageSession } from '../../boundary/browser/cross-site-browser-session.ts'
import type { CrossSitePostMessage } from '../../boundary/browser/cross-site-cdp-witness.ts'
import { assertNever } from '../../run-status.ts'

interface CallbackPage {
  readonly origin: string
  readonly session: CrossSiteOriginPageSession
}

export interface CrossSiteCallbackMessage {
  readonly msg: CrossSitePostMessage
  /** Origin of the reporting frame's own URL. */
  readonly receiverOrigin: string
}

/** Every message a frame of `page`'s context received from another origin. */
export function callbackMessagesOf(page: CallbackPage): readonly CrossSiteCallbackMessage[] {
  return page.session.witnesses().flatMap(witnessed => {
    // An unwitnessed popup shows no message, and a `partial` log is read too: each message is a positive fact, so a lost
    // one can only lose a finding.
    if (witnessed.kind !== 'witnessed') return []
    return witnessed.witness.messageLog().messages.flatMap(msg => {
      // Both witness targets carry Chromium's own `isTrusted`: the root page and every instrumented cross-site OOPIF
      // (an app posting a token into an embedded cross-site frame).
      if (msg.target !== 'page' && msg.target !== 'oopif') return []
      const receiverOrigin = URL.parse(msg.frameUrl)?.origin ?? page.origin
      // A popup may be the relying party's own window, whose embedded partner frames get its tokens by design: only the
      // cross-site origin itself counts as a receiver there.
      if (witnessed.target === 'popup' && receiverOrigin !== page.origin) return []
      // Reject self-origin postMessage (a cross-site page messaging itself is never a cross-site callback).
      return msg.origin === receiverOrigin ? [] : [{ msg, receiverOrigin }]
    })
  })
}

/** Why the host has no text of a message (`null`: it has, or nothing was posted). */
function unreadWhy({ data }: CrossSitePostMessage): string | null {
  switch (data.kind) {
    case 'text':
    case 'empty':
      return null
    case 'over_ceiling':
      return `over_ceiling, ${data.chars} chars`
    case 'unserializable':
      return `unserializable ${data.dataType}`
    default:
      return assertNever(data, 'PostMessageData')
  }
}

/** One line per trusted message the relying party posted cross-site whose payload the host could not read. */
export function unreadCallbacksOf(
  pages: readonly (CallbackPage & { readonly targetOrigin: string })[],
): readonly string[] {
  return pages.flatMap(page =>
    callbackMessagesOf(page).flatMap(({ msg, receiverOrigin }) => {
      const why = unreadWhy(msg)
      if (why === null || !msg.isTrusted || msg.origin !== page.targetOrigin) return []
      return [`${msg.origin} -> ${receiverOrigin} (${why})`]
    }),
  )
}
