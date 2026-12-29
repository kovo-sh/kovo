/**
 * The frames of a sign-in's page that run in a process of their own (`layer: boundary`). With one process per site
 * (`launch.ts`), the page's DevTools session tells nothing of what a frame of another site asks for: that frame is a
 * target of its own. Each one is held at its start until its reader listens, so its first request is told as well.
 *
 * The browser-wide `Fetch` session of `sign-in-cdp-gate.ts` needs none of this to judge a request: it pauses what every
 * process sends. This is for a reader that must also know what in the frame asked.
 */
import { CdpChildChannel } from '../browser/cdp-child-channel.ts'
import { reportCustodyFailure } from '../browser/browser-custody-failure.ts'
import type { CdpJson } from '../browser/browser-witness-wire-ledger.ts'
import type { PlaywrightCdpSession } from '../browser/launch.ts'

/** The DevTools session of the page, or of one frame of it. */
export type SignInTarget = Pick<PlaywrightCdpSession, 'send' | 'on'>

/**
 * Runs `listen` on every frame below `parent` that gets a process of its own, before the frame runs. Call it before
 * `parent` goes anywhere; `listen` follows the frames of its own frame.
 */
export async function followFrameTargets(
  parent: SignInTarget,
  listen: (frame: SignInTarget) => Promise<void>,
): Promise<void> {
  const channels = new Map<string, CdpChildChannel>()
  parent.on('Target.receivedMessageFromTarget', ({ sessionId, message }) =>
    channels.get(sessionId)?.receive(message, () => undefined),
  )
  parent.on('Target.detachedFromTarget', ({ sessionId }) => {
    channels.get(sessionId)?.detached('sign_in_frame_gone')
    channels.delete(sessionId)
  })
  parent.on('Target.attachedToTarget', ({ sessionId }) => {
    const channel = new CdpChildChannel(message =>
      parent.send('Target.sendMessageToTarget', { sessionId, message }),
    )
    channels.set(sessionId, channel)
    const frame = targetOf(channel)
    // A frame nobody listens to still runs: what it asks of a listed host is then refused as told by nobody.
    listen(frame)
      .catch(reportUnlessGone(channels, sessionId))
      .then(() => frame.send('Runtime.runIfWaitingForDebugger'))
      .catch(reportUnlessGone(channels, sessionId))
  })
  await parent.send('Target.setAutoAttach', {
    ...{ autoAttach: true, waitForDebuggerOnStart: true, flatten: false },
    filter: [{ type: 'iframe', exclude: false }],
  })
}

/** The channel speaks the protocol Playwright's own session does, without its generated types. */
function targetOf({ send, on }: CdpChildChannel): SignInTarget {
  const target = {
    send,
    on: (event: string, listener: (params: CdpJson) => void): SignInTarget => {
      on(event, listener)
      return target
    },
  } as SignInTarget
  return target
}

/** A frame the page removed meanwhile takes its answers with it. */
const reportUnlessGone =
  (channels: ReadonlyMap<string, unknown>, sessionId: string) =>
  (err: unknown): void => {
    if (channels.has(sessionId)) reportCustodyFailure('frame_listen')(err)
  }
