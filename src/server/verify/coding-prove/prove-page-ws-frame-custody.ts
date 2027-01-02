/**
 * Custody of a live page's socket frames once the page holds a sink nonce (`layer: verify`). A text frame the host can
 * name the sender of is committed to the round ledger as a `WS` exchange with its exact message, so it is no longer an
 * unknown: it is a breach unless it is too short to carry the nonce. Every other frame stays one, whatever it held.
 *
 * - **Never a planting write.** The app may still refuse a frame in-band and the page's conversation is still open, so the
 *   exchange is committed unsettled: it owns no canary and no verdict cites it. A nonce a recorded frame carried is a second
 *   way it reached the app, which leaves the cited write unproven (`recorded_frame_carried_nonce`).
 * - **Too short, never "not found".** An app may encode, compress or chunk what was typed in any way, so a search that finds
 *   no nonce proves nothing. A nonce is random, so no encoding of it is shorter than its random bytes: only while all the
 *   page sent since the nonce's first character was typed is shorter than that do its frames clear
 *   ({@link SentSinceHandOver}).
 */
import { isErr } from '../../core/fx/result.ts'
import { REQUEST_BODY_MAX_BYTES } from '../../core/budgets/request-body-budget.ts'
import { asRawCallerHeaders } from '../../core/http/header-planes.ts'
import { WS_EXCHANGE_METHOD } from '../../core/http/request-method.ts'
import {
  type SentMessages,
  sentAfter,
  sentMessage,
  toldBytes,
} from '../../boundary/browser/page-sent-messages.ts'
import type { LiveExposedSocketFrame } from '../../boundary/browser/scoped-browser-live-page-types.ts'
import type { RawFactExchangeInput } from '../../kernel/fact-graph/types.ts'
import { encodeWsFramesJson } from '../../protocol/operation-ir.ts'
import { assertNever } from '../../run-status.ts'
import { recordForkScope, type HopDial } from './prove-fork-universe.ts'
import { UNREAD_FORK_SESSION } from './prove-fork-round-ledger.ts'
import type { NonceBreach, NonceBreachSender } from './prove-handle-subst.ts'
import {
  exchangeCredentialFingerprintOf,
  personaInfoOf,
  type ProveHostCore,
} from './prove-host-core.ts'
import { recordedTargetOf } from './prove-host-dispatch.ts'
import { nextHostTick } from './prove-host-order.ts'
import { scrubMints } from './prove-mint-scrub.ts'
import { commitRoundExchange } from './prove-round-exchange-ledger.ts'
import { hostMintedExchangeId, type RoundState } from './prove-round-state.ts'
import { extractHandles } from './prove-sandbox-api.ts'

type FactExchangeId = RawFactExchangeInput['exchangeId']

/** A text frame's whole message. */
type TextMessage = Extract<LiveExposedSocketFrame['body'], { kind: 'text' }>

/** What the host holds of one client frame of a page socket. */
export type PageWsFrameCustody =
  | {
      readonly kind: 'recorded_exchange'
      readonly exchangeId: FactExchangeId
      readonly message: TextMessage
    }
  | {
      readonly kind: 'unrecorded_breach'
      /**
       * `binary_or_compressed`: bytes the host does not read; `truncated`: past the recordable size, so never kept as a
       * prefix; `unattributed`: no answered hop says whose page it is, or the socket or the commit is unknown to the host.
       */
      readonly reason: 'binary_or_compressed' | 'truncated' | 'unattributed'
    }

/** Counter prefix: one exposed page frame by its custody (`.recorded_exchange`, `.unrecorded_breach.<reason>`). */
const PAGE_WS_FRAME = 'coding_prove.live_round.page_ws_frame'

/** The random bytes of a sink nonce: Base64URL text, six bits a character. */
const nonceByteLength = (nonce: string): number => Math.floor((nonce.length * 6) / 8)

/** How much one page's frames can have told the app since the script began to type a nonce into it. */
class SentSinceHandOver {
  readonly #sent = new Map<string, SentMessages>()

  /** Count `message` in, after what the page sent `whileTyped`: whether the frames so far have room for `nonce`. */
  mayHold(nonce: string, message: SentMessages, whileTyped: SentMessages | undefined): boolean {
    const sent = sentAfter(this.#sent.get(nonce) ?? whileTyped, message)
    this.#sent.set(nonce, sent)
    return toldBytes(sent) >= nonceByteLength(nonce)
  }
}

/** Commit one text frame of `persona`'s page as the round exchange it is. */
function commitPageFrame(
  core: ProveHostCore,
  state: RoundState,
  page: HopDial,
  {
    persona,
    url,
    message,
  }: { readonly persona: string; readonly url: URL; readonly message: TextMessage },
): PageWsFrameCustody {
  const fingerprint = exchangeCredentialFingerprintOf(core, persona, {
    kind: 'ws',
    attested: undefined,
  })
  if (isErr(fingerprint)) return { kind: 'unrecorded_breach', reason: 'unattributed' }
  const { text } = message
  const kept = scrubMints(text, state).text
  const usedHandles = new Set(extractHandles(kept, state.mints))
  const { tenant, role } = personaInfoOf(core, persona)
  const exchangeId = hostMintedExchangeId(core.runId, state, `pws${state.seq + 1}`)
  const sentOrder = nextHostTick(state)
  const recorded = commitRoundExchange(core, state, {
    ...{ channel: 'ws', exchangeId, persona, usedHandles, roleTag: null },
    acceptance: { kind: 'ws_unsettled', end: { kind: 'page_socket_open' } },
    ...{ sentOrder, doneOrder: nextHostTick(state) },
    build: stamp => ({
      ...stamp,
      ...recordedTargetOf(url),
      method: WS_EXCHANGE_METHOD,
      rawRequestUrl: url.href,
      rawRequestHeaders: asRawCallerHeaders({}),
      rawRequestBody: kept,
      requestHeaders: {},
      requestBody: text,
      requestJson: encodeWsFramesJson([text]),
      // A page sends only on a socket whose upgrade was accepted (RFC 6455 section 4.2.2).
      status: 101,
      responseHeaders: {},
      responseBody: '',
      responseJson: undefined,
      actorPersona: persona,
      actorTenant: tenant,
      actorRole: role,
      credentialFingerprint: fingerprint.value,
      usedHandles: [...usedHandles],
    }),
  })
  recordForkScope(state, recorded.exchangeId, { dial: page }, UNREAD_FORK_SESSION)
  return { kind: 'recorded_exchange', exchangeId: recorded.exchangeId, message }
}

/** Record `frame`, sent by `sender`'s page, or say why the host cannot. */
function pageWsFrameCustodyOf(
  core: ProveHostCore,
  state: RoundState,
  page: HopDial,
  sender: NonceBreachSender,
  { url, body }: LiveExposedSocketFrame,
): PageWsFrameCustody {
  const breach = (reason: Extract<PageWsFrameCustody, { kind: 'unrecorded_breach' }>['reason']) =>
    ({ kind: 'unrecorded_breach', reason }) as const
  switch (body.kind) {
    case 'binary':
      return breach('binary_or_compressed')
    case 'text':
      if (body.byteLength > REQUEST_BODY_MAX_BYTES) return breach('truncated')
      if (sender.kind === 'unattributed' || url === null) return breach('unattributed')
      return commitPageFrame(core, state, page, { persona: sender.persona, url, message: body })
    default:
      return assertNever(body, 'LiveExposedSocketFrame body')
  }
}

/** The socket frames of one round-bound page: each is recorded or a breach, and `note` puts a breach on the nonce ledger. */
export function pageWsFrameRecorder(
  core: ProveHostCore,
  state: RoundState,
  page: HopDial,
  note: (handles: readonly string[], breach: Omit<NonceBreach, 'handle'>) => void,
): (frame: LiveExposedSocketFrame, sender: NonceBreachSender) => void {
  const sent = new SentSinceHandOver()
  return (frame, sender) => {
    const sentAtMs = Date.now()
    const exposed = state.browserExecNonces.filter(m => frame.nonces.includes(m.nonce))
    const unrecorded = (): void =>
      note(
        exposed.map(m => m.handle),
        { sender, sentAtMs, reason: 'unrecorded_nonce_release' },
      )
    let custody: PageWsFrameCustody
    try {
      custody = pageWsFrameCustodyOf(core, state, page, sender, frame)
    } catch (err) {
      // The relay forwards the frame whatever its tap does, so the breach lands before the failure is reported.
      unrecorded()
      throw err
    }
    switch (custody.kind) {
      case 'recorded_exchange': {
        core.onCounter?.(`${PAGE_WS_FRAME}.recorded_exchange`)
        const { wireText, byteLength } = custody.message
        const message = sentMessage(wireText, byteLength)
        const carried = exposed.filter(({ nonce }) =>
          sent.mayHold(nonce, message, frame.sentWhileTyped.get(nonce)),
        )
        note(
          carried.map(m => m.handle),
          { sender, sentAtMs, reason: 'recorded_frame_carried_nonce' },
        )
        return
      }
      case 'unrecorded_breach':
        core.onCounter?.(`${PAGE_WS_FRAME}.unrecorded_breach.${custody.reason}`)
        return unrecorded()
      default:
        return assertNever(custody, 'PageWsFrameCustody')
    }
  }
}
