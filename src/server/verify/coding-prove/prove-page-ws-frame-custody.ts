/**
 * Custody of a live page's socket frames once the page holds a sink nonce (`layer: verify`). A text frame the host can
 * name the sender of is committed to the round ledger as a `WS` exchange with its exact message, so it is no longer an
 * unknown: it is a breach only when it may carry the nonce. Every other frame stays one, whatever it held.
 *
 * - **Never a planting write.** The app may still refuse a frame in-band and the page's conversation is still open, so the
 *   exchange is committed unsettled: it owns no canary and no verdict cites it. A nonce a recorded frame carried is a second
 *   way it reached the app, which leaves the cited write unproven (`recorded_frame_carried_nonce`).
 * - **A nonce in pieces.** An editor may send what was typed a few characters at a time, so no single frame shows it. The
 *   page's recorded frames are read as one text: once they spell a nonce in order, with anything in between, they count as
 *   carrying it ({@link SpelledNonces}).
 */
import { isErr } from '../../core/fx/result.ts'
import { REQUEST_BODY_MAX_BYTES } from '../../core/budgets/request-body-budget.ts'
import { asRawCallerHeaders } from '../../core/http/header-planes.ts'
import { WS_EXCHANGE_METHOD } from '../../core/http/request-method.ts'
import { sinkNoncePlaneMayCarry } from '../../core/http/sink-nonce-plane.ts'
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

/** What the host holds of one client frame of a page socket. */
export type PageWsFrameCustody =
  | { readonly kind: 'recorded_exchange'; readonly exchangeId: FactExchangeId }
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

/** How far the page's recorded frames, read in order as one text, spell each nonce. */
class SpelledNonces {
  readonly #reached = new Map<string, number>()

  /** Read `text` after every frame before it: whether they now spell `nonce`, other characters in between allowed. */
  spells(nonce: string, text: string): boolean {
    let at = this.#reached.get(nonce) ?? 0
    for (let i = 0; i < text.length && at < nonce.length; i += 1) if (text[i] === nonce[at]) at += 1
    this.#reached.set(nonce, at)
    return at === nonce.length
  }
}

/** Commit one text frame of `persona`'s page as the round exchange it is. */
function commitPageFrame(
  core: ProveHostCore,
  state: RoundState,
  page: HopDial,
  { persona, url, text }: { readonly persona: string; readonly url: URL; readonly text: string },
): PageWsFrameCustody {
  const fingerprint = exchangeCredentialFingerprintOf(core, persona, {
    kind: 'ws',
    attested: undefined,
  })
  if (isErr(fingerprint)) return { kind: 'unrecorded_breach', reason: 'unattributed' }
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
  return { kind: 'recorded_exchange', exchangeId: recorded.exchangeId }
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
      return commitPageFrame(core, state, page, { persona: sender.persona, url, text: body.text })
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
  const spelled = new SpelledNonces()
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
        const text = frame.body.kind === 'text' ? frame.body.wireText : ''
        const carried = exposed.filter(({ nonce }) => {
          const inPieces = spelled.spells(nonce, text)
          return inPieces || sinkNoncePlaneMayCarry(text, nonce)
        })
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
