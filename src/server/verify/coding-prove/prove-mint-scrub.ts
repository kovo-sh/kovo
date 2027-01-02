/**
 * How the host hides a round's minted secrets in text (`layer: verify`, pure). A secret becomes its handle, which a send
 * turns back. The expected answer of an arithmetic challenge becomes a mark nothing turns back, so a request that lost
 * one says so ({@link KeptPageRequest}) and is never sent again.
 */
import type { ExchangeHeaderPlane } from './prove-header-planes.ts'
import { wireSwapMint } from './prove-handle-subst.ts'
import type { KeptRequestText } from './prove-host-hop.ts'
import type { RoundState } from './prove-round-state.ts'

type RoundMints = Pick<RoundState, 'mints' | 'mathChallenges'>

interface ScrubbedText {
  readonly text: string
  /** An expected answer stood in the text: the original cannot be had back from `text`. */
  readonly hidAnswer: boolean
}

/** `body` without any minted secret or expected answer. */
export function scrubMints(body: string, state: RoundMints): ScrubbedText {
  let text = body
  let hidAnswer = false
  for (const entry of state.mints.values()) {
    if (entry.plaintext.length >= 4) text = wireSwapMint(text, entry.plaintext, entry.handle)
  }
  for (const mc of state.mathChallenges) {
    if (mc.expected.length >= 4 && text.includes(mc.expected)) {
      text = text.split(mc.expected).join(`[MINT_RESULT:${mc.id}]`)
      hidAnswer = true
    }
    if (text.includes(mc.expr)) text = text.split(mc.expr).join(mc.exprHandle)
  }
  return { text, hidAnswer }
}

interface PageRequestText {
  readonly url: string
  readonly headers: ExchangeHeaderPlane<'raw_caller'>
  readonly body: string | undefined
}

/** What the round keeps of a page's request, and whether that can be sent again. */
export interface KeptPageRequest extends PageRequestText {
  readonly keptText: Exclude<KeptRequestText, 'credentials_masked'>
}

/** The request a page sent, as the round keeps it. */
export function keptPageRequestOf(sent: PageRequestText, state: RoundMints): KeptPageRequest {
  let hidAnswer = false
  const keep = (text: string): string => {
    const kept = scrubMints(text, state)
    hidAnswer ||= kept.hidAnswer
    return kept.text
  }
  const url = keep(sent.url)
  const headers = Object.fromEntries(Object.entries(sent.headers).map(([k, v]) => [k, keep(v)]))
  const body = sent.body === undefined ? undefined : keep(sent.body)
  return { url, headers, body, keptText: hidAnswer ? 'answer_masked' : 'can_be_sent' }
}
