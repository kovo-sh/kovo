/**
 * The most input tokens a model call can have. A request is never more tokens than bytes. Once a provider counted an earlier
 * request that a new one repeats from its first byte, the new one is at most that count, plus one token for each byte
 * that came after, plus what the count may have left out.
 *
 * Left out, because upstreams of one model count the same history differently: some drop what the model had written before,
 * and a router may change the upstream inside a conversation. That is never more than the replies were billed as output.
 * Checked on 160,840 pairs of successive calls in recorded runs: the count and the new bytes alone were too low 239 times,
 * when the provider changed; with the earlier replies never, and the closest pair had 232 tokens to spare.
 */
import { createHash } from 'node:crypto'
import type { CountedInput } from '../../core/ports/llm-spend.ts'
import { resolveCacheStrategy } from '../../provider-runtime-policy.ts'
import type { ProviderConfig } from './provider-core-options.ts'

interface RequestItem {
  /** Names all the request says from its first byte to the end of this item. */
  readonly key: string
  readonly bytes: number
  /** The model wrote it: prose, reasoning or a tool call. */
  readonly isReply: boolean
}

/** A request, cut where a longer one that repeats it goes on. */
export interface RequestParts {
  readonly bytes: number
  /** What the wire format may add to `items`: 0 for a body as it is sent. */
  readonly framingBytes: number
  /** Empty when no earlier count can apply to it. */
  readonly items: readonly RequestItem[]
}

/** An explicit cache mark moves to the newest item, so the items before it do not keep their bytes. */
function keepsItsBytes(settings: ProviderConfig): boolean {
  const strategy = resolveCacheStrategy(settings)
  return strategy === 'implicit_prefix' || strategy === 'disabled'
}

/** `role` is absent on the reasoning, call and result items of the Responses format. */
function isReply({ role, type }: { readonly role?: unknown; readonly type?: unknown }): boolean {
  return role === undefined ? type !== 'function_call_output' : role === 'assistant'
}

function itemsOf(head: unknown, items: readonly object[]): readonly RequestItem[] {
  const said = createHash('sha256').update(JSON.stringify(head))
  return items.map(item => {
    const json = JSON.stringify(item)
    said.update('\n').update(json)
    const key = said.copy().digest('base64')
    return { key, bytes: Buffer.byteLength(json, 'utf8') + 1, isReply: isReply(item) }
  })
}

/** The conversation before its body exists; `framingBytes` is set aside for what the wire format adds. */
export function transcriptPartsOf(
  settings: ProviderConfig,
  { messages }: { readonly messages: readonly object[] },
  framingBytes: number,
): RequestParts {
  // The replay stamps every message anew, and no provider is sent the stamp.
  const items = itemsOf(
    ['transcript', settings.model],
    messages.map(message => ({ ...message, timestamp: undefined })),
  )
  const bytes = framingBytes + items.reduce((n, item) => n + item.bytes, 0)
  return { bytes, framingBytes, items: keepsItsBytes(settings) ? items : [] }
}

/** A body as it is sent. Everything but its items must be the same; the output ceiling, the routing and the cache key are no input. */
export function wirePartsOf(
  settings: ProviderConfig,
  payload: Readonly<Record<string, unknown>>,
  bytes: number,
): RequestParts {
  const {
    input: responsesItems,
    messages = responsesItems,
    max_output_tokens: _responses,
    max_completion_tokens: _chat,
    max_tokens: _messages,
    provider: _routing,
    prompt_cache_key: _cacheKey,
    ...head
  } = payload
  const canRepeat = Array.isArray(messages) && keepsItsBytes(settings)
  return { bytes, framingBytes: 0, items: canRepeat ? itemsOf(['wire', head], messages) : [] }
}

/** The longest counted request `items` starts with, and what comes after it. */
function repeatedBy(items: readonly RequestItem[], counted: ReadonlyMap<string, CountedInput>) {
  for (let i = items.length - 1; i >= 0; i -= 1) {
    const count = counted.get(items[i]!.key)
    if (count !== undefined) return { count, after: items.slice(i + 1) }
  }
  return null
}

const bytesOf = (items: readonly RequestItem[]): number => items.reduce((n, i) => n + i.bytes, 0)

export function mostInputTokens(
  { bytes, framingBytes, items }: RequestParts,
  counted: ReadonlyMap<string, CountedInput>,
): number {
  const repeated = repeatedBy(items, counted)
  if (repeated === null) return bytes
  const { count, after } = repeated
  return count.inputTokens + count.leftOutTokens + bytesOf(after) + framingBytes
}

/** The most tokens of replies in `items` that a provider may not have counted. */
function leftOutOf(
  items: readonly RequestItem[],
  counted: ReadonlyMap<string, CountedInput>,
): number {
  const repeated = repeatedBy(items, counted)
  const added = repeated?.after ?? items
  const replyBytes = bytesOf(added.filter(item => item.isReply))
  if (repeated === null) return replyBytes
  const replies = added.filter((item, i) => item.isReply && added[i - 1]?.isReply !== true).length
  const { leftOutTokens, outputTokens } = repeated.count
  // One reply since then is the answer to the counted request, whose length the provider gave.
  return leftOutTokens + (replies > 1 ? replyBytes : Math.min(replyBytes, outputTokens))
}

/** The input of one call: what it is set aside at, and what its provider's count says of the calls that repeat it. */
export class CallInput {
  private readonly counted: Map<string, CountedInput>
  private readonly asked: RequestParts
  private sent: RequestParts | null = null

  constructor(counted: Map<string, CountedInput>, asked: RequestParts) {
    this.counted = counted
    this.asked = asked
  }

  /** Before the body exists. */
  mostAsked(): number {
    return mostInputTokens(this.asked, this.counted)
  }

  /** Of the body about to be sent. */
  mostSent(sent: RequestParts): number {
    this.sent = sent
    return mostInputTokens(sent, this.counted)
  }

  /** The provider's own final count of the request sent. */
  countedAs(usage: { readonly inputTokens: number; readonly outputTokens: number }): void {
    if (usage.inputTokens <= 0) return
    for (const { items } of [this.asked, ...(this.sent === null ? [] : [this.sent])]) {
      const last = items.at(-1)
      if (last === undefined) continue
      const leftOutTokens = leftOutOf(items, this.counted)
      const same = this.counted.get(last.key) // the same request sent twice: the higher count of each
      this.counted.set(last.key, {
        inputTokens: Math.max(usage.inputTokens, same?.inputTokens ?? 0),
        outputTokens: Math.max(usage.outputTokens, same?.outputTokens ?? 0),
        leftOutTokens: Math.max(leftOutTokens, same?.leftOutTokens ?? 0),
      })
    }
  }
}
