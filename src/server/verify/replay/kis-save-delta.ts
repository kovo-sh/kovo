/**
 * What a run's capsules send to its save thread (`kis-save-thread.ts`), each recorded exchange once. A capsule cites the
 * run's whole exchange history, so copying it over for every save would itself block the event loop. The sender keeps an
 * id for every exchange, exchange payload and long text it sent; a later capsule names them by id, and the receiver
 * rebuilds the capsule on the very values it already holds. The codec is the capsule's own (`kis-kernel-record.ts`), so
 * the rebuilt capsule records to the same bytes as the original. Pure, zero I/O.
 */
import {
  inlineOnlyExchange,
  kisKnownRef,
  recordKernelCall,
  replayRecordWith,
  type KisIntern,
} from './kis-kernel-record.ts'

/** Below this many characters a value is sent again: a reference would save next to nothing. Never a bound on what is sent. */
const KIS_DELTA_INLINE_MAX_BYTES = 512

/** One value new to the receiver; its id is the count of values sent before it. */
export type KisDeltaValue =
  | { readonly kind: 'text'; readonly text: string }
  | { readonly kind: 'record'; readonly json: string }

export interface KisDelta {
  /** In id order: a value names only earlier ones. */
  readonly fresh: readonly KisDeltaValue[]
  readonly root: string
}

const isExchange = (v: object): boolean =>
  typeof (v as { exchangeId?: unknown }).exchangeId === 'string'

/** The sender's half. Per run: it holds what it sent for as long as its receiver does. */
export class KisDeltaEncoder {
  /** Payloads by identity: the host never changes one after it is recorded (`KisTextWork.credentials`). */
  readonly #payloads = new WeakMap<object, number>()
  readonly #texts = new Map<string, number>()
  readonly #records = new Map<string, number>()
  #sent = 0
  /** Survives a capsule that failed to encode, so the next message still carries every id given out. */
  #unsent: KisDeltaValue[] = []
  /** 0 outside an exchange, 1 in one, 2 or more inside one of its payloads. */
  #depth = 0

  /** Give the ids of `value` out ahead of the capsule that names it; the next {@link encode} carries them. */
  learn(value: unknown): void {
    recordKernelCall(value, this.#intern)
  }

  encode(value: unknown): KisDelta {
    const root = JSON.stringify(recordKernelCall(value, this.#intern))
    const fresh = this.#unsent
    this.#unsent = []
    return { fresh, root }
  }

  #idOf(ids: Map<string, number>, key: string, value: KisDeltaValue): number {
    const known = ids.get(key)
    if (known !== undefined) return known
    const id = this.#sent++
    ids.set(key, id)
    this.#unsent.push(value)
    return id
  }

  readonly #intern: KisIntern = (value, encode) => {
    if (typeof value === 'string')
      return value.length < KIS_DELTA_INLINE_MAX_BYTES
        ? value
        : kisKnownRef(this.#idOf(this.#texts, value, { kind: 'text', text: value }))
    const sent = this.#payloads.get(value)
    if (sent !== undefined) return kisKnownRef(sent)
    const depth = this.#depth
    if (depth > 1 || (depth === 0 && !isExchange(value))) return encode()
    this.#depth = depth + 1
    let record: unknown
    try {
      record = encode()
    } finally {
      this.#depth = depth
    }
    if (typeof record !== 'object') return record
    const json = JSON.stringify(record)
    if (depth === 1 && json.length < KIS_DELTA_INLINE_MAX_BYTES) return record
    const id = this.#idOf(this.#records, json, { kind: 'record', json })
    // A capture projects the exchange anew each time, so only what it hangs on that projection is known by identity.
    if (depth === 1) this.#payloads.set(value, id)
    return kisKnownRef(id)
  }
}

/** The receiver's half: every value it was ever sent, by id. */
export class KisDeltaDecoder {
  readonly #known: unknown[] = []

  decode({ fresh, root }: KisDelta): unknown {
    for (const value of fresh)
      this.#known.push(value.kind === 'text' ? value.text : this.#replay(value.json))
    return this.#replay(root)
  }

  #replay(json: string): unknown {
    return replayRecordWith(JSON.parse(json), inlineOnlyExchange, id => {
      if (typeof id !== 'number' || !(id in this.#known))
        throw new TypeError('kis: save delta names a value that was never sent')
      return this.#known[id]
    })
  }
}
