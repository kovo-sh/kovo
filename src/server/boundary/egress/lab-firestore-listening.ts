/**
 * What is said in a channel of the lab's Firestore: by the page, whose every message is read before it leaves, and by the server, whose
 * word alone says when a target of the channel `Listen` is complete. The channel `Write`: `lab-firestore-changes.ts`. The channels of a
 * browser, and what may pass: `lab-firestore-service.ts`.
 *
 * Google's browser library writes both sides as WebChannel, version 8 (`packages/cli/assets/lab-firestore/frames.mjs`): numbered
 * messages, those of the page in the fields `req<i>___data__` of a form, those of the server in pieces of `<length>\n<JSON>`.
 */
import { jsonObject, type JsonObject } from './lab-firebase-service.ts'

/** One message of the page, whole. `number`: null for one that the form does not count: nobody takes it, and it leaves all the same. */
export interface PageMessage {
  readonly number: number | null
  readonly said: JsonObject
}

/** What a message in the channel `Listen` asks. `adds`, `letsGo`: the page's number of the target it asks for, or wants no longer. */
export interface ListenMessage {
  readonly number: number
  readonly adds: number | null
  readonly letsGo: number | null
}

/** `form`: the same form, with every message written anew from what was read. */
export type PageWords =
  | {
      readonly kind: 'said'
      readonly messages: readonly PageMessage[]
      readonly form: URLSearchParams
    }
  | { readonly kind: 'no_object' }
  /** `field`: a field of the form that belongs to a message and is not the message. */
  | { readonly kind: 'more'; readonly field: string }

// @syntactic-regex: wire-grammar `google.firestore.v1.ListenRequest` — all its fields, as the library writes them
const MESSAGE_FIELDS: ReadonlySet<string> = new Set([
  'database',
  'addTarget',
  'removeTarget',
  'labels',
])
// @syntactic-regex: wire-grammar `readPageWords` — WebChannel version 8: a field of a form that belongs to message <i>
const FIELD_OF_MESSAGE = /^req(\d+)_(.*)$/s
const DATA = '__data__'

const numberIn = (value: unknown): number | null =>
  typeof value === 'number' || typeof value === 'string' ? Number(value) : null

/** The messages in the form of a request, each read whole, also one that the form does not count. */
export function readPageWords(form: URLSearchParams): PageWords {
  const [first, count] = ['ofs', 'count'].map(name => Number(form.get(name) ?? Number.NaN))
  const messages: PageMessage[] = []
  const written = new URLSearchParams()
  for (const [name, text] of form) {
    const [, place, part] = FIELD_OF_MESSAGE.exec(name) ?? []
    if (place === undefined || part === undefined) {
      written.append(name, text)
      continue
    }
    if (part !== DATA) return { kind: 'more', field: part }
    const said = jsonObject(text)
    if (said === null) return { kind: 'no_object' }
    written.append(name, JSON.stringify(said))
    const isCounted = first !== undefined && count !== undefined && Number(place) < count
    messages.push({ number: isCounted ? first + Number(place) : null, said })
  }
  return { kind: 'said', messages, form: written }
}

/** The field of a message that a `ListenRequest` does not have; null when there is none. */
export const unknownToListen = ({ said }: PageMessage): string | null =>
  Object.keys(said).find(field => !MESSAGE_FIELDS.has(field)) ?? null

/** What the counted ones of `messages` ask in the channel `Listen`. */
export const listenMessages = (messages: readonly PageMessage[]): ListenMessage[] =>
  messages.flatMap(({ number, said: { addTarget, removeTarget } }) =>
    number === null
      ? []
      : [
          {
            number,
            adds:
              typeof addTarget === 'object' && addTarget !== null && 'targetId' in addTarget
                ? numberIn(addTarget.targetId)
                : null,
            letsGo: numberIn(removeTarget),
          },
        ],
  )

export interface ServerMessage {
  readonly number: number
  readonly content: unknown
}

/** The messages in an answer of the server, up to the first piece that is not whole. */
export function readServerWords(answer: string): ServerMessage[] {
  const said: ServerMessage[] = []
  for (let at = 0; at < answer.length;) {
    const start = answer.indexOf('\n', at) + 1
    const end = start + Number(answer.slice(at, start))
    if (start === 0 || !(end > start) || end > answer.length) break
    const piece = jsonObject(`{"messages":${answer.slice(start, end)}}`)?.messages
    if (!Array.isArray(piece)) break
    for (const one of piece as unknown[])
      if (Array.isArray(one) && typeof one[0] === 'number')
        said.push({ number: one[0], content: one[1] })
    at = end
  }
  return said
}

/**
 * A target that the page asked for and that the server has not completed yet, or a message of the page in the channel `Write` that it
 * has not answered. It is this very object, whatever its number.
 */
export interface AskedTarget {
  readonly target: number
}

/** What a browser listens to at the lab's Firestore: the one place that knows whether a page still waits for a first answer. */
export interface FirestoreListening {
  /**
   * For the `GET` in which a page waits for news, the targets whose first news it still waits for: with none it only listens, and
   * nobody waits for its end. Null for every other request.
   */
  awaitedBy(method: string, address: string): readonly AskedTarget[] | null
  /**
   * Whether such a `GET` is at the server now, and the page has the first news of all its targets: it may last as long as the page. So
   * may one in a channel that is not known here, of a browser that the lab's route leads nowhere.
   */
  onlyListens(method: string, address: string): boolean
  /** Those of all channels. */
  awaited(): readonly AskedTarget[]
}

/** One channel, from its opening on: which targets the server has still to complete. */
export class ListenChannel {
  /** The numbers of the page's messages: one that comes again counts once, at the server too. */
  readonly #said = new Set<number>()
  #heardUpTo = -1
  readonly #awaited = new Map<number, AskedTarget>()
  /**
   * How often the page let a target go and the server has not confirmed it. The page may use the number again at once, and until then
   * the server speaks of the one before.
   */
  readonly #lettingGo = new Map<number, number>()

  awaited(): readonly AskedTarget[] {
    return [...this.#awaited.values()]
  }

  says(messages: readonly ListenMessage[]): void {
    for (const { number, adds, letsGo } of messages) {
      if (this.#said.has(number)) continue
      this.#said.add(number)
      if (letsGo !== null) {
        this.#awaited.delete(letsGo)
        this.#lettingGo.set(letsGo, (this.#lettingGo.get(letsGo) ?? 0) + 1)
      }
      if (adds !== null) this.#awaited.set(adds, { target: adds })
    }
  }

  hears(messages: readonly ServerMessage[]): void {
    for (const { number, content } of messages) {
      // Told once more, because the page did not say that it has it.
      if (number <= this.#heardUpTo) continue
      this.#heardUpTo = number
      if (!Array.isArray(content)) continue
      // The two words of WebChannel that end a channel.
      if (content[0] === 'close' || content[0] === 'stop') this.ends()
      for (const one of content as unknown[]) this.#changes(one)
    }
  }

  /** Nothing more is said in it. */
  ends(): void {
    this.#awaited.clear()
    this.#lettingGo.clear()
  }

  /** `said`: a `ListenResponse`. Without numbers it speaks of every target. */
  #changes(said: unknown): void {
    const change = (said as { targetChange?: Record<string, unknown> } | null)?.targetChange
    const { targetChangeType: type, targetIds, cause } = change ?? {}
    if (type !== 'CURRENT' && type !== 'REMOVE') return
    const named = Array.isArray(targetIds) ? targetIds.map(Number) : []
    for (const target of named.length > 0 ? named : [...this.#awaited.keys()]) {
      const before = this.#lettingGo.get(target) ?? 0
      if (before === 0) this.#awaited.delete(target)
      // A refusal is no answer to the page's letting go: that one still comes.
      else if (type === 'REMOVE' && cause === undefined) this.#lettingGo.set(target, before - 1)
    }
  }
}
