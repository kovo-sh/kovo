/**
 * What is said in a channel of the lab's Firestore: by the page, whose every message is read before it leaves, and by the server, whose
 * word alone says when a target of the channel `Listen` is complete. The channel `Write`: `lab-firestore-changes.ts`. The channels of a
 * browser, and what may pass: `lab-firestore-service.ts`.
 *
 * Google's browser library writes both sides as WebChannel, version 8 (`packages/cli/assets/lab-firestore/frames.mjs`): numbered
 * messages, those of the page in the fields `req<i>___data__` of a form, those of the server in pieces of `<length>\n<JSON>`.
 */
import { jsonObject, type JsonObject } from './lab-firebase-service.ts'

/**
 * One message of the page, whole. `number`: null for one that the form does not count: nobody takes it, and it leaves all the same.
 * `text`: `said`, written anew.
 */
export interface PageMessage {
  readonly number: number | null
  readonly said: JsonObject
  readonly text: string
}

/** What a message in the channel `Listen` asks. `adds`, `letsGo`: the page's number of the target it asks for, or wants no longer. */
interface ListenMessage {
  readonly adds: number | null
  readonly letsGo: number | null
}

/**
 * Why the messages of a request do not leave: one is no JSON object; a field belongs to a message and is not the message; one number has
 * two texts; the form counts one that is not there, and the server would take none of them. No library writes such a form.
 */
export type WrongWords = 'no_object' | 'more' | 'two_texts' | 'not_whole'

/** `messages`: those that could be read. `form`: the same form, with every message written anew from what was read. */
export type PageWords = { readonly messages: readonly PageMessage[] } & (
  | { readonly kind: 'said'; readonly form: URLSearchParams }
  | { readonly kind: 'wrong'; readonly why: WrongWords }
)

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
// @syntactic-regex: wire-grammar `messagesIn` in `channels.mjs` — the two numbers of a form, as the lab's server takes them
const WHOLE_NUMBER = /^\d+$/

const numberIn = (value: unknown): number | null =>
  typeof value === 'number' || typeof value === 'string' ? Number(value) : null

/** Whether anything of a message stands in `fields`, or of the two numbers that count messages. */
export const holdsWords = (fields: URLSearchParams): boolean =>
  [...fields.keys()].some(name => name === 'ofs' || name === 'count' || FIELD_OF_MESSAGE.test(name))

/** The messages in the form of a request as the lab's server reads them (`channels.mjs`), and those that it does not count. */
export function readPageWords(form: URLSearchParams): PageWords {
  const names = new Set(form.keys())
  const [first, count] = ['ofs', 'count'].map(name => {
    const text = form.get(name) ?? ''
    return WHOLE_NUMBER.test(text) ? Number(text) : Number.NaN
  }) as [number, number]
  const isThere = (_: unknown, i: number) => names.has(`req${i}_${DATA}`)
  // A count above the number of fields is never whole, and nobody has to look for each of them.
  const isWhole =
    first >= 0 && count <= names.size && Array.from({ length: count }, isThere).every(Boolean)
  const messages: PageMessage[] = []
  const texts = new Map<number, string>()
  const wrong = new Set<WrongWords>(isWhole ? [] : ['not_whole'])
  const written = new URLSearchParams()
  for (const [name, value] of form) {
    const [, place, part] = FIELD_OF_MESSAGE.exec(name) ?? []
    if (place === undefined || part === undefined) {
      written.append(name, value)
      continue
    }
    const said = part === DATA ? jsonObject(value) : null
    if (said === null) {
      wrong.add(part === DATA ? 'no_object' : 'more')
      continue
    }
    const text = JSON.stringify(said)
    written.append(name, text)
    // `req00` is another name and the same number: the server knows only one of the two.
    const number = first >= 0 && Number(place) < count ? first + Number(place) : null
    if (number !== null) {
      if ((texts.get(number) ?? text) !== text) wrong.add('two_texts')
      texts.set(number, text)
    }
    messages.push({ number, said, text })
  }
  const [why] = wrong
  return why === undefined
    ? { kind: 'said', messages, form: written }
    : { kind: 'wrong', messages, why }
}

/** Whether a request brought its messages to the server. `maybe`: it left, and its connection broke before the answer. */
export type Arrived = 'yes' | 'maybe' | 'no'

/**
 * What the page said in one channel, each number with its text, from the moment a request with it is on its way. The server makes the
 * messages in the order of their numbers, each once, and a missing one stops all that follow.
 */
export class SaidByNumber {
  /** `carriers`: requests with it that have no answer yet; `arrived`: whether one brought it to the server. */
  readonly #said = new Map<number, { readonly text: string; carriers: number; arrived: Arrived }>()

  /** Whether one of `messages` has a number that was used with another text. */
  contradicts(messages: readonly PageMessage[]): boolean {
    return messages.some(({ number, text }) => {
      const before = number === null ? undefined : this.#said.get(number)
      return before !== undefined && before.text !== text
    })
  }

  /** A request with `messages` is on its way. Gives back those that no other one had. */
  leaves(messages: readonly PageMessage[]): readonly PageMessage[] {
    return [...byNumber(messages)].flatMap(([number, message]) => {
      const before = this.#said.get(number)
      if (before === undefined) {
        this.#said.set(number, { text: message.text, carriers: 1, arrived: 'no' })
        return [message]
      }
      before.carriers++
      return []
    })
  }

  /** That request ended. `arrived`: whether it brought them. Gives back the numbers that no request brought or still has. */
  ended(messages: readonly PageMessage[], arrived: Arrived): ReadonlySet<number> {
    const unsaid = new Set<number>()
    for (const number of byNumber(messages).keys()) {
      const one = this.#said.get(number)
      if (one === undefined) continue
      one.carriers--
      if (one.arrived === 'no' || arrived === 'yes') one.arrived = arrived
      if (one.arrived !== 'no' || one.carriers > 0) continue
      this.#said.delete(number)
      unsaid.add(number)
    }
    return unsaid
  }

  /** The first number that was not said: the server makes nothing from there on. */
  missing(): number {
    let number = 0
    while (this.#said.has(number)) number++
    return number
  }

  /** The first number that the server does not have for sure, nor gets by a request that is on its way. */
  unsure(): number {
    let number = 0
    for (;;) {
      const one = this.#said.get(number)
      if (one === undefined || (one.arrived !== 'yes' && one.carriers === 0)) return number
      number++
    }
  }
}

const byNumber = (messages: readonly PageMessage[]): ReadonlyMap<number, PageMessage> =>
  new Map(messages.flatMap(one => (one.number === null ? [] : [[one.number, one] as const])))

/** Whether a message has a field that a `ListenRequest` does not have. */
export const unknownToListen = ({ said }: PageMessage): boolean =>
  Object.keys(said).some(field => !MESSAGE_FIELDS.has(field))

const askedIn = ({ said: { addTarget, removeTarget } }: PageMessage): ListenMessage => ({
  adds:
    typeof addTarget === 'object' && addTarget !== null && 'targetId' in addTarget
      ? numberIn(addTarget.targetId)
      : null,
  letsGo: numberIn(removeTarget),
})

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
  readonly #said = new SaidByNumber()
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

  /** Whether the page gives a number that it had used another text now. */
  contradicts(messages: readonly PageMessage[]): boolean {
    return this.#said.contradicts(messages)
  }

  says(messages: readonly PageMessage[]): void {
    for (const { adds, letsGo } of this.#said.leaves(messages).map(askedIn)) {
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
