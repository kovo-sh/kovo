/**
 * The two long-lived channels of Google's browser library: `Listen` for data and `Write` for changes. The form of every request was
 * taken from the library itself (`firebase` 13.5.1 in Chromium). A page hears what it asked for as a list of events in short words:
 *
 *   ADD 2, CURRENT 2, RESET 2                  about a target, by the number the page chose
 *   REMOVE 2 because 7 <words>                 the target is refused: Google's number for why (7 no permission, 9 no index)
 *   document <path> {<fields>} in 2            a document as it is now; `deleted <path>` and `removed <path>` when it is gone
 *   filter 2 count 3                           how many documents the target has
 *   ready to write, written 1                  the channel for changes: open, and a change of one document made
 *   error <CODE>: <words>, channel closed      the channel ends
 */
import type { Calls, Who } from './lab.ts'
import { dataOf, idOf, kindsOf, sleep, sorted } from './values.ts'
import type { Fits, Json } from './values.ts'

const PAGE = 'https://kovo-check.example'
const random = (): string => Math.random().toString(36).slice(2, 14)
/** The first value under this name, however deep. */
function find(value: Json, name: string): Json {
  if (value === null || typeof value !== 'object') return undefined
  return (
    value[name] ??
    Object.values(value)
      .map(inner => find(inner, name))
      .find(Boolean)
  )
}

interface ChannelSettings {
  readonly who: Who
  readonly database?: string
  /** More header lines for the first message. */
  readonly headers?: Record<string, string>
  /** The header lines stand in the address, as the library up to version 8 sends them. */
  readonly inAddress?: boolean
  /** Each answer ends when it brought something, as behind some proxies. */
  readonly polling?: boolean
}
type ListenSettings = Omit<ChannelSettings, 'who'> & { readonly resumeToken?: string | undefined }

export function createChannels(calls: Calls) {
  const { place, DB, DOCS, HOST, LIBRARY, clean, nameOf, tokenOf } = calls

  class Channel {
    readonly events: string[] = []
    /** The first answer of the service. */
    opened = { status: 0, text: '' }
    ended = false
    answers = 0
    resumeToken: string | undefined
    streamToken: string | undefined
    /** Names and kinds of the fields of the error that ended the channel. */
    formOfTheError: string | undefined
    readonly #base: string
    readonly #settings: Required<ChannelSettings>
    readonly #page = new Set<string>()
    readonly #stop = new AbortController()
    #requestId = 1000 + Math.floor(Math.random() * 50_000)
    #session: string | null = null
    #sid: string | undefined
    #sent = 0
    #seen = 0
    #cuts = 0

    constructor(kind: 'Listen' | 'Write', settings: ChannelSettings) {
      this.#settings = { database: DB, headers: {}, inAddress: false, polling: false, ...settings }
      this.#base = `${HOST}/google.firestore.v1.Firestore/${kind}/channel`
    }

    address(params: Record<string, string>): string {
      const session: Record<string, string> =
        this.#session === null ? {} : { gsessionid: this.#session }
      const about = { VER: '8', database: this.#settings.database, ...session, ...params }
      return `${this.#base}?${new URLSearchParams({ ...about, zx: random(), t: '1' })}`
    }

    async #post(params: Record<string, string>, body: Record<string, string>): Promise<Response> {
      return place.fetch(this.address({ ...params, RID: String(this.#requestId++) }), {
        method: 'POST',
        body: new URLSearchParams(body),
        headers: { origin: PAGE },
      })
    }

    /** Opens the channel with its first message and starts to listen. */
    async open(first: object): Promise<void> {
      const { who, headers: more, inAddress } = this.#settings
      const token = await tokenOf(who)
      const lines = {
        'X-Goog-Api-Client': LIBRARY,
        'Content-Type': 'text/plain',
        ...(token === null ? {} : { Authorization: `Bearer ${token}` }),
        'x-goog-api-key': place.webKey,
        ...more,
      }
      const headers = Object.entries(lines)
        .map(([name, value]) => `${name}:${value}\r\n`)
        .join('')
      const answer = await this.#post(
        {
          CVER: '22',
          'X-HTTP-Session-Id': 'gsessionid',
          ...(inAddress ? { $httpHeaders: headers } : {}),
        },
        {
          ...(inAddress ? {} : { headers }),
          count: '1',
          ofs: '0',
          req0___data__: JSON.stringify(first),
        },
      )
      const text = await answer.text()
      this.#sent = 1
      this.opened = { status: answer.status, text: clean(text) }
      this.#session = answer.headers.get('x-http-session-id')
      if (answer.status !== 200) {
        this.ended = true
        return
      }
      this.#takeWhole(text)
      if (this.#sid !== undefined) void this.#listen(this.#sid)
    }

    /** Takes every whole `<length>\n<text>` of what came so far and gives back the rest. */
    #takeWhole(text: string): string {
      let rest = text
      for (;;) {
        const line = rest.indexOf('\n')
        const length = Number(rest.slice(0, line))
        const end = line + 1 + length
        if (line < 0 || !Number.isInteger(length) || rest.length < end) return rest
        this.#take(JSON.parse(rest.slice(line + 1, end)))
        rest = rest.slice(end)
      }
    }

    #take(messages: readonly [number, Json][]): void {
      for (const [number, message] of messages) {
        this.#seen = Math.max(this.#seen, number)
        if (message[0] === 'c') this.#sid = message[1]
        else if (message[0] === 'stop' || message[0] === 'close') {
          this.events.push('channel closed')
          this.ended = true
        } else if (message[0] !== 'noop')
          for (const one of [message].flat()) this.events.push(...this.#told(one))
      }
    }

    /** The answers of the service, one long one or many short ones, until the channel ends. */
    async #listen(sid: string): Promise<void> {
      while (!this.ended) {
        const CI = this.#settings.polling ? '1' : '0'
        const params = { RID: 'rpc', SID: sid, AID: String(this.#seen), CI, TYPE: 'xmlhttp' }
        try {
          const answer = await place.fetch(this.address(params), {
            signal: this.#stop.signal,
            headers: { origin: PAGE },
          })
          this.answers++
          if (answer.status !== 200) {
            this.events.push(`channel ended with HTTP ${answer.status}`)
            this.ended = true
          } else if (answer.body !== null) {
            const text = new TextDecoder()
            let rest = ''
            for await (const piece of answer.body)
              rest = this.#takeWhole(rest + text.decode(piece, { stream: true }))
          }
        } catch (error) {
          // A quiet line is cut by the client after some minutes: like the library, go on where it stopped.
          if (!this.ended && ++this.#cuts > 30) {
            this.events.push(`connection cut: ${error instanceof Error ? error.name : 'unknown'}`)
            this.ended = true
          }
        }
        if (!this.ended) await sleep(50)
      }
    }

    /** Sends messages, all in one request. */
    async send(...messages: readonly object[]): Promise<number> {
      const texts = messages.map((one, i) => [`req${i}___data__`, JSON.stringify(one)] as const)
      const ofs = String(this.#sent)
      this.#sent += messages.length
      const answer = await this.#post(
        { SID: this.#sid ?? '', AID: String(this.#seen) },
        { count: String(messages.length), ofs, ...Object.fromEntries(texts) },
      )
      await answer.text()
      return answer.status
    }

    /** The documents a page shows now. */
    shows(): string[] {
      return [...this.#page].sort()
    }

    #told(one: Json): string[] {
      // The service wraps an error that ends the channel: {"__sm__":{"status":[[{"error":{...}}]]}}.
      const error = one.error ?? (one.__sm__ && find(one.__sm__, 'error'))
      if (error) {
        this.formOfTheError = sorted(kindsOf(one.__sm__ ? { __sm__: one.__sm__ } : { error }))
        return [`error ${error.status ?? error.code}: ${clean(error.message ?? '')}`]
      }
      if (one.targetChange) return this.#aboutTarget(one.targetChange)
      if (one.documentChange) {
        const { document, targetIds = [], removedTargetIds = [] } = one.documentChange
        const path = idOf(document.name)
        this.#page[targetIds.length > 0 ? 'add' : 'delete'](path)
        const inOut = [
          ...(targetIds.length > 0 ? [` in ${targetIds.join(',')}`] : []),
          ...(removedTargetIds.length > 0 ? [` out of ${removedTargetIds.join(',')}`] : []),
        ]
        return [`document ${path} ${clean(sorted(dataOf(document)))}${inOut.join('')}`]
      }
      if (one.documentDelete ?? one.documentRemove) {
        const path = idOf((one.documentDelete ?? one.documentRemove).document)
        this.#page.delete(path)
        return [`${one.documentDelete ? 'deleted' : 'removed'} ${path}`]
      }
      if (one.filter) return [`filter ${one.filter.targetId} count ${one.filter.count ?? 0}`]
      if (one.streamToken) this.streamToken = one.streamToken
      if (one.writeResults ?? one.commitTime) return [`written ${(one.writeResults ?? []).length}`]
      return one.streamToken ? ['ready to write'] : [`other ${sorted(kindsOf(one))}`]
    }

    #aboutTarget({ targetChangeType, targetIds, cause, resumeToken }: Json): string[] {
      if (resumeToken) this.resumeToken = resumeToken
      if (targetChangeType === undefined || targetChangeType === 'NO_CHANGE') return []
      if (targetChangeType === 'RESET' || targetChangeType === 'REMOVE') this.#page.clear()
      const which = targetIds ? ` ${targetIds.join(',')}` : ''
      const why = cause ? ` because ${cause.code} ${clean(cause.message ?? '')}` : ''
      return [`${targetChangeType}${which}${why}`]
    }

    /** Waits until an event fits, the channel ends, or the time is over. */
    async until(fits: Fits, ms = 15_000): Promise<boolean> {
      const end = Date.now() + ms
      for (;;) {
        if (this.events.some(fits)) return true
        if (this.ended || Date.now() > end) return false
        await sleep(25)
      }
    }

    async close(): Promise<void> {
      const isOpen = this.#sid !== undefined && !this.ended
      this.ended = true
      this.#stop.abort()
      if (isOpen) await (await this.#post({ SID: this.#sid ?? '', TYPE: 'terminate' }, {})).text()
    }

    /** The answer a question notes: what was heard. */
    heard() {
      const { opened, events, formOfTheError } = this
      return {
        status: opened.status,
        facts: { events, ...(opened.status === 200 ? {} : { text: opened.text }) } as Json,
        ...(formOfTheError === undefined ? {} : { varies: { formOfTheError } }),
      }
    }
  }

  const oneDocument = (path: string): Json => ({ documents: { documents: [nameOf(path)] } })
  /** A query as the library sends it: always with an order. */
  const aQuery = (structuredQuery: Json, parent = ''): Json => ({
    query: {
      structuredQuery: {
        ...structuredQuery,
        orderBy: structuredQuery.orderBy ?? [
          { field: { fieldPath: '__name__' }, direction: 'ASCENDING' },
        ],
      },
      parent: parent === '' ? DOCS : nameOf(parent),
    },
  })
  const isAnswered: Fits = event => /^CURRENT|^REMOVE|^error/.test(event)

  /** Listens to one target, as number 2, until the first full picture or a refusal. */
  async function listen(who: Who, target: Json, settings: ListenSettings = {}): Promise<Channel> {
    const { resumeToken, ...more } = settings
    const channel = new Channel('Listen', { who, ...more })
    const addTarget = { ...target, targetId: 2, ...(resumeToken ? { resumeToken } : {}) }
    await channel.open({ database: more.database ?? DB, addTarget })
    await channel.until(isAnswered)
    return channel
  }
  /** Listens, notes the first events, closes. */
  async function listenOnce(who: Who, target: Json, settings?: ListenSettings) {
    const channel = await listen(who, target, settings)
    await sleep(100)
    await channel.close()
    return { ...channel.heard(), answers: channel.answers }
  }
  /** Listens to one of Ada's documents where the channel's address and its message may name different databases. */
  async function listenAt(address: string, message: string, path: string) {
    const channel = new Channel('Listen', { who: 'ada', database: address })
    const documents = [`${message}/documents/${path}`]
    await channel.open({ database: message, addTarget: { documents: { documents }, targetId: 2 } })
    await channel.until(isAnswered, 8000)
    await channel.close()
    return channel.heard()
  }
  /** Opens the channel for changes, until it is ready or refused. */
  async function openForChanges(who: Who): Promise<Channel> {
    const channel = new Channel('Write', { who })
    await channel.open({ database: DB })
    await channel.until(event => /^ready|^error/.test(event))
    return channel
  }
  /** Sends changes through the channel for them, one batch after the other. */
  async function writeThrough(who: Who, ...batches: Json[][]) {
    const channel = await openForChanges(who)
    for (const writes of batches) {
      if (channel.ended || channel.events.some(event => event.startsWith('error'))) break
      const before = channel.events.length
      await channel.send({ streamToken: channel.streamToken, writes })
      await channel.until((_, at) => at >= before)
    }
    await sleep(100)
    await channel.close()
    return channel.heard()
  }
  /** Asks from a page's address whether it may open the channel. */
  const mayOpen = (): Promise<Response> =>
    place.fetch(new Channel('Listen', { who: null }).address({ RID: '7', CVER: '22' }), {
      method: 'OPTIONS',
      headers: {
        origin: PAGE,
        'access-control-request-method': 'POST',
        'access-control-request-headers': 'x-kovo-check',
      },
    })
  return {
    listen,
    listenOnce,
    listenAt,
    openForChanges,
    writeThrough,
    oneDocument,
    aQuery,
    mayOpen,
  }
}
export type Channels = ReturnType<typeof createChannels>
export type OpenChannel = Awaited<ReturnType<Channels['listen']>>
