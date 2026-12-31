/**
 * The listening channels of the stand-in for Google's emulator (`fake-firestore-emulator.ts`), for targets of documents, and of a
 * collection whose documents have one text in one field. As the real one it judges a target again only when a document changes that the
 * target shows, and quotes the rules when it refuses.
 */
import type { ServerResponse } from 'node:http'
import type { Json } from './firestore-questions/values.ts'

interface Data {
  readonly find: (name: string) => Json
  /** The names of the documents that a query is for. */
  readonly list: (query: Json) => readonly string[]
  readonly mayUse: (authorization: string | undefined, name: string) => boolean
}
interface Sent {
  readonly authorization: string | undefined
  readonly message: Json
  /** The channel it came through. */
  readonly sid: string
}
interface Channel {
  readonly sid: string
  readonly authorization: string | undefined
  /** By their numbers: the documents, and what was said of them last. */
  readonly targets: Map<number, { readonly names: () => readonly string[]; said: string }>
  readonly told: string[]
  res: ServerResponse | null
  sent: number
}
const QUOTED = "\nfalse for 'get' @ L18, rule of kc_secret"

export function createFakeChannels({ find, list, mayUse }: Data) {
  const channels = new Map<string, Channel>()
  const received: Sent[] = []
  let count = 0
  let isCutUp = false

  const flush = (channel: Channel): void => {
    const { res, told, sent } = channel
    if (res === null || sent === told.length) return
    channel.sent = told.length
    const text = `[${told.slice(sent).join(',')}]`
    const piece = Buffer.from(`${text.length}\n${text}`)
    if (isCutUp) for (const byte of piece) res.write(Buffer.of(byte))
    else res.write(piece)
  }
  const say = (channel: Channel, content: unknown[]): void => {
    channel.told.push(JSON.stringify([channel.told.length + 1, content]))
    flush(channel)
  }
  const change = (targetChangeType: string, id: number, more: object = {}) => [
    { targetChange: { targetChangeType, targetIds: [id], ...more } },
  ]
  const contentOf = (names: readonly string[]) => names.map(name => find(name) ?? { missing: name })

  /** The documents of a target, or that it is refused. */
  function show(channel: Channel, id: number): void {
    const target = channel.targets.get(id)
    if (target === undefined) return
    const isFirst = target.said === ''
    const names = target.names()
    target.said = JSON.stringify(contentOf(names))
    if (!names.every(name => mayUse(channel.authorization, name))) {
      channel.targets.delete(id)
      return say(channel, change('REMOVE', id, { cause: { code: 7, message: QUOTED } }))
    }
    const readTime = new Date().toISOString()
    for (const document of contentOf(names))
      say(channel, [
        document.missing
          ? { documentDelete: { document: document.missing, removedTargetIds: [id], readTime } }
          : { documentChange: { document, targetIds: [id] } },
      ])
    const mark = { resumeToken: 'AAE=', readTime }
    if (isFirst) say(channel, change('CURRENT', id, mark))
    // Up to when everything it was told holds, for no target in particular: only then the library shows a page what it has.
    say(channel, [{ targetChange: mark }])
  }
  function take(channel: Channel, form: URLSearchParams): void {
    for (let i = 0; i < Number(form.get('count')); i++) {
      const message = JSON.parse(form.get(`req${i}___data__`) ?? '')
      received.push({ authorization: channel.authorization, message, sid: channel.sid })
      const { addTarget, removeTarget } = message
      if (removeTarget !== undefined && channel.targets.delete(removeTarget))
        say(channel, change('REMOVE', removeTarget))
      if (addTarget === undefined) continue
      const { targetId, documents, query } = addTarget
      const names = () => documents?.documents ?? list(query.structuredQuery)
      channel.targets.set(targetId, { names, said: '' })
      say(channel, change('ADD', targetId))
      show(channel, targetId)
    }
  }

  return {
    /** Every message that came through a channel, with who asks. */
    received,
    /** How many channels are open. */
    open: () => channels.size,
    /** How many bytes wait here because the other side does not read them. */
    unsent: () =>
      [...channels.values()].reduce((sum, { res }) => sum + (res?.writableLength ?? 0), 0),
    /** From now on every byte is written by itself. */
    cutUp: () => void (isCutUp = true),
    /** Says something to all channels, or to one. */
    say: (content: unknown[], only?: string) =>
      channels.forEach(channel => {
        if (only === undefined || only === channel.sid) say(channel, content)
      }),
    dataChanged(): void {
      for (const channel of channels.values())
        for (const [id, { names, said }] of [...channel.targets])
          if (JSON.stringify(contentOf(names())) !== said) show(channel, id)
    },
    /** Answers a request of a channel; false when it is none. */
    answer(
      url: string,
      text: string,
      authorization: string | undefined,
      res: ServerResponse,
    ): boolean {
      const { pathname, searchParams: query } = new URL(url, 'http://emulator')
      if (pathname !== '/google.firestore.v1.Firestore/Listen/channel') return false
      const sid = query.get('SID')
      if (sid === null) {
        const id = `sid-${++count}`
        const channel = { sid: id, authorization, targets: new Map(), told: [], res: null, sent: 0 }
        channels.set(id, channel)
        const opening = `[[0,["c","${id}","",8,12,30000]]]`
        res.end(`${opening.length}\n${opening}`)
        take(channel, new URLSearchParams(text))
        return true
      }
      const channel = channels.get(sid)
      if (channel === undefined) res.writeHead(400).end()
      else if (query.get('TYPE') === 'terminate') {
        channels.delete(sid)
        channel.res?.end()
        res.end()
      } else if (query.get('RID') === 'rpc') {
        Object.assign(channel, { res, sent: Number(query.get('AID')) })
        res.writeHead(200).flushHeaders()
        flush(channel)
      } else {
        take(channel, new URLSearchParams(text))
        res.end('7\n[1,0,7]')
      }
      return true
    },
  }
}
