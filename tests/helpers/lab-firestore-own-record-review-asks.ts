/**
 * For a review of what a page may change at the lab's Firestore while an account signs in: requests as a page that misbehaves writes
 * them, field by field, so that a form can also hold what no library would send. The lab and its browsers: `firestore-asks.ts`.
 */
import {
  type Asked,
  bearer,
  channel,
  DATABASE,
  DOCUMENTS,
  idIn,
  line,
  LISTEN,
  opens,
  post,
  get,
  type startLab,
} from './firestore-asks.ts'

type Lab = Awaited<ReturnType<typeof startLab>>
export type LabBrowser = ReturnType<Lab['browser']>

const WRITE = LISTEN.replace('Listen', 'Write')
export const documentAt = (path: string): string => `${DATABASE}/documents/${path}`
export const text = (stringValue: string) => ({ stringValue })
/** A write of the document at `path`. `more`: what else stands in the write. */
export const update = (path: string, fields: object = { t: text('new') }, more: object = {}) => ({
  update: { name: documentAt(path), fields },
  ...more,
})
export const commit = (token: string, ...writes: unknown[]): Asked =>
  post(`${DOCUMENTS}:commit`, { writes }, bearer(token))
export const patch = (token: string, address: string, body: object = { fields: {} }): Asked => ({
  ...post(`${DOCUMENTS}/${address}`, body, bearer(token)),
  method: 'PATCH',
})
const inWrite = (id: string, more: Record<string, string>): string =>
  channel(id, more).replace(LISTEN, WRITE)

/** The first request of a channel for changes: it only greets. */
export function greets(token: string): Asked {
  const message = JSON.stringify({ database: DATABASE })
  const { url, body } = opens({ inForm: [line(token)], message })
  return post(url.replace(LISTEN, WRITE), body)
}
export const openWrite = async ({ send }: LabBrowser, token: string): Promise<string> =>
  idIn((await send(greets(token))).text)

/** What the page says in the channel, as the text of one message. */
export const saying = (...writes: unknown[]): string =>
  JSON.stringify({ streamToken: 'MA==', writes })
export const SAYS_NOTHING = JSON.stringify({ streamToken: 'MA==' })
/** A form with exactly these fields, in this order. */
export const form = (id: string, fields: readonly (readonly [string, string])[]): Asked =>
  post(
    inWrite(id, { RID: '2', AID: '0' }),
    String(new URLSearchParams(fields.map(([name, value]) => [name, value]))),
  )
/** Whole messages in one request, the first of them with the number `first`. */
export const says = (id: string, first: number, ...messages: string[]): Asked =>
  form(id, [
    ['count', String(messages.length)],
    ['ofs', String(first)],
    ...messages.map((said, i) => [`req${i}___data__`, said] as const),
  ])
/** The page's goodbye, which may hold a form like any other `POST`. */
export const goodbye = (id: string, body = ''): Asked =>
  post(inWrite(id, { RID: '9', TYPE: 'terminate' }), body)

/** The request in which the page waits for what the server says in the channel, after the message `seen`. */
export const hears = (id: string, seen = 0): Asked =>
  get(inWrite(id, { RID: 'rpc', TYPE: 'xmlhttp', CI: '0', AID: String(seen) }))

export const pause = (ms: number): Promise<void> => new Promise(done => setTimeout(done, ms))
