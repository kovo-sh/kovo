/**
 * A small stand-in for Google's Firestore emulator: its words, its way to be told who asks, and three rules of
 * `tests/fixtures/firestore-questions.rules` written out here (`kc_open`, `kc_notes`, `kc_signed`, `kc_flagged`). It is as loose as the
 * real one about tokens, and it keeps every request it gets, whole. Its channels: `fake-firestore-channels.ts`.
 */
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import type { TestContext } from 'node:test'
import { createFakeChannels } from './fake-firestore-channels.ts'
import type { Json } from './firestore-questions/values.ts'

export interface Received {
  readonly method: string
  readonly path: string
  readonly authorization: string | undefined
  readonly body: Json
}
interface Said {
  readonly status: number
  readonly body: unknown
}
const error = (status: number, code: string, message: string): Said => ({
  status,
  body: { error: { code: status, message, status: code } },
})
const denied = error(403, 'PERMISSION_DENIED', "\nfalse for 'get' @ L18, false for 'get' @ L72")
const invalid = (message: string): Said => error(400, 'INVALID_ARGUMENT', message)
/** What a user or a visitor is refused is thrown from wherever it is found. */
class Refused extends Error {
  readonly said: Said
  constructor(said: Said) {
    super('refused')
    this.said = said
  }
}

export async function startFakeEmulator(t: TestContext) {
  const documents = new Map<string, Json>()
  const received: Received[] = []
  let rules: Said = { status: 200, body: {} }
  let next: Said | 'nothing' | null = null
  let times = 0
  const slow = { changeMs: 0 }
  const time = () => new Date().toISOString().replace('Z', '000Z')

  /** The user's id, `null` for a visitor, `owner` for the administrator. */
  const uidOf = (authorization: string | undefined): string | null => {
    if (authorization === undefined) return null
    const token = authorization.slice('Bearer '.length)
    if (token === 'owner') return 'owner'
    return JSON.parse(Buffer.from(token.split('.')[1] ?? '', 'base64url').toString()).sub
  }
  const isDoorOpen = () =>
    [...documents].some(
      ([name, { fields }]) => name.endsWith('/kc_flags/door') && fields.open?.booleanValue === true,
    )
  const mayUse = (uid: string | null, name: string): void => {
    const collection = name.split('/')[5]
    const owner = documents.get(name)?.fields?.owner?.stringValue
    const isAllowed =
      uid === 'owner' ||
      collection === 'kc_open' ||
      (collection === 'kc_signed' && uid !== null) ||
      (collection === 'kc_flagged' && isDoorOpen()) ||
      (collection === 'kc_notes' && uid !== null && owner === uid)
    if (!isAllowed) throw new Refused(denied)
  }
  const write = (uid: string | null, one: Json): Json => {
    const name = one.update?.name ?? one.transform?.document ?? one.delete ?? one.verify
    mayUse(uid, name)
    if (one.verify) return {}
    // Every value that the server puts in is the time here.
    const byServer = (one.updateTransforms ?? []).map(({ fieldPath }: Json) => [
      fieldPath,
      { timestampValue: time() },
    ])
    if (one.delete) documents.delete(name)
    else {
      const fields = one.update?.fields ?? {}
      const tooLong = Object.entries<Json>(fields).find(([, v]) => v.stringValue?.length > 1048487)
      if (tooLong)
        throw new Refused(
          invalid(`The value of property "${tooLong[0]}" is longer than 1048487 bytes.`),
        )
      const old = documents.get(name)
      // A field that the mask names and the document lacks is taken away.
      const masked: readonly string[] | undefined = one.updateMask?.fieldPaths
      const kept = Object.fromEntries(
        Object.entries(masked ? (old?.fields ?? {}) : {}).filter(
          ([field]) => !masked?.includes(field),
        ),
      )
      const createTime = old?.createTime ?? time()
      documents.set(name, {
        name,
        fields: { ...kept, ...fields, ...Object.fromEntries(byServer) },
        createTime,
        updateTime: time(),
      })
    }
    const transformResults = byServer.map(([, value]: [string, Json]) => value)
    return { updateTime: time(), ...(byServer.length > 0 ? { transformResults } : {}) }
  }
  /** The documents of a collection, all or those with one text in one field. */
  const listed = ({ from, where }: Json): Json[] =>
    [...documents.values()].filter(({ name, fields }) => {
      if (name.split('/').at(-2) !== from[0].collectionId) return false
      const { field, value } = where?.fieldFilter ?? {}
      return field === undefined || fields[field.fieldPath]?.stringValue === value.stringValue
    })
  const query = (uid: string | null, { from, where }: Json): Json => {
    const { collectionId, allDescendants } = from[0]
    if (/^__.*__$/.test(collectionId))
      throw new Refused(
        invalid(`Collection id "${collectionId}" is invalid because it is reserved.`),
      )
    if (where?.fieldFilter?.op === 'EQUAL') {
      const rows = listed({ from, where })
      for (const { name } of rows) mayUse(uid, name)
      return [
        ...rows.map(document => ({ document, readTime: time() })),
        { readTime: time(), done: true },
      ]
    }
    const count = where?.fieldFilter?.value?.arrayValue?.values?.length ?? 0
    if (count > 30) throw new Refused(invalid("'IN' supports up to 30 comparison values."))
    if (where && count === 0) throw new Refused(invalid("'IN' requires an non-empty ArrayValue."))
    const found = [...documents.values()].filter(
      ({ name }) => allDescendants || name.split('/').at(-2) === collectionId,
    )
    for (const { name } of found) mayUse(uid, name)
    const rows = where ? [] : found.map(document => ({ document, readTime: time() }))
    return [...rows, { readTime: time(), done: true }]
  }

  const answer = ({ method, path, authorization, body }: Received): Said | 'nothing' => {
    if (path.endsWith(':securityRules')) return rules
    if (next !== null) {
      const said = next
      if (--times <= 0) next = null
      return said
    }
    const uid = uidOf(authorization)
    const name = decodeURIComponent(path.slice('/v1/'.length).split('?')[0] ?? '')
    if (method === 'POST' && name.endsWith(':commit'))
      return {
        status: 200,
        body: { writeResults: body.writes.map((one: Json) => write(uid, one)), commitTime: time() },
      }
    if (method === 'POST' && name.endsWith(':runQuery'))
      return { status: 200, body: query(uid, body.structuredQuery) }
    if (method === 'POST' && name.endsWith(':batchGet'))
      return {
        status: 200,
        body: body.documents.map((one: string) => {
          mayUse(uid, one)
          const found = documents.get(one)
          return { ...(found ? { found } : { missing: one }), readTime: time() }
        }),
      }
    const id = new URLSearchParams(path.split('?')[1]).get('documentId')
    if (method === 'POST' && id !== null) {
      write(uid, { update: { name: `${name}/${id}`, fields: body.fields } })
      return { status: 200, body: documents.get(`${name}/${id}`) }
    }
    if (method === 'DELETE') {
      write(uid, { delete: name })
      return { status: 200, body: {} }
    }
    if (method === 'PATCH') {
      const fieldPaths = new URLSearchParams(path.split('?')[1]).getAll('updateMask.fieldPaths')
      const updateMask = fieldPaths.length > 0 ? { fieldPaths } : undefined
      write(uid, { update: { name, fields: body.fields }, updateMask })
    }
    mayUse(uid, name)
    const document = documents.get(name)
    return document === undefined
      ? error(404, 'NOT_FOUND', `Document (${name}) not found.`)
      : { status: 200, body: document }
  }

  const channels = createFakeChannels({
    find: name => documents.get(name),
    list: query => listed(query).map(({ name }) => name),
    mayUse: (authorization, name) => {
      try {
        mayUse(uidOf(authorization), name)
        return true
      } catch (thrown) {
        if (thrown instanceof Refused) return false
        throw thrown
      }
    },
  })
  const server = createServer(async (req, res) => {
    let text = ''
    for await (const chunk of req) text += String(chunk)
    const { method = '', url = '', headers } = req
    if (channels.answer(url, text, headers.authorization, res)) return
    const got: Received = {
      ...{ method, path: url, authorization: headers.authorization },
      body: text === '' ? null : JSON.parse(text),
    }
    received.push(got)
    if (method !== 'GET') await new Promise(done => setTimeout(done, slow.changeMs))
    let said: Said | 'nothing'
    try {
      said = answer(got)
    } catch (thrown) {
      if (!(thrown instanceof Refused)) throw thrown
      said = thrown.said
    }
    if (said === 'nothing') return void res.destroy()
    res
      .writeHead(said.status, { 'content-type': 'application/json' })
      .end(JSON.stringify(said.body))
    if (method !== 'GET') channels.dataChanged()
  })
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  const stop = () => {
    server.close()
    server.closeAllConnections()
  }
  t.after(stop)
  return {
    address: { host: '127.0.0.1', port: (server.address() as AddressInfo).port },
    /** Every request but those for the rules. */
    received: () => received.filter(({ path }) => !path.endsWith(':securityRules')),
    all: received,
    channels,
    /** How long the emulator takes for whatever is not a `GET`, before it does it. */
    slow,
    /** The fields of a document as they are now; `path`: below `documents`. */
    fieldsOf: (path: string) =>
      [...documents].find(([name]) => name.endsWith(`/documents/${path}`))?.[1].fields ?? null,
    /** What the next `PUT` of rules gets. */
    onRules: (said: Said) => void (rules = said),
    /** What the next call gets, whatever it asks. */
    answerNext(status: number, body: unknown): void {
      next = { status, body }
      times = 1
    },
    /** `count`: so many calls in a row. */
    refuseNext(status: number, code: string, message: string, count = 1): void {
      next = error(status, code, message)
      times = count
    },
    /** The next `count` calls get no answer: their connections end. */
    breakNext(count: number): void {
      next = 'nothing'
      times = count
    },
    stop,
  }
}
export type FakeEmulator = Awaited<ReturnType<typeof startFakeEmulator>>
