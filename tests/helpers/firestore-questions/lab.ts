/**
 * The lab the Firestore questions are asked in: made-up accounts, calls as an app makes them, and the notes of the answers. Every
 * request goes through the {@link FirestorePlace} it is given, so nothing here reaches a network by itself.
 */
import type { KeyObject } from 'node:crypto'
import type { ClientHttp2Session } from 'node:http2'
import { createChannels } from './channel.ts'
import type { Channels, StreamForm } from './channel.ts'
import { createGrpc } from './grpc.ts'
import type { Grpc } from './grpc.ts'
import { dataOf, errorOf, fieldsOf, idOf, kindsOf, sorted } from './values.ts'
import type { Fields, Json } from './values.ts'

/** Where the questions go. The service there has the rules of `tests/fixtures/firestore-questions.rules` in force. */
export interface FirestorePlace {
  readonly project: string
  readonly webKey: string
  /** Sends a request to one of Google's addresses, `https://<host>/...`: the place leads it to its own service. */
  readonly fetch: (url: string, init: RequestInit) => Promise<Response>
  /** A connection to `firestore.googleapis.com` over HTTP/2, for the calls of the server libraries. */
  readonly connect: () => ClientHttp2Session
  /** An access token of the service account that is good now. */
  readonly administrator: () => Promise<string>
  readonly serviceAccount: {
    readonly email: string
    readonly key: KeyObject | string
    /** The key's name, which the libraries put into the tokens they sign themselves (group W). */
    readonly keyId?: string
  }
  /** The place's time, in seconds since 1970. */
  readonly now: () => number
  /** So long a page waits for more once it has heard something, in milliseconds: a service far away takes longer. */
  readonly quietMs: number
  /** Lets the place's time pass until this second: by waiting, or by moving its clock. */
  readonly passUntil: (second: number) => Promise<void>
}

export interface Reply {
  readonly status?: number
  readonly body?: Json
  readonly text?: string
  readonly headers?: Headers
  /** What the question looks at besides: compared. */
  readonly facts?: Json
  /** `false`: the names of the fields are not noted. */
  readonly fields?: boolean
  /** Changes from run to run: noted, never compared. */
  readonly varies?: Json
}
/** An answer as the fixture holds it. Names of the project and of the accounts are replaced: `<project>`, `<ada>`. */
export interface Answer {
  readonly status?: number
  readonly code?: string
  readonly message?: string
  readonly fields?: unknown
  readonly facts?: Json
  readonly varies?: Json
}
export interface Row {
  readonly id: string
  readonly question: string
  readonly answer: Answer
}
export interface Person {
  readonly uid: string
  readonly email: string
  token: string
  renewal: string
}
/** Whose token a call carries: a person's name, `admin`, any other text as it is, or none. */
export type Who = string | null
type Write = Json

const HOST = 'https://firestore.googleapis.com'
const SIGN_IN = 'https://identitytoolkit.googleapis.com'
const LIBRARY = 'gl-js/ fire/13.5.1'

/** Accounts, plain calls and notes: what the channels and the server libraries' form are built on. */
export function createCalls(place: FirestorePlace, wants: (id: string) => boolean) {
  const { project, now } = place
  const run = Math.random().toString(36).slice(2, 8)
  const password = `right-password-${run}`
  const people: Record<string, Person> = {}
  const rows: Row[] = []
  const names = new Map([[project, '<project>']])
  const hide = (text: string, as: string): void => void names.set(text, as)
  const withoutNames = (text: string): string =>
    [...names]
      .sort(([a], [b]) => b.length - a.length)
      .reduce((all, [name, as]) => all.split(name).join(as), text)

  /** The words of an answer, without what differs from place to place. */
  const clean = (value: unknown): string =>
    withoutNames(typeof value === 'string' ? value : JSON.stringify(value))
      .replace(/\s+/g, ' ')
      .trim()
      .replace(/https:\/\/console\.[^\s"\\]+/g, '<link to the console>')
      .replace(/eyJ[\w-]+(?:\.[\w-]*){0,2}/g, '<jwt>')
      .replace(/\d{4}-\d\d-\d\dT[\d:.]+Z?/g, '<time>')
      .replace(/\b\d{10,}\b/g, '<number>')
      .slice(0, 500)

  /** Asks one question, if it is wanted, and notes the answer. */
  async function q(id: string, question: string, ask: () => Promise<Reply>): Promise<void> {
    if (!wants(id)) return
    const { status, body, text, facts, fields, varies } = await ask()
    const error = errorOf(body)
    rows.push({
      id,
      question,
      answer: {
        ...(status === undefined ? {} : { status }),
        ...(error ? { code: error.status, message: clean(error.message ?? '') } : {}),
        ...(!error && body && fields !== false ? { fields: kindsOf(body) } : {}),
        ...(!error && !body && text ? { text: clean(text).slice(0, 120) } : {}),
        ...(facts === undefined ? {} : { facts: JSON.parse(withoutNames(sorted(facts))) }),
        ...(varies === undefined ? {} : { varies: JSON.parse(withoutNames(sorted(varies))) }),
      },
    })
  }

  // ---- calls
  interface Sent {
    readonly headers?: Record<string, string>
    readonly body?: unknown
  }
  async function send(method: string, url: string, { headers = {}, body }: Sent = {}) {
    const isText = typeof body === 'string'
    const type: Record<string, string> =
      body === undefined || isText ? {} : { 'content-type': 'application/json' }
    const init: RequestInit = { method, headers: { ...type, ...headers }, redirect: 'manual' }
    if (body !== undefined) init.body = isText ? body : JSON.stringify(body)
    const answer = await place.fetch(url, init)
    const text = await answer.text()
    let read: Json = null
    try {
      read = JSON.parse(text)
    } catch {
      // a page or nothing: the question goes by the status
    }
    return { status: answer.status, body: read, text, headers: answer.headers }
  }
  const DB = `projects/${project}/databases/(default)`
  const DOCS = `${DB}/documents`
  const nameOf = (path: string): string => `${DOCS}/${path}`
  const tokenOf = async (who: Who): Promise<string | null> =>
    who === null ? null : who === 'admin' ? place.administrator() : (people[who]?.token ?? who)
  const as = async (who: Who): Promise<Record<string, string>> => {
    const token = await tokenOf(who)
    return token === null ? {} : { authorization: `Bearer ${token}` }
  }
  /** A call by REST. `path`: after `documents`. */
  const plain = async (
    who: Who,
    method: string,
    path: string,
    body?: unknown,
    headers: Record<string, string> = {},
  ) =>
    send(method, `${HOST}/v1/${DOCS}${path}`, { body, headers: { ...(await as(who)), ...headers } })
  /** The browser library's own form of a call: `text/plain`, the database in a header, the web key. */
  const asLibrary = async (who: Who, method: string, body: object) =>
    who === 'admin'
      ? plain('admin', 'POST', `:${method}`, body)
      : send('POST', `${HOST}/v1/${DOCS}:${method}?key=${place.webKey}`, {
          body: JSON.stringify(body),
          headers: {
            ...(await as(who)),
            'content-type': 'text/plain',
            'google-cloud-resource-prefix': DB,
            'x-goog-request-params': `project_id=${project}`,
            'x-goog-api-client': LIBRARY,
            'x-goog-api-key': place.webKey,
          },
        })
  const query = (params: Record<string, string | string[] | boolean | undefined>): string => {
    const pairs = Object.entries(params).flatMap(([name, value]) =>
      value === undefined ? [] : [value].flat().map(one => [name, String(one)]),
    )
    return pairs.length === 0 ? '' : `?${new URLSearchParams(pairs)}`
  }

  const get = (who: Who, path: string) => plain(who, 'GET', `/${path}`)
  const list = async (who: Who, path: string, params: Record<string, string> = {}) => {
    const answer = await plain(who, 'GET', `/${path}${query(params)}`)
    const got: string[] = (answer.body?.documents ?? []).map((one: Json) => idOf(one.name))
    return { ...answer, facts: { got } }
  }
  const create = (who: Who, collection: string, documentId: string, data: Fields) =>
    plain(who, 'POST', `/${collection}${query({ documentId })}`, { fields: fieldsOf(data) })
  /** With `mask` only these fields change, without it the document is replaced. */
  const patch = (
    who: Who,
    path: string,
    data: Fields,
    { mask, exists }: { mask?: string[]; exists?: boolean } = {},
  ) => {
    const params = { 'updateMask.fieldPaths': mask, 'currentDocument.exists': exists }
    return plain(who, 'PATCH', `/${path}${query(params)}`, { fields: fieldsOf(data) })
  }
  const remove = (who: Who, path: string) => plain(who, 'DELETE', `/${path}`)
  /** A query, below `parent`. `got`: the documents that came. */
  const runQuery = async (who: Who, structuredQuery: Json, parent = '') => {
    const at = parent === '' ? '' : `/${parent}`
    const answer = await plain(who, 'POST', `${at}:runQuery`, { structuredQuery })
    const found: Json[] = Array.isArray(answer.body) ? answer.body : []
    const got = found.filter(one => one.document).map(one => idOf(one.document.name))
    return {
      ...answer,
      fields: false,
      facts: errorOf(answer.body) ? undefined : { got },
    }
  }
  const count = async (who: Who, structuredQuery: Json) => {
    const answer = await asLibrary(who, 'runAggregationQuery', {
      structuredAggregationQuery: {
        aggregations: [{ alias: 'n', count: {} }],
        structuredQuery,
      },
    })
    const n = answer.body?.[0]?.result?.aggregateFields?.n?.integerValue
    return {
      ...answer,
      fields: false,
      facts: errorOf(answer.body) ? undefined : { count: n },
    }
  }
  const batchGet = async (who: Who, paths: string[], more: object = {}) => {
    const answer = await asLibrary(who, 'batchGet', { documents: paths.map(nameOf), ...more })
    const found: Json[] = Array.isArray(answer.body) ? answer.body : []
    const got = found
      .filter(one => one.found || one.missing)
      .map(one => (one.found ? idOf(one.found.name) : `missing ${idOf(one.missing)}`))
      .sort()
    return {
      ...answer,
      fields: false,
      facts: errorOf(answer.body) ? undefined : { got },
    }
  }
  /** Changes for `commit`. `merge` makes a missing document, `update` does not. */
  const w = {
    set: (path: string, data: Fields, more: object = {}): Write => ({
      update: { name: nameOf(path), fields: fieldsOf(data) },
      ...more,
    }),
    merge: (path: string, data: Fields, mask: string[] = Object.keys(data)): Write => ({
      update: { name: nameOf(path), fields: fieldsOf(data) },
      updateMask: { fieldPaths: mask },
    }),
    update: (path: string, data: Fields, mask: string[] = Object.keys(data)): Write => ({
      ...w.merge(path, data, mask),
      currentDocument: { exists: true },
    }),
  }
  const commit = (who: Who, writes: Write[], more: object = {}) =>
    asLibrary(who, 'commit', { writes, ...more })

  const must = (what: string, { status, text }: { status: number; text: string }): void => {
    if (status !== 200) throw new Error(`${what}: ${status} ${clean(text)}`)
  }
  /** Puts data there as the administrator. */
  async function seed(documents: Record<string, Fields>): Promise<void> {
    const writes = Object.entries(documents).map(([path, data]) => w.set(path, data))
    must('data not written', await commit('admin', writes))
  }
  /** What the administrator sees in a document. */
  const look = async (path: string): Promise<Record<string, Json> | null> => {
    const { status, body } = await get('admin', path)
    return status === 200 ? dataOf(body) : null
  }
  /** Removes what questions asked before have left, so that they can be asked again in the same lab. */
  async function removeData(): Promise<void> {
    const everything = {
      from: [{ allDescendants: true }],
      select: { fields: [{ fieldPath: '__name__' }] },
    }
    const { facts, ...answer } = await runQuery('admin', everything)
    must('data not listed', answer)
    const mine = (facts?.got ?? []).filter(path => path.startsWith('kc_'))
    if (mine.length > 0)
      must(
        'data not removed',
        await commit(
          'admin',
          mine.map(path => ({ delete: nameOf(path) })),
        ),
      )
  }

  // ---- accounts
  const accounts = async (call: string, body: object) => {
    const url = `${SIGN_IN}/v1/projects/${project}/accounts${call}`
    const headers = { authorization: `Bearer ${await place.administrator()}` }
    const answer = await send('POST', url, { body, headers })
    must(`accounts${call}`, answer)
    return answer.body
  }
  const personOf = (name: string): Person => {
    const person = people[name]
    if (person === undefined) throw new Error(`nobody is called ${name}`)
    return person
  }
  async function signIn(name: string): Promise<void> {
    const person = personOf(name)
    const url = `${SIGN_IN}/v1/accounts:signInWithPassword?key=${place.webKey}`
    const body = { email: person.email, password, returnSecureToken: true }
    const answer = await send('POST', url, { body })
    must('sign-in', answer)
    person.token = answer.body.idToken
    person.renewal = answer.body.refreshToken
  }
  const changeUser = (name: string, change: object) =>
    accounts(':update', { localId: personOf(name).uid, ...change })
  const setClaims = (name: string, claims: object) =>
    changeUser(name, { customAttributes: JSON.stringify(claims) })
  const deleteUser = (name: string) => accounts(':delete', { localId: personOf(name).uid })
  /** A new account, signed in. */
  async function makeUser(name: string, claims?: object, more: object = {}): Promise<void> {
    const email = `${name}-${run}@app-a.test`
    const { localId: uid } = await accounts('', { email, password, ...more })
    hide(email, `<${name}'s address>`)
    hide(uid, `<${name}>`)
    people[name] = { uid, email, token: '', renewal: '' }
    if (claims !== undefined) await setClaims(name, claims)
    await signIn(name)
  }

  return {
    HOST,
    LIBRARY,
    DB,
    DOCS,
    place,
    now,
    people,
    rows,
    wants,
    q,
    clean,
    send,
    nameOf,
    tokenOf,
    plain,
    asLibrary,
    get,
    list,
    create,
    patch,
    remove,
    runQuery,
    count,
    batchGet,
    w,
    commit,
    seed,
    look,
    removeData,
    signIn,
    changeUser,
    setClaims,
    deleteUser,
    makeUser,
    personOf,
  }
}
export type Calls = ReturnType<typeof createCalls>
export type Lab = Calls & Channels & Grpc

export function createLab(
  place: FirestorePlace,
  wants: (id: string) => boolean,
  form: StreamForm,
): Lab {
  const calls = createCalls(place, wants)
  return { ...calls, ...createChannels(calls, form), ...createGrpc(calls) }
}
