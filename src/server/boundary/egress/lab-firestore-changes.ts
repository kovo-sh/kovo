/**
 * What a page changes at the lab's Firestore. While an account signs in: the account's own record, and nothing else. Apps write one
 * such record at every sign-in, or make it at the first, and wait for it. The token says who it is (`sub`), and the path of the
 * document whose record it is: the account's user id has to be the id of a document in it, as in `users/<id>` or
 * `users/<id>/visits/<any>`. A batch with one other document is refused whole, and no document is deleted. A field of the account's own
 * record may be taken away (`deleteField()`, a mask): the record is the account's, and apps save their profile so.
 *
 * Whatever names a document counts, also one that is only verified. A reference in a field of a document changes nothing there. A field
 * of a write that Kovo does not know is refused, because it may name one.
 *
 * In a scan any document may be changed or deleted, as the app's rules allow. {@link readPlainChange} and {@link readWriteMessages} say
 * which ones, and as what one `commit`; whether the change leaves is judged elsewhere (`lab-firestore-turns.ts`).
 *
 * In the channel `Write` the page is told only later whether a change was made, and Firestore makes it although the page has said
 * goodbye. {@link WriteChannel} knows which ones still have no answer. When a change may leave: `lab-firestore-service.ts`.
 */
import { decodeJwtClaims } from '../../core/http/jwt-claims.ts'
import { refuse, type JsonObject } from './lab-firebase-service.ts'
import {
  SaidByNumber,
  type Arrived,
  type AskedTarget,
  type PageMessage,
  type ServerMessage,
} from './lab-firestore-listening.ts'
import type { AskedChange } from './lab-firestore-turns.ts'

type Refusal = ReturnType<typeof refuse>

const ONLY_OWN =
  "Kovo lets a page change only the account's own record in Firestore during a sign-in"
const WAITS = 'the page may be waiting for it'

/** A change that Kovo knows by its name alone, and never lets go. */
export const refusedChange = (name: string): Refusal =>
  refuse(`${ONLY_OWN}, and this was another change (${name}); ${WAITS}`)

/** Why a change does not leave now. */
export const changeNotNow = (when: 'before' | 'after'): string =>
  `${ONLY_OWN}, and ${
    when === 'before' ? 'the account had not signed in yet' : 'the sign-in was over'
  }; ${WAITS}`

const object = (value: unknown): JsonObject | null =>
  value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as JsonObject)
    : null

/** The user of an ID token that the lab's sign-in service gave; null when it names none. */
export function userOf(token: string | null): string | null {
  const sub = token === null ? null : decodeJwtClaims(token)?.sub
  return typeof sub === 'string' && sub !== '' ? sub : null
}

/** The rule for one user. `hidden`: whether a text holds a secret, and then nobody is told of it. */
export interface OwnRecord {
  readonly user: string
  readonly hidden: (text: string) => boolean
}

/**
 * A name in a path that a refusal may repeat: letters, digits, `_` and `-`, so no sentence of the page. Firestore itself allows any
 * text without a slash but `.`, `..` and `__.*__`, of 1,500 bytes at most, and 6 KiB for the whole name of a document:
 * https://firebase.google.com/docs/firestore/quotas, "Collections, documents, and fields".
 */
const isOrdinaryName = (name: string): boolean =>
  PLAIN_LETTERS.test(name) &&
  name.length <= FIRESTORE_ID_MAX_BYTES &&
  !(name.startsWith('__') && name.endsWith('__'))
// @syntactic-regex: wire-grammar RFC 4648 §5 — the base64url alphabet, one byte each: no blank, no line end and no other script
const PLAIN_LETTERS = /^[A-Za-z0-9_-]+$/
const FIRESTORE_ID_MAX_BYTES = 1_500
const FIRESTORE_DOCUMENT_NAME_MAX_BYTES = 6 * 1024

/** ` in <place>`: the path without the id of the document, or nothing when that is no ordinary place or holds a secret. */
function toldPlace(parts: readonly string[], hidden: OwnRecord['hidden']): string {
  const names = parts.length % 2 === 0 ? parts.slice(0, -1) : parts
  const where = names.join('/')
  const isOrdinary =
    names.every(isOrdinaryName) && where.length <= FIRESTORE_DOCUMENT_NAME_MAX_BYTES
  return isOrdinary && !hidden(where) ? ` in ${where}` : ''
}

/** `parts`: a path below `documents`, collection first, as Firestore reads it. An odd number of them ends with a collection. */
function refusedPath(parts: readonly string[], { user, hidden }: OwnRecord): Refusal | null {
  const isPath = parts.every(
    part => part !== '' && part !== '.' && part !== '..' && !part.includes('/'),
  )
  if (isPath && parts.some((part, i) => i % 2 === 1 && part === user)) return null
  const told = isPath ? toldPlace(parts, hidden) : ''
  return refuse(`${ONLY_OWN}, and this was for another document${told}; ${WAITS}`)
}

/** The path below `documents` in the full name of a document, or null when it is none. */
function pathIn(name: unknown): string[] | null {
  const parts = typeof name === 'string' ? name.split('/') : []
  const [projects, , databases, , documents, ...path] = parts
  const isName = projects === 'projects' && databases === 'databases' && documents === 'documents'
  return isName && path.length > 0 && path.length % 2 === 0 ? path : null
}

const refusedName = (name: unknown, own: OwnRecord): Refusal | null => {
  const path = pathIn(name)
  return path === null ? refusedChange(NO_FULL_NAME) : refusedPath(path, own)
}

const UNKNOWN_IN_WRITE = 'a write with a field that Kovo does not know'
const NO_WRITE = 'a write that was no JSON object'
const NO_DOCUMENT = 'a write that names no document'
const NO_FULL_NAME = 'a document without its full name'
const NO_LIST = 'writes that are no list'

/** Every way in which one field of a write names a document; `null`: it names none; `unknown`: nobody knows whether it does. */
function namedBy(field: string, value: unknown): readonly unknown[] | null | 'unknown' {
  switch (field) {
    case 'update':
      return [object(value)?.name]
    case 'transform':
      return [object(value)?.document]
    case 'verify':
      return [value]
    case 'updateMask':
    case 'updateTransforms':
    case 'currentDocument':
      return null
    default:
      return 'unknown'
  }
}

function refusedWrite(write: unknown, own: OwnRecord): Refusal | null {
  const fields = object(write)
  if (fields === null) return refusedChange(NO_WRITE)
  if (Object.hasOwn(fields, 'delete')) {
    const path = pathIn(fields.delete)
    const told = path === null ? '' : toldPlace(path, own.hidden)
    return refuse(`${ONLY_OWN}, and this would have deleted a document${told}; ${WAITS}`)
  }
  let names = 0
  for (const [field, value] of Object.entries(fields)) {
    const named = namedBy(field, value)
    if (named === null) continue
    if (named === 'unknown') return refusedChange(UNKNOWN_IN_WRITE)
    for (const name of named) {
      names++
      const why = refusedName(name, own)
      if (why !== null) return why
    }
  }
  return names > 0 ? null : refusedChange(NO_DOCUMENT)
}

/** Why a list of writes may not leave, whole; null when every document in it is the account's own. */
export function refusedWrites(writes: unknown, own: OwnRecord): Refusal | null {
  if (!Array.isArray(writes)) return refusedChange(NO_LIST)
  for (const write of writes as unknown[]) {
    const why = refusedWrite(write, own)
    if (why !== null) return why
  }
  return null
}

/** A change by a plain call. `ids`: the path in its address, below `documents`, as it came. */
export interface PlainChange {
  readonly name: 'commit' | 'createDocument' | 'patch' | 'delete'
  readonly ids: readonly string[]
}

// @syntactic-regex: wire-grammar `google.firestore.v1.CommitRequest` — its fields, as the libraries write them
const COMMIT_FIELDS: ReadonlySet<string> = new Set(['database', 'writes'])

/** What Kovo cannot read of a change, in words of its own. */
interface Unknown {
  readonly unknown: string
}

/** The path that a plain change of one document names in its address; for a new one without an id, that of its collection. */
function pathOf({ name, ids }: PlainChange, search: URLSearchParams): string[] | Unknown {
  // A collection takes a new document, and only a document is patched or deleted.
  if ((ids.length % 2 === 0) !== (name !== 'createDocument'))
    return { unknown: `${name} at another place` }
  let path: string[]
  try {
    path = ids.map(decodeURIComponent)
  } catch (error) {
    if (error instanceof URIError) return { unknown: 'an address that nobody can read' }
    throw error
  }
  // The server takes this word in either spelling, once.
  const given = [...search].filter(
    ([word]) => word.replaceAll('_', '').toLowerCase() === 'documentid',
  )
  if (given.some(([word]) => word !== 'documentId') || given.length > 1)
    return { unknown: 'a document id that stands twice, or in another spelling' }
  const [id] = given
  if (name === 'createDocument' && id !== undefined) path.push(id[1])
  return path
}

const hasUnknownField = (asked: JsonObject, known: ReadonlySet<string>): boolean =>
  Object.keys(asked).some(field => !known.has(field))
const UNKNOWN_IN_COMMIT = 'a commit with a field that Kovo does not know'
const UNKNOWN_IN_MESSAGE = 'a message with a field that Kovo does not know'
const WRITES_AT_ONCE = 'writes in the first message of the channel Write'

/** Why a plain change may not leave; `asked`: its body. */
export function refusedPlainChange(
  change: PlainChange,
  search: URLSearchParams,
  asked: JsonObject,
  own: OwnRecord,
): Refusal | null {
  if (change.name === 'commit') {
    if (hasUnknownField(asked, COMMIT_FIELDS)) return refusedChange(UNKNOWN_IN_COMMIT)
    return refusedWrites(asked.writes ?? [], own)
  }
  const path = pathOf(change, search)
  if (!Array.isArray(path)) return refusedChange(path.unknown)
  return (
    refusedPath(path, own) ??
    // The document in the body may say its name once more.
    (asked.name === undefined ? null : refusedName(asked.name, own))
  )
}

// @syntactic-regex: wire-grammar `google.firestore.v1.WriteRequest` — all its fields, as the library writes them
const WRITE_REQUEST_FIELDS: ReadonlySet<string> = new Set([
  'database',
  'streamId',
  'writes',
  'streamToken',
  'labels',
])

/** Why a message of the page in the channel `Write` may not leave. The first one only greets, and changes nothing. */
export function refusedWriteMessage(
  said: JsonObject,
  own: OwnRecord,
  place: 'opening' | 'later',
): Refusal | null {
  if (hasUnknownField(said, WRITE_REQUEST_FIELDS)) return refusedChange(UNKNOWN_IN_MESSAGE)
  if (said.writes === undefined) return null
  if (place === 'opening') return refusedChange(WRITES_AT_ONCE)
  return refusedWrites(said.writes, own)
}

/** What `writes` change, whosever the documents are. A document that is only verified stays as it is. */
function readWrites(writes: unknown, hidden: OwnRecord['hidden']): AskedChange | Unknown {
  if (!Array.isArray(writes)) return { unknown: NO_LIST }
  const documents: string[][] = []
  for (const write of writes as unknown[]) {
    const fields = object(write)
    if (fields === null) return { unknown: NO_WRITE }
    let names = 0
    for (const [field, value] of Object.entries(fields)) {
      const named = field === 'delete' ? [value] : namedBy(field, value)
      if (named === null) continue
      if (named === 'unknown') return { unknown: UNKNOWN_IN_WRITE }
      for (const name of named) {
        names++
        const path = pathIn(name)
        if (path === null) return { unknown: NO_FULL_NAME }
        if (field !== 'verify') documents.push(path)
      }
    }
    if (names === 0) return { unknown: NO_DOCUMENT }
  }
  const [first] = documents
  return { writes, documents, told: first === undefined ? '' : toldPlace(first, hidden) }
}

/** What a plain change of a scan's page changes; `asked`: its body, `database`: the full name of the database in its address. */
export function readPlainChange(
  change: PlainChange & { readonly database: string },
  search: URLSearchParams,
  asked: JsonObject,
  hidden: OwnRecord['hidden'],
): AskedChange | Unknown {
  if (change.name === 'commit')
    return hasUnknownField(asked, COMMIT_FIELDS)
      ? { unknown: UNKNOWN_IN_COMMIT }
      : readWrites(asked.writes ?? [], hidden)
  const path = pathOf(change, search)
  if (!Array.isArray(path)) return path
  const name = `${change.database}/documents/${path.join('/')}`
  if (asked.name !== undefined && asked.name !== name)
    return { unknown: 'a document with another name in its body' }
  const { fields = {} } = asked
  const isNew = change.name === 'createDocument'
  return {
    writes: [
      change.name === 'delete'
        ? { delete: name }
        : { update: { name, fields }, ...(isNew ? { currentDocument: { exists: false } } : {}) },
    ],
    documents: [path],
    told: toldPlace(path, hidden),
  }
}

/** What the messages of a scan's page in the channel `Write` change, all together; null when nothing. */
export function readWriteMessages(
  messages: readonly PageMessage[],
  place: 'opening' | 'later',
  hidden: OwnRecord['hidden'],
): AskedChange | Unknown | null {
  if (messages.some(({ said }) => hasUnknownField(said, WRITE_REQUEST_FIELDS)))
    return { unknown: UNKNOWN_IN_MESSAGE }
  const all = messages.flatMap(({ said: { writes } }) => (writes === undefined ? [] : [writes]))
  if (all.length === 0) return null
  if (place === 'opening') return { unknown: WRITES_AT_ONCE }
  return all.every(Array.isArray) ? readWrites(all.flat(), hidden) : { unknown: NO_LIST }
}

/** One channel `Write`, from its opening on: which messages of the page the server has still to answer, one by one and in order. */
export class WriteChannel {
  /** The user whose token opened it; null for a visitor of a scan. */
  readonly user: string | null
  readonly #said = new SaidByNumber()
  #heardUpTo = 0
  #unanswered: {
    readonly number: number
    readonly changes: boolean
    readonly asked: AskedTarget
    /** Nobody can hear its answer any more. */
    isLost: boolean
  }[] = []
  /** The last number up to which the page said that it has the news. */
  #confirmed = 0
  /** Requests in which somebody waits for news of it. */
  #waits = 0

  constructor(user: string | null) {
    this.user = user
  }

  awaited(): readonly AskedTarget[] {
    return this.#unanswered.map(({ asked }) => asked)
  }

  /** Whether a change is on its way in it. One behind a number that is missing is not: the server keeps it, and makes it no sooner. */
  changes(): boolean {
    const missing = this.#said.missing()
    return this.#under(({ number }) => number < missing)
  }

  /** Whether a change that still has to be answered is one of those that `which` says. */
  #under(which: (change: { readonly number: number }) => boolean): boolean {
    return this.#unanswered.some(one => one.changes && !one.isLost && which(one))
  }

  #isIn(messages: readonly PageMessage[]): (change: { readonly number: number }) => boolean {
    return change => messages.some(({ number }) => number === change.number)
  }

  /**
   * Whether every change in `messages` has its answer. One behind a missing number has none: it is made once that number comes, without
   * another word about it.
   */
  hasAnswered(messages: readonly PageMessage[]): boolean {
    return !this.#under(this.#isIn(messages))
  }

  /** Whether the server makes a change in `messages` and tells it, although the page says nothing more. */
  willAnswer(messages: readonly PageMessage[]): boolean {
    const [isIn, unsure] = [this.#isIn(messages), this.#said.unsure()]
    return this.#under(change => isIn(change) && change.number < unsure)
  }

  /** Whether the page gives a number that it had used another text now. */
  contradicts(messages: readonly PageMessage[]): boolean {
    return this.#said.contradicts(messages)
  }

  /** A request with `messages` is on its way; its end: {@link ended}. */
  says(messages: readonly PageMessage[]): void {
    for (const { number, said } of this.#said.leaves(messages))
      if (number !== null)
        this.#unanswered.push({
          ...{ number, changes: said.writes !== undefined, asked: { target: number } },
          isLost: false,
        })
    this.#unanswered.sort((a, b) => a.number - b.number)
  }

  /** `arrived`: whether the request brought `messages` to the server, and the server took them. */
  ended(messages: readonly PageMessage[], arrived: Arrived): void {
    const unsaid = this.#said.ended(messages, arrived)
    this.#unanswered = this.#unanswered.filter(({ number }) => !unsaid.has(number))
  }

  hears(messages: readonly ServerMessage[]): void {
    for (const { number, content } of messages) {
      // Told once more, because the page did not say that it has it.
      if (number <= this.#heardUpTo) continue
      this.#heardUpTo = number
      // A refusal stands in no list. It ends the channel, and nothing after the refused message is made.
      if (!Array.isArray(content)) {
        if (object(content)?.['__sm__'] !== undefined) this.ends()
        continue
      }
      if (content[0] === 'close' || content[0] === 'stop') this.ends()
      for (const one of content as unknown[])
        if (object(one)?.streamToken !== undefined) this.#unanswered.shift()
    }
  }

  /** Nothing more is said in it. */
  ends(): void {
    this.#unanswered = []
  }

  /** Nobody can ask any more what became of the changes that are on their way. */
  isUnheard(): void {
    for (const one of this.#unanswered) one.isLost = true
  }

  /** The page has the news up to `number`. The server forgets them then. */
  confirms(number: number): void {
    if (number > this.#confirmed && number <= this.#heardUpTo) this.#confirmed = number
  }

  waitBegins(): void {
    this.#waits++
  }

  waitEnds(): void {
    this.#waits--
  }

  /** Whether somebody else than one request waits for news of it. */
  othersWait(): boolean {
    return this.#waits > 1
  }

  /**
   * The query of a request that waits for the answer to a change nobody listens for any more, without the channel's id; or null. A page
   * that is there may only be between two such requests. So this one confirms nothing that the page has not, or the page would never be
   * told; and its answer lasts (`CI=0`), because it begins with what Kovo has heard already.
   */
  unheard(): URLSearchParams | null {
    if (!this.changes() || this.#waits > 0) return null
    const has = String(this.#confirmed)
    return new URLSearchParams({ VER: '8', RID: 'rpc', CI: '0', TYPE: 'xmlhttp', AID: has })
  }
}
