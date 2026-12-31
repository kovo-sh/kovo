/**
 * What a page may change at the lab's Firestore while an account signs in: the account's own record, and nothing else. Apps write one
 * such record at every sign-in, or make it at the first, and wait for it. The token says who it is (`sub`), and the path of the
 * document whose record it is: the account's user id has to be the id of a document in it, as in `users/<id>` or
 * `users/<id>/visits/<any>`. A batch with one other document is refused whole, and no document is deleted. A field of the account's own
 * record may be taken away (`deleteField()`, a mask): the record is the account's, and apps save their profile so.
 *
 * Whatever names a document counts, also one that is only verified. A reference in a field of a document changes nothing there. A field
 * of a write that Kovo does not know is refused, because it may name one.
 *
 * In the channel `Write` the page is told only later whether a change was made, and Firestore makes it although the page has said
 * goodbye. {@link WriteChannel} knows which ones still have no answer. When a change may leave: `lab-firestore-service.ts`.
 */
import { decodeJwtClaims } from '../../core/http/jwt-claims.ts'
import { refuse, type JsonObject } from './lab-firebase-service.ts'
import {
  SaidByNumber,
  type AskedTarget,
  type PageMessage,
  type ServerMessage,
} from './lab-firestore-listening.ts'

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
  return path === null ? refusedChange('a document without its full name') : refusedPath(path, own)
}

/** Every way in which one field of a write names a document; `null`: it names none. */
function namedBy(field: string, value: unknown): readonly unknown[] | null | Refusal {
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
      return refusedChange('a write with a field that Kovo does not know')
  }
}

function refusedWrite(write: unknown, own: OwnRecord): Refusal | null {
  const fields = object(write)
  if (fields === null) return refusedChange('a write that was no JSON object')
  if (Object.hasOwn(fields, 'delete')) {
    const path = pathIn(fields.delete)
    const told = path === null ? '' : toldPlace(path, own.hidden)
    return refuse(`${ONLY_OWN}, and this would have deleted a document${told}; ${WAITS}`)
  }
  let names = 0
  for (const [field, value] of Object.entries(fields)) {
    const named = namedBy(field, value)
    if (named === null) continue
    if ('kind' in named) return named
    for (const name of named) {
      names++
      const why = refusedName(name, own)
      if (why !== null) return why
    }
  }
  return names > 0 ? null : refusedChange('a write that names no document')
}

/** Why a list of writes may not leave, whole; null when every document in it is the account's own. */
export function refusedWrites(writes: unknown, own: OwnRecord): Refusal | null {
  if (!Array.isArray(writes)) return refusedChange('writes that are no list')
  for (const write of writes as unknown[]) {
    const why = refusedWrite(write, own)
    if (why !== null) return why
  }
  return null
}

/** A change by a plain call. `ids`: the path in its address, below `documents`, as it came. */
export interface PlainChange {
  readonly name: 'commit' | 'createDocument' | 'patch'
  readonly ids: readonly string[]
}

// @syntactic-regex: wire-grammar `google.firestore.v1.CommitRequest` — its fields, as the libraries write them
const COMMIT_FIELDS: ReadonlySet<string> = new Set(['database', 'writes'])

/** Why a plain change may not leave; `asked`: its body. */
export function refusedPlainChange(
  { name, ids }: PlainChange,
  search: URLSearchParams,
  asked: JsonObject,
  own: OwnRecord,
): Refusal | null {
  if (name === 'commit') {
    if (Object.keys(asked).some(field => !COMMIT_FIELDS.has(field)))
      return refusedChange('a commit with a field that Kovo does not know')
    return refusedWrites(asked.writes ?? [], own)
  }
  // A collection takes a new document, and only a document is patched.
  if ((ids.length % 2 === 0) !== (name === 'patch'))
    return refusedChange(`${name} at another place`)
  let path: string[]
  try {
    path = ids.map(decodeURIComponent)
  } catch (error) {
    if (error instanceof URIError) return refusedChange('an address that nobody can read')
    throw error
  }
  // The server takes this word in either spelling, once.
  const given = [...search].filter(
    ([word]) => word.replaceAll('_', '').toLowerCase() === 'documentid',
  )
  if (given.some(([word]) => word !== 'documentId') || given.length > 1)
    return refusedChange('a document id that stands twice, or in another spelling')
  const [id] = given
  if (name === 'createDocument' && id !== undefined) path.push(id[1])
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
  if (Object.keys(said).some(field => !WRITE_REQUEST_FIELDS.has(field)))
    return refusedChange('a message with a field that Kovo does not know')
  if (said.writes === undefined) return null
  if (place === 'opening') return refusedChange('writes in the first message of the channel Write')
  return refusedWrites(said.writes, own)
}

/** One channel `Write`, from its opening on: which messages of the page the server has still to answer, one by one and in order. */
export class WriteChannel {
  /** The user whose token opened it. */
  readonly user: string
  readonly #said = new SaidByNumber()
  #heardUpTo = 0
  #unanswered: {
    readonly number: number
    readonly changes: boolean
    readonly asked: AskedTarget
  }[] = []
  /** Requests in which somebody waits for news of it. */
  #waits = 0

  constructor(user: string) {
    this.user = user
  }

  awaited(): readonly AskedTarget[] {
    return this.#unanswered.map(({ asked }) => asked)
  }

  /** Whether a change is on its way in it. One behind a number that is missing is not: the server keeps it, and makes it no sooner. */
  changes(): boolean {
    const missing = this.#said.missing()
    return this.#unanswered.some(({ number, changes }) => changes && number < missing)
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
        })
    this.#unanswered.sort((a, b) => a.number - b.number)
  }

  /** `isThere`: whether the request may have brought `messages` to the server, and the server took them. */
  ended(messages: readonly PageMessage[], isThere: boolean): void {
    const unsaid = this.#said.ended(messages, isThere)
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

  waitBegins(): void {
    this.#waits++
  }

  waitEnds(): void {
    this.#waits--
  }

  /** The query of a request that waits for the answer to a change nobody listens for any more, without the channel's id; or null. */
  unheard(): URLSearchParams | null {
    if (!this.changes() || this.#waits > 0) return null
    const heard = String(this.#heardUpTo)
    return new URLSearchParams({ VER: '8', RID: 'rpc', CI: '1', TYPE: 'xmlhttp', AID: heard })
  }
}
