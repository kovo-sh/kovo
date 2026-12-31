/**
 * What a sign-in browser of Kovo's may ask of the lab's Firestore (`packages/cli/assets/lab-firestore/`), the app's own data. A page
 * reads its user's profile there right after the sign-in, and goes on listening for as long as it is open. It only reads:
 *
 *   call                                what may pass
 *   the channel `Listen`                its opening, the messages of the page, the waiting `GET` that brings the news, the goodbye;
 *                                       a message adds or removes a target, and one with anything else in it is refused
 *   `get`, `list`, `runQuery`,          the plain reads
 *   `batchGet`, `runAggregationQuery`
 *   everything else                     refused by name: every change, the channel `Write`, whatever belongs to a transaction
 *
 * Who asks is said by one ID token that the lab's sign-in service gave this very browser, in the one place its form has: the
 * field `headers` of a channel's opening (libraries of today), `$httpHeaders` in the address of one (versions 8 and 9), or the
 * header `Authorization` of a plain read. Without any the page asks as a visitor; two are refused, and so is one elsewhere. A
 * channel belongs to the browser that opened it: whatever comes after the opening names it by the id from the first answer and
 * carries no token.
 *
 * The token is taken out here, the caller searches everything else of the request for secrets, and what leaves is the address,
 * form or JSON that was read, written anew. A secret cut in pieces or written in another code (base64) is not found and does leave:
 * the page is the app's own, where the password is typed, and the receiver is the lab's own server.
 *
 * The waiting `GET` always asks for short answers (`CI=1`): the lab's route hands an
 * answer on when it is whole, and one that lasts would reach the page when it is over.
 *
 * Which calls there are: `packages/cli/assets/lab-firestore/calls.mjs`, and `channels.mjs` beside it for the channels. What is said
 * in a channel: `lab-firestore-listening.ts`.
 */
import { toLosslessHeaderList, type RawCallerHeaders } from '../../core/http/header-planes.ts'
import { assertNever } from '../../../shared/run-status.ts'
import {
  FIRESTORE_HOST,
  FORM_TYPE,
  jsonObject,
  JSON_TYPE,
  refuse,
  staysWithKovo,
  type FirebaseBrowser,
  type Leaving,
} from './lab-firebase-service.ts'
import {
  ListenChannel,
  readPageWords,
  readServerWords,
  type AskedTarget,
  type FirestoreListening,
  type ListenMessage,
} from './lab-firestore-listening.ts'

type PlainRead = 'get' | 'list' | 'runQuery' | 'batchGet' | 'runAggregationQuery'
/** `below`: the parts of the path that name the project, the database and what is read, as they came. */
export type FirestoreRead =
  | { readonly kind: 'plain'; readonly name: PlainRead; readonly below: readonly string[] }
  | { readonly kind: 'opening' }
  /** `id`: the channel's. */
  | { readonly kind: 'message' | 'wait' | 'goodbye'; readonly id: string }

type Refusal = { readonly kind: 'refused'; readonly reason: string }

/** Whether a request to one of the lab's own Firebase services is one to its Firestore. */
export const asksFirestore = ({ hostname }: URL): boolean => hostname === FIRESTORE_HOST

const change = (name: string): Refusal =>
  refuse(`Kovo does not let a page change data in Firestore during a sign-in yet (${name})`)
const ONLY_READS = 'Kovo lets a page only read and listen in Firestore during a sign-in'
const notRead = (what: string): Refusal => refuse(`${ONLY_READS}, and this was ${what}`)
const UNKNOWN: Refusal = {
  kind: 'refused',
  reason: `${ONLY_READS}, and this was no call that Kovo knows`,
}

/** What a `POST` with `word` after the colon asks. A word that Kovo does not know is not told: it is the page's own text. */
function callOf(word: string): PlainRead | Refusal {
  switch (word) {
    case 'runQuery':
    case 'batchGet':
    case 'runAggregationQuery':
      return word
    case 'commit':
    case 'batchWrite':
    case 'write':
      return change(word)
    case 'beginTransaction':
    case 'rollback':
    case 'listCollectionIds':
    case 'partitionQuery':
    case 'listen':
      return notRead(word)
    default:
      return UNKNOWN
  }
}

function channelRead(method: string, query: URLSearchParams): FirestoreRead | Refusal {
  const [id, second] = query.getAll('SID')
  if (second !== undefined) return UNKNOWN
  if (id === undefined) return method === 'POST' ? { kind: 'opening' } : UNKNOWN
  if (method !== 'GET' && method !== 'POST') return UNKNOWN
  if (query.get('TYPE') === 'terminate') return { kind: 'goodbye', id }
  return { kind: method === 'GET' ? 'wait' : 'message', id }
}

/** Which read a request is, or why it is none. A path is read as the lab's server reads it. */
function readOf(method: string, { pathname, searchParams }: URL): FirestoreRead | Refusal {
  const parts = pathname.split('/')
  const [, service, kind, tail, ...more] = parts
  if (service === 'google.firestore.v1.Firestore' && tail === 'channel' && more.length === 0) {
    if (kind === 'Write') return change('the channel Write')
    return kind === 'Listen' ? channelRead(method, searchParams) : UNKNOWN
  }
  const [, version, projects, project, databases, database, ...rest] = parts
  if (version !== 'v1' || projects !== 'projects' || databases !== 'databases') return UNKNOWN
  // Only a POST has a word after a colon; elsewhere the colon belongs to the name of a document.
  const last = rest.at(-1) ?? ''
  const colon = method === 'POST' ? last.lastIndexOf(':') : -1
  const [documents, ...ids] = colon < 0 ? rest : [...rest.slice(0, -1), last.slice(0, colon)]
  if (!project || !database || documents !== 'documents') return UNKNOWN
  const plain = (name: PlainRead) =>
    ({ kind: 'plain', name, below: [project, database, ...ids] }) as const
  switch (method) {
    case 'GET':
      if (ids.length === 0) return UNKNOWN
      return plain(ids.length % 2 === 0 ? 'get' : 'list')
    case 'POST': {
      const known = colon < 0 ? change('createDocument') : callOf(last.slice(colon + 1))
      return typeof known === 'string' ? plain(known) : known
    }
    case 'PATCH':
      return change('patch')
    case 'DELETE':
      return change('delete')
    default:
      return UNKNOWN
  }
}

/** Why the lab's Firestore gets a request from no browser of Kovo's, whatever it carries; null for a read. */
export function refusedAtFirestore(method: string, url: URL): string | null {
  const read = readOf(method, url)
  return read.kind === 'refused' ? read.reason : null
}

/** The channel in which a request is the `GET` that waits for news, or null when it is none. */
function waitsIn(method: string, address: string): string | null {
  const url = URL.parse(address)
  if (url === null || !asksFirestore(url)) return null
  const read = readOf(method, url)
  return read.kind === 'wait' ? read.id : null
}

/**
 * Whether a request is the `GET` in which a listening page waits for news: it lasts until there are any, or until the server
 * ends it after half a minute, and the next one follows at once. Whether the page has something under way with it, says
 * {@link FirestoreListening}.
 */
export const waitsForNews = (method: string, address: string): boolean =>
  waitsIn(method, address) !== null

/** Words of an address that Google reads as a token (`SYSTEM_WORDS` in `calls.mjs`). */
// @syntactic-regex: wire-grammar RFC 6750 §2.3 — the query parameter of an access token, and Google's older name for it
const TOKEN_WORDS: ReadonlySet<string> = new Set(['access_token', 'oauth_token'])
/** What belongs to a transaction in a read, in both spellings; a part of it follows a dot (`newTransaction.readWrite`). */
// @syntactic-regex: wire-grammar `BatchGetDocumentsRequest` — the two fields of a read that name a transaction
const TRANSACTION_WORDS: ReadonlySet<string> = new Set([
  'transaction',
  'newTransaction',
  'new_transaction',
])
const ofTransaction = (word: string): boolean => TRANSACTION_WORDS.has(word.split('.', 1)[0] ?? '')

const NOT_GIVEN =
  "the token in it was not an ID token that the lab's Firebase sign-in service had given this browser"
const TWO_TOKENS = 'it had more than one token, and nobody can tell which of them counts'
const ELSEWHERE = "it had a token outside the one place where the lab's Firestore reads one"
const OTHER_CHANNEL = 'it named a channel that this browser had not opened'

/** The header lines that a library writes into a form or an address, without the tokens among them. */
interface HeaderBlock {
  /** What each `Authorization` line holds. */
  readonly held: readonly string[]
  readonly rest: readonly string[]
}

const nameOf = (line: string): string => line.slice(0, Math.max(0, line.indexOf(':')))

function readBlock(block: string): HeaderBlock {
  const lines = block.split('\r\n')
  const isToken = (line: string): boolean => nameOf(line).toLowerCase() === 'authorization'
  const rest = lines.filter(line => line !== '' && !isToken(line))
  // One that only another reader would take for that header is no token of anybody, and never leaves.
  const misspelled = rest
    .flatMap(line => line.replaceAll('\r', '\n').split('\n'))
    .filter(line => nameOf(line).trim().toLowerCase() === 'authorization')
  return {
    held: [...lines.filter(isToken).map(line => line.slice(line.indexOf(':') + 1)), ...misspelled],
    rest: rest.filter(line => !staysWithKovo(nameOf(line).trim().toLowerCase())),
  }
}

/** The fields of a form or an address: those that hold header lines (`blockName`), and all the others. */
function splitFields(fields: URLSearchParams, blockName: string) {
  const blocks = fields.getAll(blockName).map(readBlock)
  const others = new URLSearchParams([...fields].filter(([name]) => name !== blockName))
  return {
    held: blocks.flatMap(({ held }) => held),
    rest: blocks.flatMap(({ rest }) => rest),
    others,
  }
}

/** `fields` with one block of header lines; `token`: the line that says who asks, or null. */
function withBlock(
  { rest, others }: ReturnType<typeof splitFields>,
  blockName: string,
  token: string | null,
): URLSearchParams {
  const lines = token === null ? rest : [...rest, `Authorization:Bearer ${token}`]
  const written = new URLSearchParams(others)
  if (lines.length > 0) written.set(blockName, lines.map(line => `${line}\r\n`).join(''))
  return written
}

/** The id that the first message of the answer to an opening gives the channel, `["c",<id>,…]`; null when it gives none. */
function channelIdIn(said: ReturnType<typeof readServerWords>): string | null {
  const content = said[0]?.content
  const [word, id] = Array.isArray(content) ? content : []
  return word === 'c' && typeof id === 'string' ? id : null
}

/** Why a message of a page may not leave. A field of it that Kovo does not know is not told: it is the page's own text. */
function refusedWords(words: Exclude<ReturnType<typeof readPageWords>, { kind: 'said' }>): Refusal {
  switch (words.kind) {
    case 'no_object':
      return notRead('a message that was no JSON object')
    case 'more':
      return words.field === 'writes'
        ? change('writes in the channel Listen')
        : notRead('a message with more in it than a target')
    default:
      return assertNever(words)
  }
}

export interface FirestoreRequest {
  readonly method: string
  readonly url: URL
  readonly headers: RawCallerHeaders
  readonly body: Buffer | null
}

/** An admitted read. `says`: the messages of the page in it, which only a channel has. */
export interface FirestoreCall {
  readonly read: FirestoreRead
  readonly says: readonly ListenMessage[]
}

export type FirestoreAdmission =
  | Refusal
  | { readonly kind: 'admitted'; readonly call: FirestoreCall; readonly leaving: Leaving }

/** The reads of ONE browser at the lab's Firestore, and the channels it opened there. */
export class LabFirestoreCustody implements FirestoreListening {
  readonly #browser: FirebaseBrowser['kind']
  readonly #gave: (token: string) => boolean
  readonly #channels = new Map<string, ListenChannel>()

  /** `gave`: whether the lab's sign-in service gave this browser that ID token. */
  constructor(browser: FirebaseBrowser['kind'], gave: (token: string) => boolean) {
    this.#browser = browser
    this.#gave = gave
  }

  /** Whether a request may leave, and as what. It changes nothing. */
  admit({ method, url, headers, body }: FirestoreRequest): FirestoreAdmission {
    if (this.#browser !== 'sign_in')
      return refuse("only Kovo's sign-in browser reads at the lab's Firestore")
    const call = readOf(method, url)
    if (call.kind === 'refused') return call
    if (
      [...url.searchParams.keys()].some(word =>
        TOKEN_WORDS.has(word.startsWith('$') ? word.slice(1) : word),
      )
    )
      return refuse(ELSEWHERE)
    const lines = Object.entries(headers)
    const inHeader = lines
      .filter(([name]) => name.toLowerCase() === 'authorization')
      .map(([, value]) => value)
    const query = splitFields(url.searchParams, '$httpHeaders')
    if (call.kind === 'plain') {
      const token = this.#token(inHeader, query.held)
      return token.kind === 'refused'
        ? token
        : plainRead(call, url, query, body, token.value, lines)
    }
    const form = splitFields(new URLSearchParams(body?.toString('utf8') ?? ''), 'headers')
    const inPlace = call.kind === 'opening' ? [...query.held, ...form.held] : []
    const outside = call.kind === 'opening' ? inHeader : [...inHeader, ...query.held, ...form.held]
    const token = this.#token(inPlace, outside)
    if (token.kind === 'refused') return token
    if (call.kind !== 'opening' && !this.#channels.has(call.id)) return refuse(OTHER_CHANNEL)
    const words = readPageWords(form.others)
    if (words.kind !== 'said') return refusedWords(words)
    if (call.kind === 'wait') query.others.set('CI', '1')
    const [inQuery, inForm] = form.held.length > 0 ? [null, token.value] : [token.value, null]
    const search = withBlock(query, '$httpHeaders', inQuery)
    const written = withBlock(form, 'headers', inForm)
    const searched = withBlock(form, 'headers', null)
    return {
      ...{ kind: 'admitted', call: { read: call, says: words.messages } },
      leaving: {
        path: `${url.pathname}?${search}`,
        body: body === null ? null : Buffer.from(String(written)),
        headers: toLosslessHeaderList([...originOf(lines), ...(body === null ? [] : FORM_TYPE)]),
        withPageHeaders: true,
        searched: {
          address: `?${withBlock(query, '$httpHeaders', null)}`,
          texts: [...searched].flat(),
        },
      },
    }
  }

  /** The one token that says who asks; null for a visitor. `inPlace`, `outside`: what stands where one belongs, and elsewhere. */
  #token(
    inPlace: readonly string[],
    outside: readonly string[],
  ): Refusal | { readonly kind: 'asks'; readonly value: string | null } {
    const [held, second] = [...inPlace, ...outside]
    if (second !== undefined) return refuse(TWO_TOKENS)
    if (held === undefined) return { kind: 'asks', value: null }
    if (outside.length > 0) return refuse(ELSEWHERE)
    // @syntactic-regex: wire-grammar RFC 6750 §2.1 — `Bearer` credentials
    const value = /^Bearer (\S+)$/.exec(held.trim())?.[1]
    return value !== undefined && this.#gave(value) ? { kind: 'asks', value } : refuse(NOT_GIVEN)
  }

  awaitedBy(method: string, address: string): readonly AskedTarget[] | null {
    const id = waitsIn(method, address)
    return id === null ? null : (this.#channels.get(id)?.awaited() ?? [])
  }

  awaited(): readonly AskedTarget[] {
    return [...this.#channels.values()].flatMap(channel => channel.awaited())
  }

  /** An admitted read is on its way: its answer may be overtaken by the news it asks for. */
  leaves({ read, says }: FirestoreCall): void {
    switch (read.kind) {
      case 'message':
        return this.#channels.get(read.id)?.says(says)
      case 'goodbye':
        return this.#channels.get(read.id)?.ends()
      case 'opening':
      case 'plain':
      case 'wait':
        return
      default:
        assertNever(read)
    }
  }

  /** The lab's Firestore answered `call`: from the opening on, the channel is this browser's. */
  answered({ read, says }: FirestoreCall, status: number, body: Buffer): void {
    switch (read.kind) {
      case 'opening': {
        const said = status === 200 ? readServerWords(body.toString('utf8')) : []
        const id = channelIdIn(said)
        if (id === null) return
        const channel = new ListenChannel()
        this.#channels.set(id, channel)
        channel.says(says)
        return channel.hears(said)
      }
      case 'wait':
      case 'message': {
        const channel = this.#channels.get(read.id)
        // The server knows the channel no longer: the library opens another one.
        if (status !== 200) return channel?.ends()
        return read.kind === 'wait'
          ? channel?.hears(readServerWords(body.toString('utf8')))
          : undefined
      }
      case 'plain':
      case 'goodbye':
        return
      default:
        assertNever(read)
    }
  }
}

/** Of a browser that the lab's route leads nowhere: it opens no channel there. */
export const LISTENS_NOWHERE: FirestoreListening = new LabFirestoreCustody(
  'no_account',
  () => false,
)

/** Chromium wrote it, and the server answers no page without it. */
const originOf = (lines: readonly (readonly [string, string])[]) =>
  lines.flatMap(([name, value]) =>
    name.toLowerCase() === 'origin' ? [['origin', value] as const] : [],
  )

function plainRead(
  call: Extract<FirestoreRead, { kind: 'plain' }>,
  url: URL,
  query: ReturnType<typeof splitFields>,
  body: Buffer | null,
  token: string | null,
  lines: readonly (readonly [string, string])[],
): FirestoreAdmission {
  const asked = body === null ? {} : jsonObject(body.toString('utf8'))
  if (asked === null)
    return refuse("the lab's Firestore is asked with one JSON object, and this was none")
  if ([...url.searchParams.keys(), ...Object.keys(asked)].some(ofTransaction))
    return notRead(`${call.name} in a transaction`)
  const search = String(withBlock(query, '$httpHeaders', null))
  const address = search === '' ? '' : `?${search}`
  const text = JSON.stringify(asked)
  return {
    ...{ kind: 'admitted', call: { read: call, says: [] } },
    leaving: {
      path: url.pathname + address,
      body: body === null ? null : Buffer.from(text),
      headers: toLosslessHeaderList([
        ...originOf(lines),
        ...(body === null ? [] : JSON_TYPE),
        ...(token === null ? [] : [['authorization', `Bearer ${token}`] as const]),
      ]),
      withPageHeaders: true,
      searched: { address: call.below.join('/') + address, texts: [text] },
    },
  }
}
