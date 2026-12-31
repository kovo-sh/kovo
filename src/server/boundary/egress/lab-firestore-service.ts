/**
 * What Kovo's browsers may ask of the lab's Firestore (`packages/cli/assets/lab-firestore/`), the app's own data. A page of a sign-in
 * reads its user's profile there, goes on listening for as long as it is open, and may write the account's own record until the sign-in
 * is over. A page of a scan reads and listens the same way, and may change any document, each change in its turn:
 *
 *   call                                what may pass
 *   the channel `Listen`                its opening, the messages of the page, the waiting `GET` that brings the news, the goodbye;
 *                                       a message adds or removes a target, and one with anything else in it is refused
 *   `get`, `list`, `runQuery`,          the plain reads
 *   `batchGet`, `runAggregationQuery`
 *   the channel `Write`, `commit`,      in a sign-in, with a token, until it is over: changes of documents that are the account's own,
 *   `createDocument`, `patch`           by the token's user and the document's path (`lab-firestore-changes.ts`). In a scan any,
 *                                       until the visit is over; one that does not leave is told ({@link ScanBrowser.onHeldBack})
 *   `delete`                            in a scan like the ones above; in a sign-in no document is deleted
 *   everything else                     refused by name: `batchWrite`, whatever belongs to a transaction that the server holds open.
 *                                       A transaction of the browser library is a read and then a `commit`
 *
 * Before a change leaves, its turn begins, and it is over when the answer is here (`lab-firestore-turns.ts`, `lab-vendor-route.ts`).
 *
 * Who asks is said by one ID token, in a sign-in one that the lab's sign-in service gave this very browser, in a scan one that the
 * account came with whose page it is, never that of another account of the scan. It stands in the one place its form has: the
 * field `headers` of a channel's opening (libraries of today), `$httpHeaders` in the address of one (versions 8 and 9), or the
 * header `Authorization` of a plain call. Without any the page asks as a visitor; two are refused, and so is one elsewhere. A
 * channel belongs to the browser that opened it: whatever comes after the opening names it by the id from the first answer and
 * carries no token.
 *
 * In a scan only pages of the app ask: Chromium names the page in `Origin`, and one of another site gets no answer, whatever it knows.
 *
 * The token is taken out here, the caller searches everything else of the request for secrets, and what leaves is the address,
 * form or JSON that was read, written anew. A secret cut in pieces or written in another code (base64) is not found and does leave:
 * the page is the app's own, where the password is typed, and the receiver is the lab's own server.
 * A one-time code inside a longer text is not found: it counts only as a whole value.
 * A path in another project or database leaves, and the lab's server refuses it.
 *
 * The waiting `GET` always asks for short answers (`CI=1`): the lab's route hands an answer on when it is whole, and one that lasts
 * would reach the page when it is over.
 *
 * The messages of a channel are read as the lab's server reads them, and a request in which a number has a second text is refused whole:
 * Kovo would count one of the two, and the server make the other.
 *
 * A change that left is on its way until its answer is here: Firestore makes one also when the page is gone. {@link
 * LabFirestoreCustody.changes} says whether any is, and `lab-vendor-route.ts` waits for it before the sign-in is over.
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
  type Asking,
  type FirebaseBrowser,
  type Leaving,
} from './lab-firebase-service.ts'
import {
  changeNotNow,
  readPlainChange,
  readWriteMessages,
  refusedChange,
  refusedPlainChange,
  refusedWriteMessage,
  userOf,
  WriteChannel,
  type OwnRecord,
  type PlainChange,
} from './lab-firestore-changes.ts'
import {
  holdsWords,
  ListenChannel,
  readPageWords,
  readServerWords,
  unknownToListen,
  type AskedTarget,
  type FirestoreListening,
  type PageMessage,
  type WrongWords,
} from './lab-firestore-listening.ts'
import { whyNoTurn, type AskedChange, type WhyNoTurn } from './lab-firestore-turns.ts'

type PlainRead = 'get' | 'list' | 'runQuery' | 'batchGet' | 'runAggregationQuery'
type ChannelKind = 'Listen' | 'Write'
/** `below`: the parts of the path that name the project, the database and what is read or changed, as they came. */
type FirestoreAsk =
  | { readonly kind: 'plain'; readonly name: PlainRead; readonly below: readonly string[] }
  /** `database`: its full name. */
  | ({
      readonly kind: 'change'
      readonly below: readonly string[]
      readonly database: string
    } & PlainChange)
  | { readonly kind: 'opening'; readonly channel: ChannelKind }
  /** `id`: the channel's; `has`: up to where the page says that it has the news. */
  | {
      readonly kind: 'message' | 'wait' | 'goodbye'
      readonly channel: ChannelKind
      readonly id: string
      readonly has: number
    }

type Refusal = { readonly kind: 'refused'; readonly reason: string }

/** What no page may ask: another change than those above, by its name, or anything else. `what`: null when Kovo does not know it. */
type Never =
  | { readonly kind: 'other_change'; readonly what: string }
  | { readonly kind: 'other'; readonly what: string | null }

/** Whether a request to one of the lab's own Firebase services is one to its Firestore. */
export const asksFirestore = ({ hostname }: URL): boolean => hostname === FIRESTORE_HOST

/** The browsers whose pages may ask at all. */
type AskingBrowser = Exclude<FirebaseBrowser['kind'], 'no_account'>

const UNKNOWN: Never = { kind: 'other', what: null }
const other = (what: string): Never => ({ kind: 'other', what })

const NO_FAULT = 'and that is no fault of the app'

/** Why a page of a scan may not make the change `what`, whatever it is about. */
const unknownInScan = (what: string): string =>
  `Kovo lets a page change documents in Firestore during a scan, and this was a change that it does not know (${what}): it was not ` +
  `sent, ${NO_FAULT}`

function refusedIn(browser: AskingBrowser, { kind, what }: Never): Refusal {
  const isScan = browser === 'scan'
  if (kind === 'other_change') return isScan ? refuse(unknownInScan(what)) : refusedChange(what)
  const may = isScan
    ? 'read, listen and change documents in Firestore during a scan'
    : "read, listen and write the account's own record in Firestore during a sign-in"
  return refuse(`Kovo lets a page only ${may}, and this was ${what ?? 'no call that Kovo knows'}`)
}

/** What a `POST` with `word` after the colon asks. A word that Kovo does not know is not told: it is the page's own text. */
function callOf(word: string): PlainRead | 'commit' | Never {
  switch (word) {
    case 'runQuery':
    case 'batchGet':
    case 'runAggregationQuery':
    case 'commit':
      return word
    case 'batchWrite':
    case 'write':
    // A page begins one to save something in it.
    case 'beginTransaction':
      return { kind: 'other_change', what: word }
    case 'rollback':
    case 'listCollectionIds':
    case 'partitionQuery':
    case 'listen':
      return other(word)
    default:
      return UNKNOWN
  }
}

function channelAsk(
  channel: ChannelKind,
  method: string,
  query: URLSearchParams,
): FirestoreAsk | Never {
  const [id, second] = query.getAll('SID')
  if (second !== undefined) return UNKNOWN
  if (id === undefined) return method === 'POST' ? { kind: 'opening', channel } : UNKNOWN
  if (method !== 'GET' && method !== 'POST') return UNKNOWN
  const has = Number(query.get('AID'))
  if (query.get('TYPE') === 'terminate') return { kind: 'goodbye', channel, id, has }
  return { kind: method === 'GET' ? 'wait' : 'message', channel, id, has }
}

/** What a request asks, or why it may not. A path is read as the lab's server reads it. */
function askOf(method: string, { pathname, searchParams }: URL): FirestoreAsk | Never {
  const parts = pathname.split('/')
  const [, service, kind, tail, ...more] = parts
  if (service === 'google.firestore.v1.Firestore' && tail === 'channel' && more.length === 0)
    return kind === 'Listen' || kind === 'Write' ? channelAsk(kind, method, searchParams) : UNKNOWN
  const [, version, projects, project, databases, database, ...rest] = parts
  if (version !== 'v1' || projects !== 'projects' || databases !== 'databases') return UNKNOWN
  // Only a POST has a word after a colon; elsewhere the colon belongs to the name of a document.
  const last = rest.at(-1) ?? ''
  const colon = method === 'POST' ? last.lastIndexOf(':') : -1
  const [documents, ...ids] = colon < 0 ? rest : [...rest.slice(0, -1), last.slice(0, colon)]
  if (!project || !database || documents !== 'documents') return UNKNOWN
  const below = [project, database, ...ids]
  const plain = (name: PlainRead) => ({ kind: 'plain', name, below }) as const
  const change = (name: PlainChange['name']) =>
    ({
      kind: 'change',
      name,
      below,
      ids,
      database: `projects/${project}/databases/${database}`,
    }) as const
  switch (method) {
    case 'GET':
      if (ids.length === 0) return UNKNOWN
      return plain(ids.length % 2 === 0 ? 'get' : 'list')
    case 'POST': {
      if (colon < 0) return change('createDocument')
      const known = callOf(last.slice(colon + 1))
      if (typeof known !== 'string') return known
      return known === 'commit' ? change(known) : plain(known)
    }
    case 'PATCH':
      return change('patch')
    case 'DELETE':
      return change('delete')
    default:
      return UNKNOWN
  }
}

const isNever = (ask: FirestoreAsk | Never): ask is Never =>
  ask.kind === 'other' || ask.kind === 'other_change'

/** The same for one kind of browser: in a sign-in no document is deleted. */
const askedBy = (browser: AskingBrowser, ask: FirestoreAsk | Never): FirestoreAsk | Never =>
  browser === 'sign_in' && ask.kind === 'change' && ask.name === 'delete'
    ? { kind: 'other_change', what: ask.name }
    : ask

/** The change that is asked for, by its name, or null. To wait in a channel for changes and to leave it changes nothing. */
function changeIn(ask: FirestoreAsk): string | null {
  switch (ask.kind) {
    case 'change':
      return ask.name
    case 'opening':
    case 'message':
      return ask.channel === 'Write' ? 'Write' : null
    case 'plain':
    case 'wait':
    case 'goodbye':
      return null
    default:
      return assertNever(ask)
  }
}

/** What a request of a sign-in page to the lab's Firestore is by its address alone. A refused one never gets there. */
export function askedAtFirestore(
  method: string,
  url: URL,
): { readonly kind: 'read' | 'change' } | Refusal {
  const ask = askedBy('sign_in', askOf(method, url))
  if (isNever(ask)) return refusedIn('sign_in', ask)
  return { kind: changeIn(ask) === null ? 'read' : 'change' }
}

/** The channel in which a request is the `GET` that waits for news, or null when it is none. */
function waitsIn(method: string, address: string): string | null {
  const url = URL.parse(address)
  if (url === null || !asksFirestore(url)) return null
  const ask = askOf(method, url)
  return ask.kind === 'wait' ? ask.id : null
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

const notItsOwn = (browser: AskingBrowser): string =>
  browser === 'scan'
    ? 'the token in it was not an ID token of the account whose page this is'
    : "the token in it was not an ID token that the lab's Firebase sign-in service had given this browser"
const OTHER_SITE = "the page was not the app's, and only the app's pages read its data"
const TWO_TOKENS = 'it had more than one token, and nobody can tell which of them counts'
const ELSEWHERE = "it had a token outside the one place where the lab's Firestore reads one"
const WRITE_CHANNEL = '/google.firestore.v1.Firestore/Write/channel'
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

function wrongWords(why: WrongWords): Never {
  switch (why) {
    case 'no_object':
      return other('a message that was no JSON object')
    case 'more':
      return other('a message with more in it than a target')
    case 'two_texts':
      return other('a message whose number had another text')
    case 'not_whole':
      return other('a request without all of its messages')
    default:
      return assertNever(why)
  }
}
/** What a message in the channel `Listen` is besides. A field that Kovo does not know is not told: it is the page's own text. */
function notListening(messages: readonly PageMessage[]): Never | null {
  if (messages.some(({ said }) => Object.hasOwn(said, 'writes')))
    return { kind: 'other_change', what: 'writes in the channel Listen' }
  return messages.some(unknownToListen) ? wrongWords('more') : null
}

export interface FirestoreRequest {
  readonly method: string
  readonly url: URL
  readonly headers: RawCallerHeaders
  readonly body: Buffer | null
}

/**
 * An admitted request. `says`: the messages of the page in it, which only a channel has; `user`: whose token stood in it, or null;
 * `change`: what it changes, or null.
 */
export interface FirestoreCall {
  readonly ask: FirestoreAsk
  readonly says: readonly PageMessage[]
  readonly user: string | null
  readonly change: AskedChange | null
}

/** Of the changes that left: whether each has its answer, some do not yet, or one never will. */
export type ChangesUnderWay = 'none' | 'under_way' | 'lost'

export type FirestoreAdmission =
  | Refusal
  | { readonly kind: 'admitted'; readonly call: FirestoreCall; readonly leaving: Leaving }

/** Whatever ONE browser asks at the lab's Firestore, and the channels it opened there. */
export class LabFirestoreCustody implements FirestoreListening {
  readonly #browser: FirebaseBrowser
  readonly #isIdToken: (token: string) => boolean
  readonly #listens = new Map<string, ListenChannel>()
  readonly #writes = new Map<string, WriteChannel>()
  /** Plain changes that left and have no answer yet. */
  readonly #changing = new Set<FirestoreCall>()
  /** The waits for news that left and have no answer yet. */
  readonly #waiting = new Set<FirestoreCall>()
  /** The addresses with which Kovo itself listens. */
  readonly #listensItself = new WeakSet<URL>()
  /** The refusals that the scan was told of in words of their own. */
  readonly #told = new WeakSet<Refusal>()
  /** One of the changes left, and nobody will ever hear what became of it. */
  #lost = false
  /** `closing`: no new change leaves, and each that was on its way still does. `over`: nothing changes any more. */
  #changesAre: 'open' | 'closing' | 'over' = 'open'

  /** `isIdToken`: whether a text is an ID token of the account in this browser. */
  constructor(browser: FirebaseBrowser, isIdToken: (token: string) => boolean) {
    this.#browser = browser
    this.#isIdToken = isIdToken
  }

  /** Whether a request may leave, and as what. It changes nothing. `hidden`: whether a text holds a secret. */
  admit(
    request: FirestoreRequest,
    hidden: (text: string) => boolean,
    asking: Asking,
  ): FirestoreAdmission {
    const browser = this.#browser
    if (browser.kind === 'no_account')
      return refuse(
        "only a page that Kovo signs in with and the app's pages in a scan read at the lab's Firestore",
      )
    const lines = Object.entries(request.headers)
    if (browser.kind === 'scan' && !originOf(lines).some(([, origin]) => browser.isApp(origin)))
      return refuse(OTHER_SITE)
    const admission = this.#read(browser.kind, request, hidden, asking)
    if (admission.kind === 'admitted' || this.#told.has(admission)) return admission
    const ask = askOf(request.method, request.url)
    if (!isNever(ask) && changeIn(ask) !== null) this.changeHeldBack(admission.reason)
    return admission
  }

  /** Tells the scan of a change of the app's page that does not leave, for a reason that would stop a read too. */
  changeHeldBack(reason: string): void {
    if (this.#browser.kind === 'scan')
      this.#browser.onHeldBack(
        `Kovo did not send a change that the page wanted to make in Firestore: ${reason}`,
      )
  }

  /** {@link admit} for a browser and a page that may ask at all. */
  #read(
    kind: AskingBrowser,
    { method, url, headers, body }: FirestoreRequest,
    hidden: (text: string) => boolean,
    asking: Asking,
  ): FirestoreAdmission {
    const lines = Object.entries(headers)
    const ask = askedBy(kind, askOf(method, url))
    if (isNever(ask)) return this.#never(ask)
    if (changeIn(ask) !== null && !this.#mayChange(asking))
      return kind === 'scan' ? this.notBegun('', 'over') : refuse(changeNotNow('after'))
    if (
      [...url.searchParams.keys()].some(word =>
        TOKEN_WORDS.has(word.startsWith('$') ? word.slice(1) : word),
      )
    )
      return refuse(ELSEWHERE)
    const inHeader = lines
      .filter(([name]) => name.toLowerCase() === 'authorization')
      .map(([, value]) => value)
    const query = splitFields(url.searchParams, '$httpHeaders')
    if (ask.kind === 'plain' || ask.kind === 'change') {
      const token = this.#token(kind, inHeader, query.held)
      if (token.kind === 'refused') return token
      const called = plainCall(kind, ask, url, query, body, token.value, lines, hidden)
      return called.kind === 'other' || called.kind === 'other_change'
        ? this.#never(called)
        : called
    }
    const form = splitFields(new URLSearchParams(body?.toString('utf8') ?? ''), 'headers')
    const inPlace = ask.kind === 'opening' ? [...query.held, ...form.held] : []
    const outside = ask.kind === 'opening' ? inHeader : [...inHeader, ...query.held, ...form.held]
    const token = this.#token(kind, inPlace, outside)
    if (token.kind === 'refused') return token
    const known = ask.channel === 'Write' ? this.#writes : this.#listens
    if (ask.kind !== 'opening' && !known.has(ask.id)) return refuse(OTHER_CHANNEL)
    const words = readPageWords(form.others)
    const besides = ask.channel === 'Listen' ? notListening(words.messages) : null
    if (besides !== null) return this.#never(besides)
    const isSilent = ask.kind === 'goodbye' || ask.kind === 'wait'
    if (isSilent && [form.others, url.searchParams].some(holdsWords))
      return this.#never(other(`a ${ask.kind} with something of a message in it`))
    if (!isSilent && words.kind === 'wrong') return this.#never(wrongWords(words.why))
    if (ask.kind !== 'opening' && this.#channel(ask.id)?.contradicts(words.messages))
      return this.#never(wrongWords('two_texts'))
    const user =
      ask.kind === 'opening' ? userOf(token.value) : (this.#writes.get(ask.id)?.user ?? null)
    const change =
      ask.channel === 'Write' ? changeInWrite(kind, ask, words.messages, user, hidden) : null
    if (change !== null && 'kind' in change)
      return change.kind === 'refused' ? change : this.#never(change)
    // A page gets an answer when it is whole, so it has to be short.
    if (ask.kind === 'wait' && !this.#listensItself.has(url)) query.others.set('CI', '1')
    const said = words.kind === 'said' ? { ...form, others: words.form } : form
    const [inQuery, inForm] = form.held.length > 0 ? [null, token.value] : [token.value, null]
    const search = withBlock(query, '$httpHeaders', inQuery)
    const written = withBlock(said, 'headers', inForm)
    const searched = withBlock(said, 'headers', null)
    return {
      ...{ kind: 'admitted', call: { ask, says: words.messages, user, change } },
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

  /** Why a change, ` in <place>` or nothing, does not leave now. One that a page of a scan wanted is told. */
  notBegun(told: string, why: WhyNoTurn): Refusal {
    const browser = this.#browser
    if (browser.kind !== 'scan')
      return refuse(
        `${whyNoTurn(why)}, so the change${told} was not sent; the page may be waiting for it`,
      )
    const refusal = refuse(
      `Kovo did not send a change that the page wanted to make${told} in Firestore: ${whyNoTurn(why)}. A button that ` +
        `makes it does nothing here, ${NO_FAULT}`,
    )
    browser.onHeldBack(refusal.reason)
    this.#told.add(refusal)
    return refusal
  }

  /** Why what no page may ask does not leave. A change that a page of a scan wanted is told. */
  #never(never: Never): Refusal {
    const browser = this.#browser
    const refusal = refusedIn(browser.kind === 'scan' ? 'scan' : 'sign_in', never)
    if (browser.kind === 'scan' && never.kind === 'other_change') {
      browser.onHeldBack(refusal.reason)
      this.#told.add(refusal)
    }
    return refusal
  }

  /** The one token that says who asks; null for a visitor. `inPlace`, `outside`: what stands where one belongs, and elsewhere. */
  #token(
    browser: AskingBrowser,
    inPlace: readonly string[],
    outside: readonly string[],
  ): Refusal | { readonly kind: 'asks'; readonly value: string | null } {
    const [held, second] = [...inPlace, ...outside]
    if (second !== undefined) return refuse(TWO_TOKENS)
    if (held === undefined) return { kind: 'asks', value: null }
    if (outside.length > 0) return refuse(ELSEWHERE)
    // @syntactic-regex: wire-grammar RFC 6750 §2.1 — `Bearer` credentials
    const value = /^Bearer (\S+)$/.exec(held.trim())?.[1]
    return value !== undefined && this.#isIdToken(value)
      ? { kind: 'asks', value }
      : refuse(notItsOwn(browser))
  }

  #channel(id: string): ListenChannel | WriteChannel | undefined {
    return this.#listens.get(id) ?? this.#writes.get(id)
  }

  awaitedBy(method: string, address: string): readonly AskedTarget[] | null {
    const id = waitsIn(method, address)
    return id === null ? null : (this.#channel(id)?.awaited() ?? [])
  }

  onlyListens(method: string, address: string): boolean {
    const id = waitsIn(method, address)
    if (id === null) return false
    const channel = this.#channel(id)
    if (channel === undefined) return true
    const isWaiting = [...this.#waiting].some(({ ask }) => ask.kind === 'wait' && ask.id === id)
    return isWaiting && channel.awaited().length === 0
  }

  awaited(): readonly AskedTarget[] {
    return [...this.#listens.values(), ...this.#writes.values()].flatMap(one => one.awaited())
  }

  changes(): ChangesUnderWay {
    if (this.#lost) return 'lost'
    const isUnderWay = [...this.#writes.values()].some(channel => channel.changes())
    return isUnderWay || this.#changing.size > 0 ? 'under_way' : 'none'
  }

  #mayChange(asking: Asking): boolean {
    switch (this.#changesAre) {
      case 'open':
        return true
      case 'closing':
        return asking === 'again'
      case 'over':
        return false
      default:
        return assertNever(this.#changesAre)
    }
  }

  /** The messages with a change in `call`, by a name that stays the same when the page says one again. None for a plain call. */
  changesIn({ ask, says }: FirestoreCall): string[] {
    if (ask.kind !== 'message') return []
    return says.flatMap(({ number, said }) =>
      number === null || said.writes === undefined ? [] : [`${ask.id} ${number}`],
    )
  }

  /** Whether each change in `call` has its answer, or never will: nothing of it is made any more. */
  hasAnswered(call: FirestoreCall): boolean {
    const { ask, says } = call
    return ask.kind === 'message'
      ? (this.#writes.get(ask.id)?.hasAnswered(says) ?? true)
      : !this.#changing.has(call)
  }

  /** Whether the server still makes a change in `call` and tells it, although the page is gone. */
  willAnswer(call: FirestoreCall): boolean {
    const { ask, says } = call
    return ask.kind === 'message'
      ? (this.#writes.get(ask.id)?.willAnswer(says) ?? false)
      : this.#changing.has(call)
  }

  /** From now on no new change leaves. */
  closeChanges(): void {
    if (this.#changesAre === 'open') this.#changesAre = 'closing'
  }

  /** From now on nothing changes. */
  endChanges(): void {
    this.#changesAre = 'over'
  }

  /** Whether a goodbye has to wait: the server would tell nobody any more what became of a change that is on its way. */
  isTooEarly({ ask }: FirestoreCall): boolean {
    return ask.kind === 'goodbye' && (this.#writes.get(ask.id)?.changes() ?? false)
  }

  /** The requests that ask for the answers nobody listens for: the page went away, is about to say goodbye, or is slow to ask. */
  unheard(): URL[] {
    return [...this.#writes].flatMap(([id, channel]) => {
      const query = channel.unheard()
      if (query === null) return []
      query.set('SID', id)
      const url = new URL(`https://${FIRESTORE_HOST}${WRITE_CHANNEL}?${query}`)
      this.#listensItself.add(url)
      return [url]
    })
  }

  /** Whether a page listens now in the channel in which Kovo is about to, with `url`: the server tells only the last one that asks. */
  isHeard(url: URL): boolean {
    const id = this.#listensItself.has(url) ? url.searchParams.get('SID') : null
    return id !== null && (this.#writes.get(id)?.othersWait() ?? false)
  }

  /** The answer to `call` has begun, and `soFar` is there of it. */
  hears({ ask }: FirestoreCall, soFar: string): void {
    if (ask.kind === 'wait') this.#channel(ask.id)?.hears(readServerWords(soFar))
  }

  /** An admitted request is on its way: its answer may be overtaken by the news it asks for. */
  leaves(call: FirestoreCall): void {
    const { ask, says } = call
    switch (ask.kind) {
      case 'message':
        this.#writes.get(ask.id)?.confirms(ask.has)
        return this.#channel(ask.id)?.says(says)
      case 'goodbye':
        return this.#channel(ask.id)?.ends()
      case 'change':
        return void this.#changing.add(call)
      case 'wait':
        this.#waiting.add(call)
        this.#writes.get(ask.id)?.confirms(ask.has)
        return this.#writes.get(ask.id)?.waitBegins()
      case 'opening':
      case 'plain':
        return
      default:
        assertNever(ask)
    }
  }

  /** `call` got no answer. `left`: whether it may have reached the server. */
  unanswered(call: FirestoreCall, left: boolean): void {
    const { ask, says } = call
    this.#waiting.delete(call)
    if (this.#changing.delete(call) && left) this.#lost = true
    if (ask.kind === 'wait') this.#writes.get(ask.id)?.waitEnds()
    // One that left may have arrived, and then the channel tells its answer.
    if (ask.kind === 'message') this.#writes.get(ask.id)?.ended(says, left ? 'maybe' : 'no')
  }

  /** Kovo asked with `url`, and nobody can ask any more what became of the changes in that channel. */
  cannotHear({ searchParams }: URL): void {
    this.#lost = true
    this.#writes.get(searchParams.get('SID') ?? '')?.isUnheard()
  }

  /** The lab's Firestore answered `call`: from the opening on, the channel is this browser's. */
  answered(call: FirestoreCall, status: number, body: Buffer): void {
    const { ask, says, user } = call
    this.#waiting.delete(call)
    switch (ask.kind) {
      case 'opening': {
        const said = status === 200 ? readServerWords(body.toString('utf8')) : []
        const id = channelIdIn(said)
        if (id === null) return
        if (ask.channel === 'Write') {
          const channel = new WriteChannel(user)
          this.#writes.set(id, channel)
          channel.says(says)
          channel.ended(says, 'yes')
          return channel.hears(said)
        }
        const channel = new ListenChannel()
        this.#listens.set(id, channel)
        channel.says(says)
        return channel.hears(said)
      }
      case 'wait':
      case 'message': {
        const writes = this.#writes.get(ask.id)
        const channel = this.#listens.get(ask.id) ?? writes
        if (ask.kind === 'wait') writes?.waitEnds()
        // The server takes all messages of a request, or none.
        else writes?.ended(says, status === 200 ? 'yes' : 'no')
        if (status === 200)
          return ask.kind === 'wait'
            ? channel?.hears(readServerWords(body.toString('utf8')))
            : undefined
        // The server knows the channel no longer: the library opens another one. Nobody hears what became of a change before that.
        if (writes?.changes()) this.#lost = true
        return channel?.ends()
      }
      case 'change':
        return void this.#changing.delete(call)
      case 'plain':
      case 'goodbye':
        return
      default:
        assertNever(ask)
    }
  }
}

/** Of a browser that the lab's route leads nowhere: it opens no channel there. */
export const LISTENS_NOWHERE: FirestoreListening = new LabFirestoreCustody(
  { kind: 'no_account' },
  () => false,
)

/** Chromium wrote it, and the server answers no page without it. */
const originOf = (lines: readonly (readonly [string, string])[]) =>
  lines.flatMap(([name, value]) =>
    name.toLowerCase() === 'origin' ? [['origin', value] as const] : [],
  )

/** What the messages of a request in the channel `Write` change, null when nothing, or why they may not leave. */
function changeInWrite(
  browser: AskingBrowser,
  { kind }: Exclude<FirestoreAsk, { kind: 'plain' | 'change' }>,
  messages: readonly PageMessage[],
  user: string | null,
  hidden: OwnRecord['hidden'],
): AskedChange | Refusal | Never | null {
  const place = kind === 'opening' ? 'opening' : 'later'
  if (browser === 'sign_in') {
    if (user === null) return refuse(changeNotNow('before'))
    for (const { said } of messages) {
      const why = refusedWriteMessage(said, { user, hidden }, place)
      if (why !== null) return why
    }
  }
  return knownChange(readWriteMessages(messages, place, hidden))
}

/** A change as it was read; what could not be read of it leaves in no browser. */
const knownChange = <Change extends AskedChange | null>(
  read: Change | { readonly unknown: string },
): Change | Never =>
  read !== null && 'unknown' in read ? { kind: 'other_change', what: read.unknown } : read

function plainCall(
  browser: AskingBrowser,
  ask: Extract<FirestoreAsk, { kind: 'plain' | 'change' }>,
  url: URL,
  query: ReturnType<typeof splitFields>,
  body: Buffer | null,
  token: string | null,
  lines: readonly (readonly [string, string])[],
  hidden: OwnRecord['hidden'],
): FirestoreAdmission | Never {
  const asked = body === null ? {} : jsonObject(body.toString('utf8'))
  if (asked === null)
    return refuse("the lab's Firestore is asked with one JSON object, and this was none")
  if ([...url.searchParams.keys(), ...Object.keys(asked)].some(ofTransaction))
    return {
      kind: browser === 'scan' && ask.kind === 'change' ? 'other_change' : 'other',
      what: `${ask.name} in a transaction`,
    }
  const user = userOf(token)
  if (ask.kind === 'change' && browser === 'sign_in') {
    if (user === null) return refuse(changeNotNow('before'))
    const why = refusedPlainChange(ask, url.searchParams, asked, { user, hidden })
    if (why !== null) return why
  }
  const change =
    ask.kind === 'change'
      ? knownChange(readPlainChange(ask, url.searchParams, asked, hidden))
      : null
  if (change !== null && 'kind' in change) return change
  const search = String(withBlock(query, '$httpHeaders', null))
  const address = search === '' ? '' : `?${search}`
  const text = JSON.stringify(asked)
  return {
    ...{ kind: 'admitted', call: { ask, says: [], user, change } },
    leaving: {
      path: url.pathname + address,
      body: body === null ? null : Buffer.from(text),
      headers: toLosslessHeaderList([
        ...originOf(lines),
        ...(body === null ? [] : JSON_TYPE),
        ...(token === null ? [] : [['authorization', `Bearer ${token}`] as const]),
      ]),
      withPageHeaders: true,
      searched: { address: ask.below.join('/') + address, texts: [text] },
    },
  }
}
