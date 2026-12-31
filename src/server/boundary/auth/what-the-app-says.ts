/**
 * What the check page of a persona says about whoever is signed in, in the app's own words: every value of its JSON (or text of
 * its page) that stays the same each time the account asks and that nobody gets signed out, and the address the page led to.
 * Kovo knows no field name and no role word: it marks only what names the account itself, and `kovo persona test` compares the
 * answers of several accounts with each other (`packages/cli/src/persona-app-says.mjs`). Shown to a reader, never evidence.
 */
import { createHash } from 'node:crypto'
import { decodeHtmlCharRefs } from '../../core/http/html-char-refs.ts'
import { htmlDomTokens } from '../../core/http/html-dom-codec.ts'
import type { ResolvedPersona } from '../custody/vault.ts'
import { readRecord } from '../transport/persona-self-principal.ts'
import { bearerCredentialValue, isTokenLike, percentDecoded } from './credential-values.ts'
import type { AppFact, AppSays } from './app-fact.ts'
import type { AnswersSeen, CheckAnswer } from './signed-out-differential.ts'

/** An entry of a list, or a row of a page's table, that is not about the account. */
interface Stranger {
  /** It has an address, so it is somebody and not something. */
  readonly isPerson: boolean
}

interface Value {
  /** The keys that lead to it in a JSON answer; null for a text of a page. */
  readonly path: readonly string[] | null
  readonly text: string
  /** The entry it stands in, when that one is not about the account. */
  readonly of: Stranger | null
}

/** Whether a text of the answer names the account. */
type Names = (text: string) => boolean

const isObject = (json: unknown): json is object => typeof json === 'object' && json !== null

/** Every plain value in `json`, as text. */
const textsIn = (json: unknown): string[] =>
  isObject(json)
    ? Object.values(json).flatMap(textsIn)
    : json === null || json === ''
      ? []
      : [String(json)]

/** The plain fields of a record, without its id and its dates: every record has those. */
const fieldsOf = (record: object): string[] =>
  Object.entries(record)
    .filter(([key, value]) => key !== 'id' && !isObject(value) && !isInstant(String(value)))
    .map(([key]) => key)

/** The fields of the account's own record; null where no record is known to be the account's. */
type OwnFields = readonly string[] | null

/** The fields of each record in `json` that names the account itself; one in a list there is an entry, not the account's. */
function ownFields(json: unknown, names: Names): OwnFields {
  if (!isObject(json) || Array.isArray(json)) return null
  const values = Object.values(json)
  const isOwn = values.some(value => !isObject(value) && textsIn(value).some(names))
  const found = [isOwn ? fieldsOf(json) : null, ...values.map(value => ownFields(value, names))]
  const known = found.filter(fields => fields !== null)
  return known.length === 0 ? null : known.flat()
}

/** The user's id where `readRecord` reads it, at the top or in the one object that the answer wraps, and the fields beside it. */
function recordWithId(body: string, mediaType: string): { id: Value; fields: string[] } | null {
  if (readRecord(body, mediaType) === null) return null
  const json = JSON.parse(body) as Record<string, unknown>
  const [[key, inner] = ['', null], ...others] = Object.entries(json)
  const [path, record] =
    others.length === 0 && isObject(inner)
      ? [[key, 'id'], inner as Record<string, unknown>]
      : [['id'], json]
  return { id: { path, text: String(record.id), of: null }, fields: fieldsOf(record) }
}

// @syntactic-regex: rfc RFC 5321 §4.1.2 Mailbox
const MAILBOX = /^[^\s@/]+@[^\s@/]+$/
/** An address of somebody; the broker shows the sign-in name of another account as its placeholder. */
const isAddress = (text: string): boolean => MAILBOX.test(text) || text.includes('[persona:')

/**
 * The stranger that `entry` is, which does not name the account; null for what the account has, such as a role or a
 * membership. Only the account's record (`own`: its fields) can have such a thing, and an entry with an address, or with two
 * fields of that record, is another one of its kind. A plain text is a stranger only as an address.
 */
function strangerOf(entry: unknown, own: OwnFields): Stranger | null {
  const isPerson = textsIn(entry).some(isAddress)
  if (isPerson || !isObject(entry)) return isPerson ? { isPerson } : null
  if (own === null) return { isPerson }
  const shared = fieldsOf(entry).filter(field => own.includes(field))
  return shared.length > 1 ? { isPerson } : null
}

/**
 * Every value of a JSON answer with its place; the items of a list share the place of the list. Where one entry of a list names
 * the account, the others are strangers. `own`: the fields of the account's record around it.
 */
function jsonValues(
  json: unknown,
  path: readonly string[],
  names: Names,
  own: OwnFields,
  of: Stranger | null = null,
): Value[] {
  if (!isObject(json)) return textsIn(json).map(text => ({ path, text, of }))
  if (!Array.isArray(json))
    return Object.entries(json).flatMap(([key, value]) =>
      jsonValues(value, [...path, key], names, own, of),
    )
  if (of !== null) return json.flatMap(entry => jsonValues(entry, path, names, own, of))
  const named = json.map(entry => textsIn(entry).some(names))
  return json.flatMap((entry, at) => {
    if (named[at]) return jsonValues(entry, path, names, ownFields(entry, names))
    const stranger = named.includes(true)
      ? { isPerson: textsIn(entry).some(isAddress) }
      : strangerOf(entry, own)
    return jsonValues(entry, path, names, own, stranger)
  })
}

/** A link or a button, with the texts in it. */
interface Pressable {
  readonly name: string
  readonly texts: string[]
}

interface PageText {
  readonly text: string
  /** The link or button it stands in. */
  readonly within: Pressable | null
}

/** A text of a page, or a table or list in it: what each row or item holds. `cell`: which one of its row it stands in. */
type PageNode = (PageText | { readonly entries: PageNode[][] }) & { readonly cell: number }

// @syntactic-regex: lexer HTML Standard 4.5.1 and 4.10.6 — the link and button elements
const PRESSABLES: ReadonlySet<string> = new Set(['a', 'button'])

/** HTML's elements with entries, and their entries: `true` for those of a table, `false` for those of a list. */
// @syntactic-regex: lexer HTML Standard 4.9 and 4.4 — the table and list elements
const LISTS: ReadonlyMap<string, boolean> = new Map([
  ['table', true],
  ['ul', false],
  ['ol', false],
  ['menu', false],
])
// @syntactic-regex: lexer HTML Standard 4.9.8 and 4.4.8 — the row and list item elements
const ENTRIES: ReadonlyMap<string, boolean> = new Map([
  ['tr', true],
  ['li', false],
])

// @syntactic-regex: lexer HTML Standard 4.9.9 and 4.9.10 — the table cell elements
const CELLS: ReadonlySet<string> = new Set(['td', 'th'])

/**
 * The texts of a page, with its tables and lists. An entry ends where the next one starts, as HTML has it: its end tag may be
 * left out. A tag of the other kind than the innermost open list says nothing.
 */
function pageNodes(html: string): PageNode[] {
  const page: PageNode[] = []
  const open: {
    readonly isTable: boolean
    readonly entries: PageNode[][]
    readonly around: PageNode[]
    /** How many cells of the row have started. */
    cell: number
  }[] = []
  let into = page
  let within: Pressable | null = null
  const add = (raw: string) => {
    for (const part of raw.split('\n')) {
      const text = decodeHtmlCharRefs(part, 'text').trim()
      if (text === '') continue
      into.push({ text, within, cell: open.at(-1)?.cell ?? 0 })
      within?.texts.push(text)
    }
  }
  for (const token of htmlDomTokens(html).tokens) {
    if (token.inTemplate || token.kind === 'comment') continue
    if (token.kind === 'text') add(token.raw)
    else if (token.kind === 'rawText') {
      if (token.name === 'title') add(token.text)
    } else {
      const isStart = token.kind === 'startTag'
      if (PRESSABLES.has(token.name)) {
        if (isStart) within = { name: token.name, texts: [] }
        else if (within?.name === token.name) within = null
        continue
      }
      const list = LISTS.get(token.name)
      if (list !== undefined && isStart) {
        const entries: PageNode[][] = []
        into.push({ entries, cell: open.at(-1)?.cell ?? 0 })
        open.push({ isTable: list, entries, around: into, cell: 0 })
        continue
      }
      const inner = open.at(-1)
      if (inner?.isTable && isStart && CELLS.has(token.name)) inner.cell += 1
      if (inner === undefined || inner.isTable !== (list ?? ENTRIES.get(token.name))) continue
      into = inner.around
      within = null
      if (list !== undefined) open.pop()
      else if (isStart) {
        inner.entries.push((into = []))
        inner.cell = 0
      }
    }
  }
  return page
}

const textsOf = (nodes: readonly PageNode[]): PageText[] =>
  nodes.flatMap(node => ('text' in node ? [node] : node.entries.flatMap(textsOf)))

/** The texts of a row or item, each with its place: the cell, and which text of that cell it is. */
function placedTexts(entry: readonly PageNode[]): (PageText & { readonly place: string })[] {
  const inCell = new Map<number, number>()
  return entry.flatMap(node =>
    textsOf([node]).map(text => {
      const at = inCell.get(node.cell) ?? 0
      inCell.set(node.cell, at + 1)
      return { ...text, place: `${node.cell}.${at}` }
    }),
  )
}

/**
 * Tells which links and buttons differ from row to row, such as a role that opens a menu: another row has the same element with
 * another text in the same place. What is the same in every row ("Edit") is only something to press.
 */
function differingPressables(rows: readonly ReturnType<typeof placedTexts>[]) {
  const textsAt = new Map<string, Set<string>>()
  const keyOf = (place: string, { name }: Pressable) => `${name} ${place}`
  for (const { text, within, place } of rows.flat()) {
    if (within === null) continue
    const key = keyOf(place, within)
    textsAt.set(key, (textsAt.get(key) ?? new Set()).add(oneLine(text)))
  }
  return (place: string, within: Pressable): boolean =>
    (textsAt.get(keyOf(place, within))?.size ?? 0) > 1
}

/**
 * Every text of a page. Where one row or item of a table or list names the account and says more of it, such as its role, the
 * others are strangers; where none names it, all of them are once two have an address. A row or item with only the account's
 * name, or a label and that ("Email", then its address), leaves the role to the others: they are about the account too, unless
 * they have an address of their own. A link or a button beside the name ("Edit") is something to press and says nothing of the
 * account; one that has the name in it does, and so does one that differs from row to row.
 */
function pageValues(nodes: readonly PageNode[], names: Names, of: Stranger | null = null): Value[] {
  return nodes.flatMap(node => {
    if ('text' in node) return [{ path: null, text: node.text, of }]
    const { entries } = node
    if (of !== null) return entries.flatMap(entry => pageValues(entry, names, of))
    const texts = entries.map(placedTexts)
    const differs = differingPressables(texts)
    const named = texts.map(entry => entry.some(({ text }) => names(text)))
    const people = texts.map(
      (entry, at) =>
        !named[at] && entry.some(({ text }) => oneLine(text).split(' ').some(isAddress)),
    )
    const onlyNamesIt = texts.every((entry, at) => {
      if (!named[at]) return true
      const [, ...rest] = entry.filter(
        ({ within, place }) =>
          within === null || within.texts.some(names) || differs(place, within),
      )
      return rest.every(({ text }) => names(text))
    })
    const hasOwn = named.includes(true)
    const othersAreStrangers = hasOwn ? !onlyNamesIt : people.filter(Boolean).length > 1
    return entries.flatMap((entry, at) => {
      const isPerson = people[at] === true
      const isStranger = !named[at] && (othersAreStrangers || (hasOwn && isPerson))
      return pageValues(entry, names, isStranger ? { isPerson } : null)
    })
  })
}

/** `byId`: the fields of the record that has the user's id, which is the account's where no record names the account. */
function valuesOf(text: string, names: Names, byId: OwnFields): Value[] {
  const start = text.trimStart()[0]
  if (start !== '{' && start !== '[') return pageValues(pageNodes(text), names)
  try {
    const json: unknown = JSON.parse(text)
    return jsonValues(json, [], names, ownFields(json, names) ?? byId)
  } catch {
    return pageValues(pageNodes(text), names)
  }
}

const oneLine = (text: string): string =>
  // @syntactic-regex: wire-grammar Unicode General_Category Cc and White_Space — folded to one space
  text.replace(/[\s\p{Cc}]+/gu, ' ').trim()

/** The words of `text` in lower case, with a space around each. */
const spaced = (text: string): string =>
  // @syntactic-regex: lexer `spaced` — a run of letters and digits is one word
  ` ${(text.toLowerCase().match(/[\p{L}\p{N}]+/gu) ?? []).join(' ')} `

/** RFC 3339: when something happened says nothing of who is signed in. */
// @syntactic-regex: rfc RFC 3339 §5.6 full-date with an optional time
const isInstant = (text: string): boolean => /^\d{4}-\d\d-\d\d(?:[T ]\d\d:\d\d[^ ]*)?$/.test(text)

function isSecretLike(text: string): boolean {
  const value = bearerCredentialValue(text)
  return value !== null && isTokenLike(value)
}

/** The user part of an address, and each label of its host: a host name as a whole looks like a token soon. */
function userAndHost(authority: string): string[] {
  const at = authority.lastIndexOf('@')
  return [...(at === -1 ? [] : [authority.slice(0, at)]), ...authority.slice(at + 1).split('.')]
}

/** What an address is made of; a word that is none comes back whole. */
function addressParts(word: string): string[] {
  // @syntactic-regex: rfc RFC 3986 §3.4 and §3.5 — where a query, a field of it and a fragment start
  const [path = '', ...fields] = word.split(/[?#&]/)
  const segments = path.split('/')
  const [scheme = '', gap] = segments
  const hasHost = segments.length > 2 && gap === '' && (scheme === '' || scheme.endsWith(':'))
  return [
    ...segments.flatMap((segment, at) =>
      (hasHost && at === 2) || segment.includes('@') ? userAndHost(segment) : [segment],
    ),
    ...fields.flatMap(field => {
      const at = field.indexOf('=')
      return at === -1 ? [field] : [field.slice(0, at), field.slice(at + 1)]
    }),
  ]
}

// @syntactic-regex: rfc RFC 3986 §3.2.1 — a user part with a password
const PASSWORD_IN_ADDRESS = /\/\/[^/?#@:]*:[^/?#@]+@/
// @syntactic-regex: rfc RFC 3986 §2.1 pct-encoded
const PERCENT_ENCODED = /%[0-9a-f]{2}/i
// @syntactic-regex: rfc RFC 6750 §2.1 — whatever stands in no bearer token, such as a bracket around one
const NO_TOKEN = /[^A-Za-z0-9._~+/=|-]+/

/** Whether `word`, or a part of the address it is, may be a secret; so may one that is encoded more than once. */
function wordMayBeSecret(word: string): boolean {
  if (isSecretLike(word) || PASSWORD_IN_ADDRESS.test(word)) return true
  const parts = addressParts(word)
  if (parts.length > 1) return parts.some(wordMayBeSecret)
  const plain = percentDecoded(word)
  if (PERCENT_ENCODED.test(plain)) return true
  return plain === word ? word.split(NO_TOKEN).some(isSecretLike) : wordMayBeSecret(plain)
}

const mayBeSecret = (text: string): boolean => text.split(' ').some(wordMayBeSecret)

/** Whether a text names the account, as the app sent it (`raw`), and with the account's sign-in name shown as its handle. */
function nameReader(persona: ResolvedPersona) {
  const { handle, privilege, roleLabel, tenantRef } = persona
  const signIn = persona.loginConfig?.email?.trim() ?? ''
  const [local = ''] = signIn.split('@')
  const labels = [privilege, roleLabel, tenantRef].map(label => spaced(label ?? ''))
  // An account called `admin` is no way to tell its name from its role.
  const names = [local, handle]
    .map(spaced)
    .filter(name => name.trim() !== '' && !labels.includes(name))
  /** Whether `text` has the name anywhere but in a label: the tenant `user-ada` does not name `ada`, `Signed in as ada` does. */
  const isNamedBy = (text: string, name: string): boolean => {
    let rest = spaced(text)
    for (const label of labels.filter(label => label.includes(name)))
      while (rest.includes(label)) rest = rest.replace(label, ' | ')
    return rest.includes(name)
  }
  const placeholder = `[persona:${handle}:secret]`
  return (said: string): { readonly text: string; readonly raw: string; readonly own: boolean } => {
    const raw = signIn === '' ? said : said.replaceAll(placeholder, signIn)
    let text = signIn === '' ? raw : said.replaceAll(placeholder, handle)
    if (signIn.includes('@')) {
      const address = signIn.toLowerCase()
      for (let at = text.toLowerCase().indexOf(address); at !== -1;) {
        text = text.slice(0, at) + handle + text.slice(at + address.length)
        at = text.toLowerCase().indexOf(address, at + handle.length)
      }
    }
    return {
      text,
      raw,
      own: text !== said || names.some(name => isNamedBy(raw, name)),
    }
  }
}

/** Whether the broker took something out of a text. */
const isRedacted = (text: string): boolean =>
  text.includes('[redacted') || text.includes('[persona:')

/** Stands for a key that may be a secret: some apps use an invite code or an address as one. */
const HIDDEN_KEY = '[hidden]'

/** The name a reader sees. Each key is judged like a value, on its own: joined by dots, plain ones look like one token soon. */
const shownName = (path: readonly string[], read: ReturnType<typeof nameReader>): string =>
  path
    .map(key => read(oneLine(key)).text)
    .map(key => (isRedacted(key) || mayBeSecret(key) ? HIDDEN_KEY : key))
    .join('.')

const bodyOf = ({ body }: CheckAnswer): string => (body.kind === 'complete' ? body.text : '')

/** What the answers to `persona` say of it, in the order of the page. Their bodies are the broker's, already redacted. */
export function appSays(
  { account, nobody }: AnswersSeen,
  persona: ResolvedPersona,
  mediaType: string,
): AppSays {
  const [first, ...later] = account
  if (first === undefined) return { facts: [], listsOthers: false }
  const read = nameReader(persona)
  const names: Names = text => read(oneLine(text)).own
  const keyOf = ({ path, text }: Value): string => JSON.stringify([path, oneLine(text)])
  const keysOf = (answer: CheckAnswer) => new Set(valuesOf(bodyOf(answer), names, null).map(keyOf))
  const again = later.map(keysOf)
  const signedOut = nobody.map(keysOf)
  const isOfAccount = (value: Value): boolean => {
    const key = keyOf(value)
    return again.every(keys => keys.has(key)) && !signedOut.some(keys => keys.has(key))
  }
  // An id that changes each time, or that a signed-out visitor gets too, is not the user's.
  const withId = recordWithId(bodyOf(first), mediaType)
  const record = withId !== null && isOfAccount(withId.id) ? withId : null
  const idKey = record === null ? null : keyOf(record.id)
  const { redirectPath } = first
  const address = redirectPath?.split('?')[0]
  const values: Value[] = [
    ...(address === undefined || nobody.some(answer => answer.redirectPath === redirectPath)
      ? []
      : [{ path: ['address'], text: address, of: null }]),
    ...valuesOf(bodyOf(first), names, record?.fields ?? null).filter(isOfAccount),
  ]
  const strangers = new Set(values.flatMap(({ of }) => (of === null ? [] : [of])))
  const listsPeople = [...strangers].some(({ isPerson }) => isPerson)
  const facts = new Map<string, AppFact>()
  for (const value of values) {
    if (value.of !== null) continue
    const { text, raw, own } = read(oneLine(value.text))
    // A value the broker took out says nothing, not even whether another account has the same.
    if (text === '' || isRedacted(text) || isInstant(text)) continue
    // Beside a list of people the id may be their team's.
    const isId = keyOf(value) === idKey && !listsPeople
    facts.set(keyOf(value), {
      name: value.path === null ? null : shownName(value.path, read),
      ...{ text: mayBeSecret(text) ? null : text, own: own || isId },
      digest: createHash('sha256').update(raw).digest('hex'),
    })
  }
  const said = [...facts.values()]
  return { facts: said, listsOthers: strangers.size > 1 && !said.some(({ own }) => own) }
}
