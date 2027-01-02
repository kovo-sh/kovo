/**
 * What the check page of a persona says about whoever is signed in, in the app's own words: every value of its JSON (or text of
 * its page) that stays the same each time the account asks and that nobody gets signed out, and the address the page led to.
 * Kovo knows no field name and no role word: it marks only what names the account itself, and `kovo persona test` compares the
 * answers of several accounts with each other (`packages/cli/src/persona-app-says.mjs`). Shown to a reader, never evidence.
 */
import { createHash } from 'node:crypto'
import { assertNever } from '../../../shared/run-status.ts'
import { decodeHtmlCharRefs } from '../../core/http/html-char-refs.ts'
import { htmlDomTokens, type HtmlAttribute } from '../../core/http/html-dom-codec.ts'
import type { ResolvedPersona } from '../custody/vault.ts'
import { readRecord } from '../transport/persona-self-principal.ts'
import { bearerCredentialValue, isTokenLike, percentDecoded } from './credential-values.ts'
import type { AppFact, AppSays, UnclearList } from './app-fact.ts'
import type { AnswersSeen, CheckAnswer } from './signed-out-differential.ts'

/** Whom a value tells of, by the entry of a list, or the row of a page's table, that it stands in. */
type Whose =
  | { readonly kind: 'account' }
  /** `isPerson`: the entry has an address, so it is somebody and not something. */
  | { readonly kind: 'stranger'; readonly isPerson: boolean }
  /** This page alone does not tell, see `whoseList`. `list`: every text of the list, the same array for each value of it. */
  | { readonly kind: 'unclear'; readonly list: readonly string[] }

const ACCOUNT: Whose = { kind: 'account' }
const strangerIf = (isStranger: boolean, isPerson: boolean): Whose =>
  isStranger ? { kind: 'stranger', isPerson } : ACCOUNT

interface Value {
  /** The keys that lead to it in a JSON answer; null for a text of a page. */
  readonly path: readonly string[] | null
  readonly text: string
  readonly whose: Whose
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
  return { id: { path, text: String(record.id), whose: ACCOUNT }, fields: fieldsOf(record) }
}

// @syntactic-regex: rfc RFC 5321 §4.1.2 Mailbox
const MAILBOX = /^[^\s@/]+@[^\s@/]+$/
/** An address of somebody; the broker shows the sign-in name of another account as its placeholder. */
const isAddress = (text: string): boolean => MAILBOX.test(text) || text.includes('[persona:')

/**
 * Whose `entry` is, which does not name the account: a stranger's, or the account's, such as a role or a membership.
 * Only the account's record (`own`: its fields) can have such a thing, and an entry with an address, or with two
 * fields of that record, is another one of its kind. A plain text is a stranger only as an address.
 */
function whoseEntry(entry: unknown, own: OwnFields): Whose {
  const isPerson = textsIn(entry).some(isAddress)
  if (isPerson || !isObject(entry)) return strangerIf(isPerson, isPerson)
  if (own === null) return strangerIf(true, isPerson)
  const shared = fieldsOf(entry).filter(field => own.includes(field))
  return strangerIf(shared.length > 1, isPerson)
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
  whose: Whose = ACCOUNT,
): Value[] {
  if (!isObject(json)) return textsIn(json).map(text => ({ path, text, whose }))
  if (!Array.isArray(json))
    return Object.entries(json).flatMap(([key, value]) =>
      jsonValues(value, [...path, key], names, own, whose),
    )
  if (whose.kind !== 'account')
    return json.flatMap(entry => jsonValues(entry, path, names, own, whose))
  const named = json.map(entry => textsIn(entry).some(names))
  return json.flatMap((entry, at) => {
    if (named[at]) return jsonValues(entry, path, names, ownFields(entry, names))
    const whoseIt = named.includes(true)
      ? strangerIf(true, textsIn(entry).some(isAddress))
      : whoseEntry(entry, own)
    return jsonValues(entry, path, names, own, whoseIt)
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

/** A text of a page, or a table or list in it: what each row or item holds. */
type PageNode = PageText | { readonly entries: PageNode[][] }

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

// @syntactic-regex: lexer HTML Standard 4.10.5.1.2 and 4.10.5.1.5 — the input types that show their value as text; '' is `text` too
const SHOWN_INPUTS: ReadonlySet<string> = new Set(['', 'text', 'email'])

/** What a field of the page shows as its text, still encoded; '' for one that hides its value, or is hidden itself. */
function shownValue(attributes: readonly HtmlAttribute[]): string {
  const valueOf = (name: string) => attributes.find(attribute => attribute.name === name)?.value
  const type = decodeHtmlCharRefs(valueOf('type') ?? '', 'attribute').toLowerCase()
  if (!SHOWN_INPUTS.has(type) || valueOf('hidden') !== undefined) return ''
  return valueOf('value') ?? ''
}

/**
 * The texts of a page, with its tables and lists, and what its text and address fields hold. An entry ends where the next one starts, as HTML has it: its end tag may be
 * left out. A tag of the other kind than the innermost open list says nothing.
 */
function pageNodes(html: string): PageNode[] {
  const page: PageNode[] = []
  const open: {
    readonly isTable: boolean
    readonly entries: PageNode[][]
    readonly around: PageNode[]
  }[] = []
  let into = page
  let within: Pressable | null = null
  const add = (raw: string, mode: 'text' | 'attribute' = 'text') => {
    for (const part of raw.split('\n')) {
      const text = decodeHtmlCharRefs(part, mode).trim()
      if (text === '') continue
      into.push({ text, within })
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
      if (isStart && token.name === 'input') {
        add(shownValue(token.attributes), 'attribute')
        continue
      }
      if (PRESSABLES.has(token.name)) {
        if (isStart) within = { name: token.name, texts: [] }
        else if (within?.name === token.name) within = null
        continue
      }
      const list = LISTS.get(token.name)
      if (list !== undefined && isStart) {
        const entries: PageNode[][] = []
        into.push({ entries })
        open.push({ isTable: list, entries, around: into })
        continue
      }
      const inner = open.at(-1)
      if (inner === undefined || inner.isTable !== (list ?? ENTRIES.get(token.name))) continue
      into = inner.around
      within = null
      if (list !== undefined) open.pop()
      else if (isStart) inner.entries.push((into = []))
    }
  }
  return page
}

const textsOf = (nodes: readonly PageNode[]): PageText[] =>
  nodes.flatMap(node => ('text' in node ? [node] : node.entries.flatMap(textsOf)))

/**
 * Whether `entry` may be another member where `pressable`, beside the account's name, is a role: it has links or buttons like
 * that one, none of which says the same, and a text beside them. "Edit" stands in each row; a role to change does not. An item
 * that is only a text ("Owner") or only a link ("Sign out") is no member.
 */
function mayBeMember(entry: readonly PageText[], pressable: Pressable | null): boolean {
  const alike = entry.flatMap(({ within }) =>
    within !== null && within.name === pressable?.name ? [within] : [],
  )
  const saysOf = (one: Pressable | null) => one?.texts.join(' ') ?? ''
  return (
    alike.some(one => entry.some(({ within }) => within !== one)) &&
    !alike.some(one => saysOf(one) === saysOf(pressable))
  )
}

/** Whether `text` is what an avatar shows for `name`: "O" or "OL" for "Olga Lovelace". It is no label. */
function isInitials(text: string, name: string): boolean {
  const letters = spaced(name)
    .trim()
    .split(' ')
    .map(([letter = '']) => letter)
  return letters.join('').startsWith(spaced(text).trim())
}

/**
 * Whom the entries that do not name the account tell of, in a table or list where `named` ones do. Where one says more of the
 * account than its name, such as its role, the others are strangers. Where they have only the name, or a label and that ("Email",
 * then its address), the others are about the account too. A link or a button beside a label and the name ("Edit") is something to
 * press. Beside the name alone it may be the role: "olga [Owner]", "max [Cook]" is a list of members and "olga [Edit name]",
 * "Owner [Edit role]" is one of the account's values, but nothing in the page tells which. Neither is guessed: that is `unclear`.
 */
function whoseList(
  texts: readonly PageText[][],
  named: readonly boolean[],
  names: Names,
): Whose['kind'] {
  const kinds = texts.map((entry, at): Whose['kind'] => {
    if (named[at] !== true) return 'account'
    const isBeside = ({ within }: PageText) => within !== null && !within.texts.some(names)
    const [first = '', ...rest] = entry.filter(text => !isBeside(text)).map(({ text }) => text)
    if (!rest.every(names)) return 'stranger'
    const hasLabel = !names(first) && !rest.some(name => isInitials(first, name))
    const hasMembers = entry.some(
      text => isBeside(text) && texts.some(other => mayBeMember(other, text.within)),
    )
    return !hasLabel && hasMembers ? 'unclear' : 'account'
  })
  if (kinds.includes('stranger')) return 'stranger'
  return kinds.includes('unclear') ? 'unclear' : 'account'
}

/**
 * Every text of a page. The entries beside one that names the account are as `whoseList` says, but one with an address of its own
 * is a stranger; where none names the account, all of them are once two have an address.
 */
function pageValues(nodes: readonly PageNode[], names: Names, whose: Whose = ACCOUNT): Value[] {
  return nodes.flatMap(node => {
    if ('text' in node) return [{ path: null, text: node.text, whose }]
    const { entries } = node
    if (whose.kind !== 'account') return entries.flatMap(entry => pageValues(entry, names, whose))
    const texts = entries.map(textsOf)
    const named = texts.map(entry => entry.some(({ text }) => names(text)))
    const people = texts.map(
      (entry, at) =>
        !named[at] && entry.some(({ text }) => oneLine(text).split(' ').some(isAddress)),
    )
    const hasOwn = named.includes(true)
    const areStrangers = people.filter(Boolean).length > 1
    const others = hasOwn ? whoseList(texts, named, names) : areStrangers ? 'stranger' : 'account'
    const list = texts.flat().map(({ text }) => text)
    const whoseOther = (isPerson: boolean): Whose => {
      if (hasOwn && isPerson) return strangerIf(true, isPerson)
      switch (others) {
        case 'account':
          return ACCOUNT
        case 'stranger':
          return strangerIf(true, isPerson)
        case 'unclear':
          return { kind: 'unclear', list }
        default:
          return assertNever(others)
      }
    }
    return entries.flatMap((entry, at) =>
      pageValues(entry, names, named[at] ? ACCOUNT : whoseOther(people[at] === true)),
    )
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

const digestOf = (text: string): string => createHash('sha256').update(text).digest('hex')

/** Equal for the same texts in any order, without those that say when something happened. */
const digestOfAll = (texts: readonly string[]): string =>
  digestOf(JSON.stringify([...new Set(texts.map(oneLine))].filter(text => !isInstant(text)).sort()))

/** What the answers to `persona` say of it, in the order of the page. Their bodies are the broker's, already redacted. */
export function appSays(
  { account, nobody }: AnswersSeen,
  persona: ResolvedPersona,
  mediaType: string,
): AppSays {
  const [first, ...later] = account
  if (first === undefined) return { facts: [], listsOthers: false, unclear: [] }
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
      : [{ path: ['address'], text: address, whose: ACCOUNT }]),
    ...valuesOf(bodyOf(first), names, record?.fields ?? null).filter(isOfAccount),
  ]
  const strangers = new Set<Whose>()
  const unclear = new Map<readonly string[], string[]>()
  const ofAccount: Value[] = []
  for (const value of values) {
    const { whose, text } = value
    switch (whose.kind) {
      case 'account':
        ofAccount.push(value)
        break
      case 'stranger':
        strangers.add(whose)
        break
      case 'unclear':
        unclear.set(whose.list, [...(unclear.get(whose.list) ?? []), text])
        break
      default:
        assertNever(whose)
    }
  }
  const listsPeople = [...strangers].some(whose => whose.kind === 'stranger' && whose.isPerson)
  const facts = new Map<string, AppFact>()
  for (const value of ofAccount) {
    const { text, raw, own } = read(oneLine(value.text))
    // A value the broker took out says nothing, not even whether another account has the same.
    if (text === '' || isRedacted(text) || isInstant(text)) continue
    // Beside a list of people the id may be their team's.
    const isId = keyOf(value) === idKey && !listsPeople
    facts.set(keyOf(value), {
      name: value.path === null ? null : shownName(value.path, read),
      ...{ text: mayBeSecret(text) ? null : text, own: own || isId },
      digest: digestOf(raw),
    })
  }
  const said = [...facts.values()]
  return {
    facts: said,
    listsOthers: strangers.size > 1 && !said.some(({ own }) => own),
    unclear: [...unclear].map(([list, others]): UnclearList => {
      const stays = list.filter(text => isOfAccount({ path: null, text, whose: ACCOUNT }))
      return { list: digestOfAll(stays), others: digestOfAll(others) }
    }),
  }
}
