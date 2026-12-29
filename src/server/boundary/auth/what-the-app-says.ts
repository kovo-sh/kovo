/**
 * What the check page of a persona says about whoever is signed in, in the app's own words: every value of its JSON (or text of
 * its page) that stays the same each time the account asks and that nobody gets signed out, and the address the page led to.
 * Kovo knows no field name and no role word: it marks only what names the account itself, and `kovo persona test` compares the
 * answers of several accounts with each other (`packages/cli/src/persona-app-says.mjs`). Shown to a reader, never evidence.
 */
import { createHash } from 'node:crypto'
import { decodeHtmlCharRefs } from '../../core/http/html-char-refs.ts'
import type { ResolvedPersona } from '../custody/vault.ts'
import { readRecord } from '../transport/persona-self-principal.ts'
import { bearerCredentialValue, isTokenLike, percentDecoded } from './credential-values.ts'
import type { AppFact } from './app-fact.ts'
import type { AnswersSeen, CheckAnswer } from './signed-out-differential.ts'

/** What a check page says of the account; empty when it says nothing that a signed-out visitor does not get too. */
export type AppSays = readonly AppFact[]

interface Value {
  /** The keys that lead to it in a JSON answer; null for a text of a page. */
  readonly path: readonly string[] | null
  readonly text: string
}

/** Every value of a JSON answer with its place; the items of a list share the place of the list. */
function jsonValues(json: unknown, path: readonly string[]): Value[] {
  if (json === null || json === '') return []
  if (Array.isArray(json)) return json.flatMap(item => jsonValues(item, path))
  if (typeof json !== 'object') return [{ path, text: String(json) }]
  return Object.entries(json).flatMap(([key, value]) => jsonValues(value, [...path, key]))
}

/** What a page holds beside its text. */
// @syntactic-regex: wire-grammar WHATWG HTML comments, and raw-text and template elements with their content
const NO_TEXT = /<!--[\s\S]*?-->|<(script|style|template|noscript|textarea)\b[\s\S]*?<\/\1\s*>/gi
// @syntactic-regex: wire-grammar WHATWG HTML tags, with quoted attribute values
const TAG = /<[/!a-z](?:"[^"]*"|'[^']*'|[^'">])*>/gi

const pageValues = (html: string): Value[] =>
  html
    .replace(NO_TEXT, '\n')
    .replace(TAG, '\n')
    .split('\n')
    .map(part => ({ path: null, text: decodeHtmlCharRefs(part, 'text').trim() }))

function valuesOf(text: string): Value[] {
  const start = text.trimStart()[0]
  if (start !== '{' && start !== '[') return pageValues(text)
  try {
    return jsonValues(JSON.parse(text), [])
  } catch {
    return pageValues(text)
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
  if (first === undefined) return []
  const read = nameReader(persona)
  const keyOf = ({ path, text }: Value): string => JSON.stringify([path, oneLine(text)])
  const keysOf = (answer: CheckAnswer) => new Set(valuesOf(bodyOf(answer)).map(keyOf))
  const again = later.map(keysOf)
  const signedOut = nobody.map(keysOf)
  const id = readRecord(bodyOf(first), mediaType)?.id
  const { redirectPath } = first
  const address = redirectPath?.split('?')[0]
  const values = [
    ...(address === undefined || nobody.some(answer => answer.redirectPath === redirectPath)
      ? []
      : [{ path: ['address'], text: address }]),
    ...valuesOf(bodyOf(first)).filter(value => {
      const key = keyOf(value)
      return again.every(keys => keys.has(key)) && !signedOut.some(keys => keys.has(key))
    }),
  ]
  const facts = new Map<string, AppFact>()
  for (const value of values) {
    const { text, raw, own } = read(oneLine(value.text))
    // A value the broker took out says nothing, not even whether another account has the same.
    if (text === '' || isRedacted(text) || isInstant(text)) continue
    // `readRecord` reads the user's id at the top, or in the one object that the answer wraps.
    const isId = text === id && value.path?.at(-1) === 'id'
    facts.set(keyOf(value), {
      name: value.path === null ? null : shownName(value.path, read),
      ...{ text: mayBeSecret(text) ? null : text, own: own || isId },
      digest: createHash('sha256').update(raw).digest('hex'),
    })
  }
  return [...facts.values()]
}
