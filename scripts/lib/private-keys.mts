/**
 * Our own keys, read from the credential files at run time and found in text byte for byte (public-push-guard.mts). The
 * values stay in this process: a match names the file it came from, never the value.
 *
 * What counts is the secret part of a credential file, by its form, and never a word that other files hold as well:
 *   - of JSON the string values, never a field name;
 *   - of `NAME=value` and `NAME: value` lines the values, without quotes;
 *   - of a PEM or PGP block the body lines of a private key; a certificate or public key is no secret (but an RSA private
 *     key in PGP form opens with the lines of its own public key, so that one public key counts as well);
 *   - of a JWT the signature: its header is the same for every JWT of that kind;
 *   - of a URL what stands in its user and query part: an address alone is no secret (a webhook address whose path is the
 *     secret is not recognized: list it as a file with the secret alone).
 * Of that text, every run of 20 or more characters of `[A-Za-z0-9_\-+/%]` (and `=` at its end) with a letter and a digit is
 * a key. A named value (JSON, `NAME=value`) is one value: it is such a run as a whole, or no key. So the model id
 * `maker/model-v4.1-flash` beside a key is none, and neither is a key that holds a `.` or `:`: list that one as a file
 * with the key alone. A plain text without such a run is one key as a whole (a pass phrase).
 */

const RUN = /[A-Za-z0-9_\-+/%]+={0,2}/g
/** One value in a line: what stands between spaces, quotes, commas, semicolons and brackets. */
const VALUE = /[^\s"'`,;()[\]{}<>]+/g
const TOKEN_MIN = 20
const PEM_LINE = /^[A-Za-z0-9+/=]{20,}$/
const PEM_BLOCK = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/g
const URL_TEXT = /\b[a-z][a-z0-9+.-]*:\/\/(?:([^\s"'/?#]*)@)?[^\s"'?#]*(?:\?([^\s"'#]*))?[^\s"']*/gi
const JWT = /\beyJ[\w-]*(?:\.[\w-]*){2,4}/g
/** `NAME=` right before a value, or `NAME = ` / `NAME: ` at the start of a line. Base64 padding is followed by no value. */
const NAME_OF_VALUE =
  /(?<![\w+/=.-])[A-Za-z_][\w.-]*=(?=[^=\s])|^[ \t]*[A-Za-z_][\w.-]*(?:[ \t]+=|:[ \t])(?=[ \t]*\S)/gm
/** A name whose value is still to be written. */
const NAME_ALONE = /^[ \t]*(?:export[ \t]+)?[\w.-]+[ \t]*[=:][ \t]*$/gm
const COMMENT = /^[ \t]*#(?:[ \t].*)?$/gm
/** A whole file shorter than this (`{}`, `true`) is no secret: it would match ordinary text everywhere. */
const WHOLE_FILE_MIN = 8

const isKeyToken = (t: string): boolean =>
  t.length >= TOKEN_MIN && /[A-Za-z]/.test(t) && /[0-9]/.test(t)

/** Every string value in parsed JSON. */
function stringsIn(json: unknown): string[] {
  if (typeof json === 'string') return [json]
  return json !== null && typeof json === 'object' ? Object.values(json).flatMap(stringsIn) : []
}

/** The string values of a JSON object or list; null: the file is none. */
function jsonStrings(content: string): string[] | null {
  try {
    const json: unknown = JSON.parse(content)
    return json !== null && typeof json === 'object' ? stringsIn(json) : null
  } catch {
    return null // not JSON: read as text
  }
}

/** The keys in a text, and the text without what is public in it. `named`: the text is the value of a field. */
function keysIn(raw: string, named: boolean): { readonly keys: string[]; readonly secret: string } {
  const keys: string[] = []
  // An env file holds the line breaks of a quoted PEM key as `\n`.
  const secret = raw
    .replaceAll(/\r\n|\\[nrt]/g, '\n')
    .replaceAll(COMMENT, '')
    .replaceAll(PEM_BLOCK, (_block, label: string, body: string) => {
      if (!/PRIVATE KEY(?: BLOCK)?$/.test(label)) return ''
      const lines = body
        .split('\n')
        .map(l => l.trim())
        .filter(l => PEM_LINE.test(l))
      // The first of several lines says which kind of key it is, and is the same for every key of that kind.
      keys.push(...(lines.length > 1 ? lines.slice(1) : lines))
      return ''
    })
    .replaceAll(URL_TEXT, (_url, user = '', query = '') =>
      [
        ...user.split(':'),
        ...query.split('&').map((p: string) => p.slice(p.indexOf('=') + 1)),
      ].join(' '),
    )
    .replaceAll(JWT, jwt => jwt.slice(jwt.lastIndexOf('.') + 1))
  let anyNamed = false
  for (const line of secret.split('\n')) {
    const values = line.replaceAll(NAME_OF_VALUE, ' ')
    const isNamed = named || values !== line
    anyNamed ||= isNamed
    for (const [value] of values.matchAll(VALUE))
      for (const [run] of value.matchAll(RUN))
        if (isKeyToken(run) && (run === value || !isNamed)) keys.push(run)
  }
  // A named value that is no key (`REGION=eu`) is none as a whole file either.
  return { keys, secret: anyNamed ? '' : secret.replaceAll(NAME_ALONE, '').trim() }
}

/** The values of one credential file (the class of text that counts as its key); none: it gives no key. */
export function keyValues(content: string): string[] {
  const json = jsonStrings(content)
  if (json !== null) return [...new Set(json.flatMap(s => keysIn(s, true).keys))]
  const { keys, secret } = keysIn(content, false)
  if (keys.length > 0) return [...new Set(keys)]
  const whole = content.replaceAll('\r\n', '\n').trim()
  return secret !== '' && whole.length >= WHOLE_FILE_MIN ? [whole] : []
}

interface Key {
  readonly value: Buffer
  readonly label: string
}
export interface KeyMatch {
  /** Byte offset in the text. */
  readonly index: number
  readonly label: string
}

const BASE = 0x01000193
const FILTER_BITS = 16

/** Finds every key in a text in one pass: a rolling hash of 20 bytes, then a byte comparison. */
export class KeyIndex {
  readonly size: number
  private readonly short: readonly Key[]
  private readonly byHash = new Map<number, Key[]>()
  private readonly filter = new Uint8Array(1 << FILTER_BITS)

  /** `values`: key value -> label of the file it came from. */
  constructor(values: ReadonlyMap<string, string>) {
    const keys = [...values].map(([value, label]) => ({ value: Buffer.from(value), label }))
    this.size = keys.length
    this.short = keys.filter(k => k.value.length < TOKEN_MIN)
    for (const key of keys.filter(k => k.value.length >= TOKEN_MIN)) {
      let h = 0
      for (let i = 0; i < TOKEN_MIN; i++) h = (Math.imul(h, BASE) + key.value[i]!) | 0
      this.byHash.set(h, [...(this.byHash.get(h) ?? []), key])
      this.filter[h & 0xffff] = 1
    }
  }

  find(text: Buffer): KeyMatch[] {
    const out: KeyMatch[] = []
    for (const { value, label } of this.short)
      for (let at = text.indexOf(value); at >= 0; at = text.indexOf(value, at + 1))
        out.push({ index: at, label })
    let oldest = 1
    for (let i = 1; i < TOKEN_MIN; i++) oldest = Math.imul(oldest, BASE)
    let h = 0
    for (let i = 0; i < text.length; i++) {
      if (i >= TOKEN_MIN) h = (h - Math.imul(text[i - TOKEN_MIN]!, oldest)) | 0
      h = (Math.imul(h, BASE) + text[i]!) | 0
      const index = i - TOKEN_MIN + 1
      if (index < 0 || this.filter[h & 0xffff] === 0) continue
      for (const { value, label } of this.byHash.get(h) ?? [])
        if (value.equals(text.subarray(index, index + value.length))) out.push({ index, label })
    }
    return out
  }
}
