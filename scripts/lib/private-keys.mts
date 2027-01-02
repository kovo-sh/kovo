/**
 * Our own keys, read from the credential files at run time and found in text byte for byte (public-push-guard.mts). The
 * values stay in this process: a match names the file and the setting it came from, never the value.
 *
 * One rule says what a key is: every run of 20 or more characters of `[A-Za-z0-9_\-+/]` in a value (`=` at its end fills
 * it up), wherever it stands between other signs. A part of 20 or more between two `/` counts too: that sign stands in
 * base64 and in addresses. A `%XX` ends a run; the decoded value counts as well. Nothing is guessed from how a value looks:
 * the name of a model or an address counts like a password, until the private sources file lists its setting as no secret
 * (`notSecret`, private-sources.mts). A plain text without a run is one key as a whole (a pass phrase).
 *
 * What is no value of ours, by the format of the file:
 *   - the names: a field of JSON, `NAME` of `NAME=value` / `NAME: value`, a `[section]`, a name without a value;
 *   - a comment line; a certificate or public key in PEM or PGP form, the armor lines of a private one and the first of its
 *     lines, which says which kind of key it is (but an RSA private key in PGP form opens with the lines of its own public
 *     key, so that one public key counts as well);
 *   - the header of a JWT, the same for every JWT of that kind.
 * A secret without any run of 20 characters beside other settings is not found: list a file that holds it alone.
 */

const RUN = /[\w\-+/]+(?:={1,2}(?![\w\-+/=]))?/g
const TOKEN_MIN = 20
const PERCENT = /(?:%[0-9a-f]{2})+/gi
const PEM_LINE = /^[A-Za-z0-9+/=]{20,}$/
const PEM_BLOCK = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/g
const JWT_HEADER = /\beyJ[\w-]*(?=\.[\w-]*\.)/g
const COMMENT = /^[ \t]*#(?:[ \t].*)?$/gm
/** A `[section]` or a name without a value. An indented `text=` is none: it may be the last line of a base64 value. */
const LABEL = /^(?:\s*\[.*\]|(?:export\s+)?[\w.-]+=|\s*[\w.-]+(?:\s+=|\s*:))\s*$/
/** `NAME = value` and `NAME: value`: the rest of the line is the value. */
const SPACED = /^\s*(?:-\s+)?(["']?)([A-Za-z_][\w.-]*)\1(?:\s+=\s*|\s*[=:]\s+)(?=\S)/
/** A word as a shell reads it, and `NAME=` before the rest of it: one line may set several names. */
const WORD = /(?:"[^"]*"|'[^']*'|\S)+/g
const ASSIGNED = /^-*([A-Za-z_][\w.-]*)=(?!=|["']?$)/
/** A whole file shorter than this (`{}`, `true`) is no secret: it would match ordinary text everywhere. */
const WHOLE_FILE_MIN = 8

/** A value of a credential file and the setting it belongs to (of JSON the path: `a.0.b`); null: it has no name. */
interface Value {
  readonly setting: string | null
  readonly text: string
}

/** Every string value in parsed JSON. */
function stringsIn(json: unknown, setting: string | null): Value[] {
  if (typeof json === 'string') return [{ setting, text: withoutPublicParts(json) }]
  if (json === null || typeof json !== 'object') return []
  return Object.entries(json).flatMap(([name, value]) =>
    stringsIn(value, setting === null ? name : `${setting}.${name}`),
  )
}

/** The string values of a JSON object or list; null: the file is none. */
function jsonValues(content: string): Value[] | null {
  try {
    const json: unknown = JSON.parse(content)
    return json !== null && typeof json === 'object' ? stringsIn(json, null) : null
  } catch {
    return null // not JSON: read as text
  }
}

/** `text` with the lines of each private key in place of its PEM block, and without what is public by its format. */
function withoutPublicParts(text: string): string {
  return text
    .replaceAll(PEM_BLOCK, (_block, label: string, body: string) => {
      if (!/PRIVATE KEY(?: BLOCK)?$/.test(label)) return ''
      // An env file holds the line breaks of a quoted key as `\n` or as spaces.
      const lines = body.split(/\s+|\\[nr]/).filter(l => PEM_LINE.test(l))
      return lines
        .map(l => l.replace(/=+$/, ''))
        .slice(lines.length > 1 ? 1 : 0)
        .join(' ')
    })
    .replaceAll(/\\[nrt]/g, ' ')
    .replaceAll(JWT_HEADER, '')
}

/** The values of a text file, line by line. */
function textValues(content: string): Value[] {
  const values: Value[] = []
  const labels: Value[] = []
  for (const line of withoutPublicParts(content.replaceAll(COMMENT, '')).split('\n')) {
    if (LABEL.test(line)) {
      labels.push({ setting: null, text: line })
      continue
    }
    const spaced = SPACED.exec(line)
    if (spaced) {
      values.push({ setting: spaced[2]!, text: line.slice(spaced[0].length) })
      continue
    }
    let setting: string | null = null
    for (const [word] of line.matchAll(WORD)) {
      const name = ASSIGNED.exec(word)
      if (name) setting = name[1]!
      values.push({ setting, text: name ? word.slice(name[0].length) : word })
    }
  }
  // In a file without any setting, `text=` is no name but base64 with its padding.
  return values.some(v => v.setting !== null) ? values : [...values, ...labels]
}

/** The keys in a value, in every way a text may hold them: without padding, and as a URL writes them. */
function keysIn(value: string): string[] {
  const decoded = value.replaceAll(PERCENT, hex =>
    Buffer.from(hex.replaceAll('%', ''), 'hex').toString(),
  )
  return [value.replaceAll(PERCENT, ' '), decoded]
    .flatMap(text => text.match(RUN) ?? [])
    .flatMap(run => [run, ...run.split('/')])
    .filter(run => run.length >= TOKEN_MIN && /[A-Za-z0-9]/.test(run))
    .flatMap(run => {
      const key = run.replace(/=+$/, '')
      const inUrl = encodeURIComponent(key)
      return [key, inUrl, inUrl.replaceAll(PERCENT, hex => hex.toLowerCase())]
    })
}

/** The keys of one credential file, each with its setting; none: the file gives no key. `notSecret`: settings that hold none. */
export function keyValues(
  content: string,
  notSecret: ReadonlySet<string>,
): ReadonlyMap<string, string | null> {
  const text = content.replaceAll('\r\n', '\n')
  const json = jsonValues(text)
  const values = json ?? textValues(text)
  const keys = new Map<string, string | null>()
  for (const { setting, text: value } of values)
    if (setting === null || !notSecret.has(setting))
      for (const key of keysIn(value)) if (!keys.has(key)) keys.set(key, setting)
  const whole = text.trim()
  const plain = json === null && values.some(v => !LABEL.test(v.text))
  if (keys.size === 0 && plain && values.every(v => v.setting === null))
    if (whole.length >= WHOLE_FILE_MIN) keys.set(whole, null)
  return keys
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

  /** `values`: key value -> label of the file and setting it came from. */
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
