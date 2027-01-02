/**
 * Our own keys, read from the credential files at run time and found in text byte for byte (public-push-guard.mts). The
 * values stay in this process: a match names the file and the line in it, never anything that is written there.
 *
 * One rule says what a key is, and it knows no file format: every run of 20 or more characters of `[A-Za-z0-9_\-+/]`, in
 * a comment too, and every part of 20 or more between two `/` of it (that sign stands in base64 and in addresses). The
 * padding `=` is no part of it. Before that the text is normalised once: no NUL bytes (UTF-16), a written `\n`, `\r` or `\t`
 * is a break, and the decoded reading of `%XX` counts as well.
 *
 * Only the run itself can say that it is none:
 *   - a name: two or more words joined by `_` or `-`, all letters in one case; a word is a plain number, or letters that
 *     digits may follow (`R2_SECRET_ACCESS_KEY`, `client_x509_cert_url`);
 *   - what is public by its form: a certificate or public key in PEM or PGP form, the first line of a private one, which
 *     says which kind of key it is (an RSA private key in PGP form opens with the lines of its own public key, so that one
 *     public key counts), and the header of a JWT, the same for every JWT of that kind;
 *   - a part of a text that `notSecret` lists for the file (private-sources.mts).
 *
 * A file whose one line beside comments has no such run, and none of `= : { } [ ]`, is a pass phrase: the whole line is the
 * key. With one of these signs it can be a setting that was emptied, so the file gives no key and is refused.
 *
 * What this misses: a pass phrase of plain words joined by `-` or `_` and a code in groups that all look like words (both
 * read as a name; a file that holds nothing else is refused, not skipped); a secret of fewer than 20 characters beside
 * other text (list a file that holds it alone); a key that JSON writes with `\/` or directly behind a `\u0026`.
 */

const TOKEN_MIN = 20
const RUN = /[\w\-+/]+/g
const PERCENT = /(?:%[0-9a-f]{2})+/gi
const WRITTEN_BREAK = /\\+[nrt]/g
const BYTE_ORDER_MARK = /^[\uFEFF\uFFFD]+/
const NAME = /^[-_]*(?:[a-z]+\d*|\d+)(?:[-_]+(?:[a-z]+\d*|\d+))+[-_]*$/i
const PUBLIC_BLOCK =
  /-----BEGIN ((?:[A-Z0-9]+ )*(?:CERTIFICATE|PUBLIC KEY(?: BLOCK)?))-----[\s\S]*?-----END \1-----/g
const PRIVATE_BLOCK = /-----BEGIN ([A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?)-----[\s\S]*?-----END \1-----/g
const PEM_LINE = /[A-Za-z0-9+/]{20,}/g
const JWT_HEADER = /\beyJ[\w-]*(?=\.[\w-]*\.)/g
const COMMENT = /^#(?:\s|$)/
/** A pass phrase shorter than this (`true`) would match ordinary text everywhere. */
const PHRASE_MIN = 8
const SETTING = /[=:{}[\]]/

const isName = (text: string): boolean =>
  NAME.test(text) && /[a-z]/i.test(text) && [text.toLowerCase(), text.toUpperCase()].includes(text)

/** `text` without what is public by its form; every line keeps its number. */
function withoutPublicParts(text: string): string {
  return text
    .replaceAll(PUBLIC_BLOCK, block => block.replaceAll(/[^\n]+/g, ' '))
    .replaceAll(PRIVATE_BLOCK, block => {
      const lines = block.match(PEM_LINE) ?? []
      return lines.length > 1 ? block.replace(lines[0]!, ' ') : block
    })
    .replaceAll(JWT_HEADER, ' ')
}

/** A text as it is written, and with each `%XX` decoded. */
const readings = (text: string): string[] => [
  text.replaceAll(PERCENT, ' '),
  text.replaceAll(PERCENT, hex => Buffer.from(hex.replaceAll('%', ''), 'hex').toString()),
]

/** The long runs of a line, and the long parts of each. */
const runsIn = (line: string): string[] =>
  readings(line)
    .flatMap(text => text.match(RUN) ?? [])
    .flatMap(run => [run, ...run.split('/')])
    .filter(run => run.length >= TOKEN_MIN)

/** A key as it is, and as a URL writes it. */
function spellings(key: string): string[] {
  const inUrl = encodeURIComponent(key)
  return [key, inUrl, inUrl.replaceAll(PERCENT, hex => hex.toLowerCase())]
}

/**
 * The keys of one credential file (its text without NUL bytes), each with the first line that holds it, from 1; none: the
 * file gives no key. `notSecret`: texts of it that are no secret.
 */
export function keyValues(
  content: string,
  notSecret: readonly string[],
): ReadonlyMap<string, number> {
  const text = content.replace(BYTE_ORDER_MARK, '')
  const listed = notSecret.flatMap(readings)
  const isKey = (run: string): boolean =>
    /[A-Za-z0-9]/.test(run) && !isName(run) && !listed.some(l => l.includes(run))
  const keys = new Map<string, number>()
  const add = (key: string, line: number) => {
    for (const s of spellings(key)) if (!keys.has(s)) keys.set(s, line)
  }
  const lines = withoutPublicParts(text.replaceAll(WRITTEN_BREAK, ' ')).split('\n')
  for (const [i, line] of lines.entries())
    for (const run of runsIn(line).filter(isKey)) add(run, i + 1)
  const rows = text.split('\n').map((row, i) => ({ row: row.trim(), line: i + 1 }))
  const [only, ...more] = rows.filter(({ row }) => row !== '' && !COMMENT.test(row))
  if (only === undefined || more.length > 0) return keys
  const { row, line } = only
  // U+FFFD: bytes that are no UTF-8. No text would ever match them, so the file is refused instead.
  const isPhrase = row.length >= PHRASE_MIN && !SETTING.test(row) && !row.includes('\uFFFD')
  if (isPhrase && runsIn(row).length === 0 && isKey(row)) add(row, line)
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

  /** `values`: key value -> label of the file and line it came from. */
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
