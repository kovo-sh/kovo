/**
 * Our own keys, read from the credential files at run time and found in text byte for byte (public-push-guard.mts). The
 * values stay in this process: a match names the file it came from, never the value.
 *
 * A credential file gives: every token of 20 or more characters of `[A-Za-z0-9_\-+/=]` with a letter and a digit (of
 * `NAME=value` also the value alone), the body lines of a PEM private key, and the whole trimmed content.
 */

const TOKEN = /[A-Za-z0-9_\-+/=]{20,}/g
const TOKEN_MIN = 20
const PEM_LINE = /^[A-Za-z0-9+/=]{20,}$/
const PEM_BLOCK = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/g
/** A whole file shorter than this (`{}`, `true`) is no secret: it would match ordinary text everywhere. */
const WHOLE_FILE_MIN = 8

const isKeyToken = (t: string): boolean =>
  t.length >= TOKEN_MIN && /[A-Za-z]/.test(t) && /[0-9]/.test(t)

/** The values of one credential file (the class of text that counts as its key). */
export function keyValues(content: string): string[] {
  const out = new Set<string>()
  // A JSON credential file holds the line breaks of its PEM key as `\n`.
  const text = content.replaceAll(/\\[nrt]/g, '\n')
  const rest = text.replaceAll(PEM_BLOCK, (_block, label: string, body: string) => {
    if (!label.endsWith('PRIVATE KEY')) return '\n' // a certificate or public key is no secret
    const lines = body
      .split('\n')
      .map(l => l.trim())
      .filter(l => PEM_LINE.test(l))
    // The first of several lines says which kind of key it is, and is the same for every key of that kind.
    for (const l of lines.length > 1 ? lines.slice(1) : lines) out.add(l)
    return '\n'
  })
  for (const [token] of rest.matchAll(TOKEN)) {
    if (isKeyToken(token)) out.add(token)
    for (let at = token.indexOf('='); at >= 0; at = token.indexOf('=', at + 1))
      if (isKeyToken(token.slice(at + 1))) out.add(token.slice(at + 1))
  }
  const whole = content.replaceAll('\r\n', '\n').trim()
  if (whole.length >= WHOLE_FILE_MIN) out.add(whole)
  return [...out]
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
        if (value.equals(text.subarray(index, index + value.length)))
          out.push({ index, label })
    }
    return out
  }
}
