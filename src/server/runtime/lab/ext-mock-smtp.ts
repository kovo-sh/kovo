/**
 * c57 M2 bounded mock SMTP inbox: an RFC 5321 server session (`EHLO`/`HELO`, `MAIL FROM`, `RCPT TO`, `DATA`, `RSET`,
 * `NOOP`, `QUIT`) fed raw bytes by the host listener, plus a host-only capture query API. The user's agent reads the same
 * records with `kovo lab mail` (`lab-mail.ts`): a sign-up, invite or reset link has nobody else to open it.
 *
 * Untrusted target frames are bounded twice by the capture budget (<= `CAPTURED_WIRE_VAULT_MAX_BYTES`): an
 * unterminated command line past the budget closes the session (`500`, typed `line_too_long`), and a transaction
 * whose envelope + DATA bytes pass it is consumed in discard mode (never buffered) and rejected with `552`
 * (typed `message_too_large`). Accepted mail lands in a FIFO {@link CaptureRing}; querying a recipient or message
 * the ring evicted raises `SEED_RECIPE_DRIFT` (`stage: 'ext_capture_evicted'`).
 */
import { Parser, type Handler } from 'htmlparser2'
import { z } from 'zod'
import { CaptureRing } from './ext-mock-http.ts'
import type { CaptureRingTelemetry } from './ext-mock-http.ts'
import type { LabPhysicalSensorJournal, LabSensorPeer } from './physical-sensor-envelope.ts'

export interface CapturedMail {
  seq: number
  mailFrom: string
  rcptTo: string[]
  subject: string
  /** Dot-unstuffed DATA bytes as a `latin1` (byte-preserving) string. */
  raw: string
  receivedAtMs: number
}

/** A plain-text mail that Kovo's own service writes, for a provider it stands for. */
export interface OutgoingMail {
  readonly from: string
  readonly to: string
  readonly subject: string
  readonly text: string
}

/** What a reader of the mail would see, in the media type the app sent it in. */
export interface MailBody {
  type: 'text/plain' | 'text/html'
  text: string
}

export type SmtpProtocolErrorCode =
  | 'line_too_long'
  | 'message_too_large'
  | 'recipients_too_large'
  | 'bad_sequence'
  | 'syntax'

/** Typed protocol rejection the session answered (the reply already went to the client). */
export interface SmtpProtocolError {
  code: SmtpProtocolErrorCode
  reply: string
}

export interface SmtpFeedResult {
  replies: string[]
  close: boolean
  errors: SmtpProtocolError[]
}

export interface SmtpInboxTelemetry extends CaptureRingTelemetry {
  protocolErrors: Record<SmtpProtocolErrorCode, number>
}

/** Strips unknown keys: mail persisted before `messageId` was removed still carries one. */
const mailSchema = z.object({
  seq: z.number().int().positive(),
  mailFrom: z.string(),
  rcptTo: z.array(z.string()),
  subject: z.string(),
  raw: z.string(),
  receivedAtMs: z.number(),
})
const errorCounts = z.strictObject({
  line_too_long: z.number().int().nonnegative(),
  message_too_large: z.number().int().nonnegative(),
  recipients_too_large: z.number().int().nonnegative(),
  bad_sequence: z.number().int().nonnegative(),
  syntax: z.number().int().nonnegative(),
})
const inboxStateSchema = z.strictObject({ ring: z.unknown(), protocolErrors: errorCounts })

const LF = 0x0a
const CRLF = '\r\n'

function mailBuckets(mail: CapturedMail): readonly string[] {
  return mail.rcptTo.map(normalizeAddress)
}

function normalizeAddress(address: string): string {
  return address.trim().toLowerCase()
}

export class MockSmtpInbox {
  readonly #ring: CaptureRing<CapturedMail>
  readonly #nowMs: () => number
  readonly #errors: Record<SmtpProtocolErrorCode, number>
  readonly #sensors: LabPhysicalSensorJournal

  constructor(
    ring: CaptureRing<CapturedMail>,
    errors: Record<SmtpProtocolErrorCode, number>,
    nowMs: () => number,
    sensors: LabPhysicalSensorJournal,
  ) {
    this.#ring = ring
    this.#errors = errors
    this.#nowMs = nowMs
    this.#sensors = sensors
  }

  static create(
    captureBudgetBytes: number,
    nowMs: () => number,
    sensors: LabPhysicalSensorJournal,
  ): MockSmtpInbox {
    const errors = {
      line_too_long: 0,
      message_too_large: 0,
      recipients_too_large: 0,
      bad_sequence: 0,
      syntax: 0,
    }
    return new MockSmtpInbox(
      new CaptureRing('smtp_inbox', captureBudgetBytes, mailBuckets),
      errors,
      nowMs,
      sensors,
    )
  }

  static restore(
    raw: unknown,
    nowMs: () => number,
    sensors: LabPhysicalSensorJournal,
  ): MockSmtpInbox {
    const state = inboxStateSchema.parse(raw)
    return new MockSmtpInbox(
      CaptureRing.restore('smtp_inbox', state.ring, mailSchema, mailBuckets),
      { ...state.protocolErrors },
      nowMs,
      sensors,
    )
  }

  get captureBudgetBytes(): number {
    return this.#ring.budgetBytes
  }

  /** New per-connection protocol session bound to this inbox and its kernel-attested peer. */
  openSession(hostname: string, peer: LabSensorPeer): SmtpSession {
    return new SmtpSession(this, hostname, peer)
  }

  /** Host-only: retained mail matching the filter (oldest first); a match the ring may have evicted raises drift. */
  list(filter: { to?: string }): CapturedMail[] {
    const to = filter.to === undefined ? null : normalizeAddress(filter.to)
    return this.#ring.query(
      mail => to === null || mail.rcptTo.some(r => normalizeAddress(r) === to),
      to,
    )
  }

  /** Host-only: one captured message by seq; evicted seqs raise `SEED_RECIPE_DRIFT`. */
  get(seq: number): CapturedMail {
    return this.#ring.get(seq)
  }

  /** Host-only: the readable body of message `seq`: its first plain-text part, else its first HTML one; null for none. */
  bodyText(seq: number): MailBody | null {
    const parts = mimeParts(Buffer.from(this.#ring.get(seq).raw, 'latin1'))
    for (const type of ['text/plain', 'text/html'] as const) {
      const part = parts.find(p => p.type === type && p.text.trim() !== '')
      if (part !== undefined) return { type, text: part.text }
    }
    return null
  }

  /**
   * Host-only: the text of message `seq` line by line, its subject first. In an HTML body the text between two tags is a
   * line of its own, so what the app put in an element of its own (a one-time code) stands alone.
   */
  textLines(seq: number): string[] {
    const body = this.bodyText(seq)
    const text =
      body === null ? [] : body.type === 'text/html' ? htmlTexts(body.text) : body.text.split('\n')
    return [this.#ring.get(seq).subject, ...text].map(line => line.trim()).filter(Boolean)
  }

  /**
   * Host-only: the unique http(s) links a reader of message `seq` could open (document order): the `href` of each anchor
   * in its HTML parts and each URL written in its plain-text parts. Other parts have none.
   */
  extractLinks(seq: number): string[] {
    const parts = mimeParts(Buffer.from(this.#ring.get(seq).raw, 'latin1'))
    return [
      ...new Set(
        parts.flatMap(({ type, text }) => {
          if (type === 'text/html') return anchorLinks(text)
          return type === 'text/plain' ? writtenUrls(text) : []
        }),
      ),
    ]
  }

  telemetry(): SmtpInboxTelemetry {
    return { ...this.#ring.telemetry(), protocolErrors: { ...this.#errors } }
  }

  snapshot(): z.infer<typeof inboxStateSchema> {
    return { ring: this.#ring.snapshot(), protocolErrors: { ...this.#errors } }
  }

  /** Counts a rejection. A mail refused for its size (`552`) is also a sensor gap: the target sent one that no record shows. */
  recordError(code: SmtpProtocolErrorCode): void {
    this.#errors[code] += 1
    if (code === 'message_too_large') this.#recordLostDelivery()
  }

  #recordLostDelivery(): void {
    this.#sensors.recordSensorGap(1, ['smtp_delivery'])
  }

  /** Host-only: {@link capture}s a mail of Kovo's own service. No client delivers it, so there is no peer. */
  deliver({ from, to, subject, text }: OutgoingMail): number | null {
    // Encoded, no text of an app can start a header or a part of its own.
    const encoded = (value: string): string => Buffer.from(value, 'utf8').toString('base64')
    // @syntactic-regex: rfc RFC 2045 §6.8 — base64 in lines of 76 characters
    const lines = encoded(text).match(/.{1,76}/g) ?? []
    const data = [
      `From: <${from}>`,
      `To: <${to}>`,
      `Subject: =?utf-8?B?${encoded(subject)}?=`,
      `Date: ${new Date(this.#nowMs()).toUTCString()}`,
      'MIME-Version: 1.0',
      'Content-Type: text/plain; charset=utf-8',
      'Content-Transfer-Encoding: base64',
      '',
      ...lines,
      '',
    ]
    const bytes = Buffer.from(data.join(CRLF), 'utf8')
    const envelopeBytes = Buffer.byteLength(from) + Buffer.byteLength(to)
    const envelope = { mailFrom: from, rcptTo: [to] }
    const seq = this.capture(envelope, bytes, envelopeBytes, { kind: 'host_observer' })
    if (seq === null) this.#recordLostDelivery()
    return seq
  }

  /**
   * Admits one completed transaction; returns the queued seq or null when it alone exceeds the budget. An admitted
   * mail also lands as an `smtp_delivery` physical sensor envelope.
   */
  capture(
    envelope: { mailFrom: string; rcptTo: string[] },
    data: Buffer,
    envelopeBytes: number,
    peer: LabSensorPeer,
  ): number | null {
    const raw = data.toString('latin1')
    const headers = parseHeaders(headerBlock(raw))
    const receivedAtMs = this.#nowMs()
    const seq = this.#ring.append(Math.max(envelopeBytes + data.length, 1), seq => ({
      seq,
      mailFrom: envelope.mailFrom,
      rcptTo: [...envelope.rcptTo],
      subject: decodeEncodedWords(headers.get('subject') ?? ''),
      raw,
      receivedAtMs,
    }))
    if (seq !== null) {
      const { mailFrom, rcptTo } = envelope
      this.#sensors.record(
        { kind: 'smtp_delivery', mailSeq: seq, mailFrom, rcptTo: [...rcptTo], peer },
        { kind: 'bytes', bytes: data },
      )
    }
    return seq
  }
}

type SessionMode = { kind: 'command' } | { kind: 'data'; chunks: Buffer[]; oversize: boolean }

/** One SMTP connection: feed raw bytes, write back `replies`, close when `close` is set. */
class SmtpSession {
  readonly #inbox: MockSmtpInbox
  readonly #hostname: string
  readonly #budget: number
  readonly #peer: LabSensorPeer
  #greeted = false
  #mailFrom: string | null = null
  #rcptTo: string[] = []
  /** Envelope + DATA bytes of the open transaction, checked against the budget. */
  #txBytes = 0
  #mode: SessionMode = { kind: 'command' }
  #pending: Buffer[] = []
  #pendingBytes = 0
  #pendingOverflow = false
  #closed = false

  constructor(inbox: MockSmtpInbox, hostname: string, peer: LabSensorPeer) {
    this.#inbox = inbox
    this.#hostname = hostname
    this.#peer = peer
    this.#budget = inbox.captureBudgetBytes
  }

  greeting(): string {
    return `220 ${this.#hostname} ESMTP lab mock${CRLF}`
  }

  feed(chunk: Buffer): SmtpFeedResult {
    const out: SmtpFeedResult = { replies: [], close: false, errors: [] }
    let start = 0
    while (start < chunk.length && !this.#closed) {
      const nl = chunk.indexOf(LF, start)
      this.#appendPartial(chunk.subarray(start, nl === -1 ? chunk.length : nl), out)
      if (nl === -1 || this.#closed) break
      start = nl + 1
      const overflowed = this.#pendingOverflow
      const line = Buffer.concat(this.#pending)
      this.#pending = []
      this.#pendingBytes = 0
      this.#pendingOverflow = false
      this.#onLine(
        line[line.length - 1] === 0x0d ? line.subarray(0, line.length - 1) : line,
        overflowed,
        out,
      )
    }
    out.close = this.#closed
    return out
  }

  #reject(out: SmtpFeedResult, code: SmtpProtocolErrorCode, reply: string): void {
    out.replies.push(`${reply}${CRLF}`)
    out.errors.push({ code, reply })
    this.#inbox.recordError(code)
  }

  #appendPartial(part: Buffer, out: SmtpFeedResult): void {
    if (part.length === 0 || this.#pendingOverflow) return
    if (this.#mode.kind === 'command' && this.#pendingBytes + part.length > this.#budget) {
      this.#reject(out, 'line_too_long', '500 5.5.6 Command line exceeds the capture budget')
      this.#closed = true
      return
    }
    if (
      this.#mode.kind === 'data' &&
      this.#txBytes + this.#pendingBytes + part.length > this.#budget
    ) {
      this.#markOversize()
      this.#pending = []
      this.#pendingBytes = 0
      this.#pendingOverflow = true
      return
    }
    this.#pending.push(Buffer.from(part))
    this.#pendingBytes += part.length
  }

  #markOversize(): void {
    if (this.#mode.kind !== 'data') return
    this.#mode = { kind: 'data', chunks: [], oversize: true }
  }

  #resetTransaction(): void {
    this.#mailFrom = null
    this.#rcptTo = []
    this.#txBytes = 0
    this.#mode = { kind: 'command' }
  }

  #onLine(line: Buffer, overflowed: boolean, out: SmtpFeedResult): void {
    const mode = this.#mode
    if (mode.kind === 'data') {
      if (!overflowed && line.length === 1 && line[0] === 0x2e) {
        this.#endData(mode, out)
        return
      }
      if (mode.oversize || overflowed) return
      const unstuffed = line[0] === 0x2e ? line.subarray(1) : line
      this.#txBytes += unstuffed.length + 2
      if (this.#txBytes > this.#budget) {
        this.#markOversize()
        return
      }
      mode.chunks.push(unstuffed, Buffer.from(CRLF))
      return
    }
    this.#onCommand(line.toString('latin1'), out)
  }

  #endData(mode: Extract<SessionMode, { kind: 'data' }>, out: SmtpFeedResult): void {
    const envelope = { mailFrom: this.#mailFrom ?? '', rcptTo: this.#rcptTo }
    const envelopeBytes =
      Buffer.byteLength(envelope.mailFrom) +
      this.#rcptTo.reduce((sum, r) => sum + Buffer.byteLength(r), 0)
    const seq = mode.oversize
      ? null
      : this.#inbox.capture(envelope, Buffer.concat(mode.chunks), envelopeBytes, this.#peer)
    this.#resetTransaction()
    if (seq === null)
      this.#reject(out, 'message_too_large', '552 5.3.4 Message size exceeds the capture budget')
    else out.replies.push(`250 2.0.0 Ok: queued as ${seq}${CRLF}`)
  }

  #onCommand(line: string, out: SmtpFeedResult): void {
    const space = line.indexOf(' ')
    const verb = (space === -1 ? line : line.substring(0, space)).toUpperCase()
    const arg = space === -1 ? '' : line.substring(space + 1).trim()
    const ok = (reply: string): void => {
      out.replies.push(`${reply}${CRLF}`)
    }
    switch (verb) {
      case 'EHLO':
        this.#greeted = true
        this.#resetTransaction()
        ok(
          `250-${this.#hostname}${CRLF}250-SIZE ${this.#budget}${CRLF}250-8BITMIME${CRLF}250 PIPELINING`,
        )
        return
      case 'HELO':
        this.#greeted = true
        this.#resetTransaction()
        ok(`250 ${this.#hostname}`)
        return
      case 'MAIL': {
        if (!this.#greeted || this.#mailFrom !== null)
          return this.#reject(out, 'bad_sequence', '503 5.5.1 Bad sequence of commands')
        const m = /^FROM:\s*<([^>]*)>(.*)$/i.exec(arg)
        if (m === null) return this.#reject(out, 'syntax', '501 5.5.4 Syntax: MAIL FROM:<address>')
        const declared = /(?:^|\s)SIZE=(\d+)/i.exec(m[2] ?? '')
        if (declared !== null && Number(declared[1]) > this.#budget) {
          return this.#reject(
            out,
            'message_too_large',
            '552 5.3.4 Declared SIZE exceeds the capture budget',
          )
        }
        this.#mailFrom = m[1] ?? ''
        this.#txBytes = Buffer.byteLength(this.#mailFrom)
        ok('250 2.1.0 Ok')
        return
      }
      case 'RCPT': {
        if (this.#mailFrom === null)
          return this.#reject(out, 'bad_sequence', '503 5.5.1 Need MAIL before RCPT')
        const m = /^TO:\s*<([^>]+)>/i.exec(arg)
        if (m === null) return this.#reject(out, 'syntax', '501 5.5.4 Syntax: RCPT TO:<address>')
        const rcpt = m[1] ?? ''
        if (this.#txBytes + Buffer.byteLength(rcpt) > this.#budget) {
          return this.#reject(
            out,
            'recipients_too_large',
            '452 4.5.3 Recipients exceed the capture budget',
          )
        }
        this.#txBytes += Buffer.byteLength(rcpt)
        this.#rcptTo.push(rcpt)
        ok('250 2.1.5 Ok')
        return
      }
      case 'DATA':
        if (this.#rcptTo.length === 0)
          return this.#reject(out, 'bad_sequence', '503 5.5.1 Need RCPT before DATA')
        this.#mode = { kind: 'data', chunks: [], oversize: false }
        ok('354 End data with <CR><LF>.<CR><LF>')
        return
      case 'RSET':
        this.#resetTransaction()
        ok('250 2.0.0 Ok')
        return
      case 'NOOP':
        ok('250 2.0.0 Ok')
        return
      case 'VRFY':
        ok('252 2.1.5 Cannot VRFY user')
        return
      case 'QUIT':
        ok('221 2.0.0 Bye')
        this.#closed = true
        return
      default:
        this.#reject(out, 'syntax', '500 5.5.2 Command unrecognized')
    }
  }
}

/** Header block of a raw message (everything before the first blank line). */
function headerBlock(raw: string): string {
  const split = /\r?\n\r?\n/.exec(raw)
  return split === null ? raw : raw.substring(0, split.index)
}

function bodyOf(raw: string): string {
  const split = /\r?\n\r?\n/.exec(raw)
  return split === null ? '' : raw.substring(split.index + split[0].length)
}

/** Unfolded, lower-cased header map (first occurrence wins). */
function parseHeaders(block: string): Map<string, string> {
  const headers = new Map<string, string>()
  for (const line of block.replace(/\r?\n[ \t]+/g, ' ').split(/\r?\n/)) {
    const colon = line.indexOf(':')
    if (colon <= 0) continue
    const name = line.substring(0, colon).trim().toLowerCase()
    if (!headers.has(name)) headers.set(name, line.substring(colon + 1).trim())
  }
  return headers
}

function headerParam(value: string, param: string): string | null {
  for (const piece of value.split(';').slice(1)) {
    const eq = piece.indexOf('=')
    if (eq !== -1 && piece.substring(0, eq).trim().toLowerCase() === param)
      return piece
        .substring(eq + 1)
        .trim()
        .replace(/^"(.*)"$/, '$1')
  }
  return null
}

/** Decodes bytes in a MIME charset Node supports natively; other charsets decode as `latin1` (byte-preserving). */
function decodeCharset(bytes: Buffer, charset: string | null): string {
  const label = (charset ?? 'utf-8').toLowerCase()
  if (label === 'utf-8' || label === 'utf8' || label === 'us-ascii') return bytes.toString('utf8')
  return bytes.toString('latin1')
}

function decodeQuotedPrintable(text: string): Buffer {
  const joined = text.replace(/=\r?\n/g, '')
  return Buffer.from(
    joined.replace(/=([0-9A-Fa-f]{2})/g, (_m, hex: string) =>
      String.fromCharCode(Number.parseInt(hex, 16)),
    ),
    'latin1',
  )
}

/** RFC 2047 encoded-words (`=?charset?B|Q?text?=`) in a header value. */
function decodeEncodedWords(value: string): string {
  return value
    .replace(/(\?=)\s+(=\?)/g, '$1$2')
    .replace(
      /=\?([^?]+)\?([BbQq])\?([^?]*)\?=/g,
      (_m, charset: string, enc: string, text: string) =>
        decodeCharset(
          enc.toUpperCase() === 'B'
            ? Buffer.from(text, 'base64')
            : decodeQuotedPrintable(text.replace(/_/g, ' ')),
          charset,
        ),
    )
}

/** The text of a captured message (`raw`: its DATA bytes as `latin1`), every part's transfer encoding undone. */
export const mailTextOf = (raw: string): string =>
  [
    decodeEncodedWords(parseHeaders(headerBlock(raw)).get('subject') ?? ''),
    ...mimeParts(Buffer.from(raw, 'latin1')).map(p => p.text),
  ].join('\n')

/** Media type and decoded text of every leaf part, walked iteratively (untrusted nesting depth never grows the call stack). */
function mimeParts(raw: Buffer): { type: string; text: string }[] {
  const parts: { type: string; text: string }[] = []
  const work: string[] = [raw.toString('latin1')]
  for (let part = work.pop(); part !== undefined; part = work.pop()) {
    const headers = parseHeaders(headerBlock(part))
    const contentType = headers.get('content-type') ?? 'text/plain'
    const body = bodyOf(part)
    const boundary = headerParam(contentType, 'boundary')
    if (contentType.toLowerCase().startsWith('multipart/') && boundary !== null) {
      work.push(...splitMultipart(body, boundary).reverse())
      continue
    }
    const cte = (headers.get('content-transfer-encoding') ?? '7bit').toLowerCase()
    const bytes =
      cte === 'base64'
        ? Buffer.from(body, 'base64')
        : cte === 'quoted-printable'
          ? decodeQuotedPrintable(body)
          : Buffer.from(body, 'latin1')
    const type = (contentType.split(';', 1)[0] ?? '').trim().toLowerCase()
    parts.push({ type, text: decodeCharset(bytes, headerParam(contentType, 'charset')) })
  }
  return parts
}

function splitMultipart(body: string, boundary: string): string[] {
  const parts: string[] = []
  let current: string[] | null = null
  for (const line of body.split(/\r?\n/)) {
    const trimmed = line.trimEnd()
    if (trimmed === `--${boundary}--`) break
    if (trimmed === `--${boundary}`) {
      if (current !== null) parts.push(current.join(CRLF))
      current = []
      continue
    }
    current?.push(line)
  }
  if (current !== null) parts.push(current.join(CRLF))
  return parts
}

/** Reads start tags only: with every element void the parser keeps no open-element stack, so nesting costs nothing. */
class StartTagParser extends Parser {
  protected override isVoidElement(): boolean {
    return true
  }
}

/** The http(s) `href` of every anchor element, character references decoded. */
function anchorLinks(html: string): string[] {
  const links: string[] = []
  const parser = new StartTagParser({
    onopentag(name, { href }) {
      const link = name === 'a' && href !== undefined ? href.trim() : ''
      if (!URL.canParse(link)) return
      const { protocol } = new URL(link)
      if (protocol === 'http:' || protocol === 'https:') links.push(link)
    },
  })
  parser.end(html)
  return links
}

/** Tells end tags as they are written, still without a stack. */
class TagParser extends StartTagParser {
  readonly #onEndTag: () => void
  constructor(handler: Partial<Handler>, onEndTag: () => void) {
    super(handler)
    this.#onEndTag = onEndTag
  }
  override onclosetag(start: number, endIndex: number): void {
    this.#onEndTag()
    super.onclosetag(start, endIndex)
  }
}

/** The text between each two tags of `html`, character references decoded; a style sheet or script is no text. */
function htmlTexts(html: string): string[] {
  const texts = ['']
  let hidden = false
  const cut = (hides: boolean): void => {
    hidden = hides
    texts.push('')
  }
  const parser = new TagParser(
    {
      onopentag: name => cut(name === 'style' || name === 'script'),
      ontext(text) {
        if (!hidden) texts.push(`${texts.pop() ?? ''}${text}`)
      },
    },
    () => cut(false),
  )
  parser.end(html)
  return texts
}

/** Every RFC 3986 http(s) URL written in plain text. */
function writtenUrls(text: string): string[] {
  const urls = text
    .replace(/&amp;/gi, '&')
    .matchAll(/https?:\/\/[A-Za-z0-9\-._~:/?#[\]@!$&'()*+,;=%]+/g)
  return Array.from(urls, ([url]) => trimUrlTail(url))
}

/** Drops sentence punctuation glued to a URL tail and a closing paren or bracket with no opening partner. */
function trimUrlTail(url: string): string {
  let out = url
  for (;;) {
    const last = out[out.length - 1]
    if (last !== undefined && ".,;:!?'".includes(last)) out = out.substring(0, out.length - 1)
    else if (last === ')' && out.split('(').length < out.split(')').length)
      out = out.substring(0, out.length - 1)
    else if (last === ']' && out.split('[').length < out.split(']').length)
      out = out.substring(0, out.length - 1)
    else return out
  }
}
