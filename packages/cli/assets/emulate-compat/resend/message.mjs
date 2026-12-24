// One email of a `POST /emails` or `POST /emails/batch` body: checked against the fields Resend documents
// (https://resend.com/docs/api-reference/emails/send-email), then written as the MIME message its recipients get.
// The error names, statuses and base texts are those of https://resend.com/docs/api-reference/errors; Resend documents
// no text for a single bad field, so the detail after the base text is Kovo's.
import { randomBytes } from 'node:crypto'

/**
 * @typedef {{ name: string, address: string }} Mailbox `name` is '' when the field gave none
 * @typedef {{ filename: string, type: string, contentId: string | null, bytes: Buffer }} Attachment
 * @typedef {{ from: Mailbox, to: Mailbox[], cc: Mailbox[], bcc: Mailbox[], replyTo: Mailbox[], subject: string,
 *   html: string | null, text: string | null, headers: [string, string][], attachments: Attachment[] }} Email
 */

/** An error answer in Resend's shape. */
export class ResendError extends Error {
  /** @param {number} status @param {string} code Resend's error `name` @param {string} message */
  constructor(status, code, message) {
    super(message)
    this.status = status
    this.code = code
  }
}

/** @param {string} detail */
export const invalid = detail =>
  new ResendError(400, 'validation_error', `An error was found with one or more fields in the request. ${detail}`)
/** What the fake does not serve is refused by name, never answered with a made-up success. @param {string} what */
export const notServed = what => new ResendError(501, 'application_error', `Kovo's Resend fake does not serve ${what}.`)

/** Documented limits: recipients in `to`, and the characters of a tag's name and value. */
const MAX_TO = 50
const TAG_PART = /^[A-Za-z0-9_-]{1,256}$/
/** Fields that need something only a real Resend account has. */
const UNSERVED_FIELDS = { scheduled_at: 'scheduled emails', template: 'stored templates', topic_id: 'topics' }
/** An address SMTP can carry: printable ASCII around one `@`, without spaces or angle brackets. */
const ADDRESS = /^[!-;=?A-~]+@[!-;=?A-~]+$/
const HEADER_NAME = /^[!-9;-~]+$/
const LINE_BREAK = /[\r\n\0]/
const MEDIA_TYPE = /^[A-Za-z0-9.+-]+\/[A-Za-z0-9.+-]+(?:;[ -~]*)?$/

const isObject = value => value !== null && typeof value === 'object' && !Array.isArray(value)
/** A field that is absent; clients also send null for one they leave out. */
const absent = value => value === undefined || value === null

/** @param {string} field @param {unknown} value @returns {Mailbox} */
function mailbox(field, value) {
  const named = typeof value === 'string' ? /^([^<>]*)<([^<>]*)>$/.exec(value.trim()) : null
  const [name, address] = named === null ? ['', String(value).trim()] : [named[1].trim(), named[2].trim()]
  if (typeof value !== 'string' || !ADDRESS.test(address) || LINE_BREAK.test(name))
    throw invalid(`The \`${field}\` field needs addresses written \`email@example.com\` or \`Name <email@example.com>\`.`)
  return { name: name.replace(/^"(.*)"$/, '$1'), address }
}

/** A `string | string[]` address field. @param {string} field @param {unknown} value @returns {Mailbox[]} */
const mailboxes = (field, value) =>
  absent(value) ? [] : (Array.isArray(value) ? value : [value]).map(one => mailbox(field, one))

/** @param {string} field @param {unknown} value @returns {string | null} */
function optionalString(field, value) {
  if (absent(value)) return null
  if (typeof value !== 'string') throw invalid(`The \`${field}\` field must be a string.`)
  return value
}

/** @param {unknown} value @returns {[string, string][]} */
function customHeaders(value) {
  if (absent(value)) return []
  if (!isObject(value)) throw invalid('The `headers` field must be an object.')
  return Object.entries(value).map(([name, text]) => {
    if (!HEADER_NAME.test(name) || typeof text !== 'string' || LINE_BREAK.test(text))
      throw invalid('The `headers` field must map header names to one-line strings.')
    // These describe the body, which the message writes itself.
    if (name.toLowerCase().startsWith('content-')) throw invalid(`The \`headers\` field cannot set \`${name}\`.`)
    return [name, text]
  })
}

/** Tags label an email in Resend's dashboard and webhooks; recipients never see them, so they are only checked. */
function checkTags(value) {
  if (absent(value)) return
  if (!Array.isArray(value) || !value.every(t => isObject(t) && TAG_PART.test(t.name) && TAG_PART.test(t.value)))
    throw invalid(
      'The `tags` field must list `name` and `value` pairs of at most 256 ASCII letters, numbers, underscores or dashes.',
    )
}

/** @param {unknown} value @returns {Attachment[]} */
function attachments(value) {
  if (absent(value)) return []
  if (!Array.isArray(value) || !value.every(isObject)) throw invalid('The `attachments` field must be an array of objects.')
  return value.map(({ content, path, filename, content_type: type, content_id: contentId }) => {
    if (absent(content)) {
      if (absent(path)) throw new ResendError(422, 'invalid_attachment', 'Attachment must have either a `content` or `path`.')
      throw notServed('attachments fetched from a `path`')
    }
    // Base64 text, or a Node Buffer as `JSON.stringify` writes one.
    const buffer = isObject(content) && Array.isArray(content.data)
    if (typeof content !== 'string' && !buffer) throw invalid('An attachment `content` must be a Base64 string or a buffer.')
    if (!absent(type) && !(typeof type === 'string' && MEDIA_TYPE.test(type)))
      throw invalid('An attachment `content_type` must be a media type.')
    const id = optionalString('content_id', contentId)
    if (id !== null && !/^[!-;=?-~]+$/.test(id)) throw invalid('An attachment `content_id` must be one word.')
    return {
      filename: optionalString('filename', filename) ?? 'attachment',
      type: type ?? 'application/octet-stream',
      contentId: id,
      bytes: buffer ? Buffer.from(content.data) : Buffer.from(content, 'base64'),
    }
  })
}

/** @param {unknown} raw one email as the API takes it @returns {Email} */
export function parseEmail(raw) {
  if (!isObject(raw)) throw invalid('An email must be a JSON object.')
  for (const [field, what] of Object.entries(UNSERVED_FIELDS)) if (!absent(raw[field])) throw notServed(what)
  const missing = ['from', 'to', 'subject'].filter(field => absent(raw[field]))
  if (absent(raw.html) && absent(raw.text)) missing.push('html or text')
  if (missing.length > 0)
    throw new ResendError(
      422,
      'missing_required_field',
      `The request body is missing one or more required fields: ${missing.join(', ')}.`,
    )
  const to = mailboxes('to', raw.to)
  if (to.length === 0 || to.length > MAX_TO) throw invalid(`The \`to\` field takes 1 to ${MAX_TO} addresses.`)
  checkTags(raw.tags)
  return {
    from: mailbox('from', raw.from),
    to,
    cc: mailboxes('cc', raw.cc),
    bcc: mailboxes('bcc', raw.bcc),
    replyTo: mailboxes('reply_to', raw.reply_to),
    subject: optionalString('subject', raw.subject) ?? '',
    html: optionalString('html', raw.html),
    text: optionalString('text', raw.text),
    headers: customHeaders(raw.headers),
    attachments: attachments(raw.attachments),
  }
}

/** Characters per RFC 2047 encoded word: 45 bytes at most in UTF-8, which stay inside its 75-character limit. */
const WORD_CHARS = 11

/** Header text as it is when plain ASCII, else as RFC 2047 encoded words (never splitting a character). @param {string} text */
function headerText(text) {
  if (/^[ -~]*$/.test(text) && !text.includes('=?')) return text
  const chars = [...text]
  const words = []
  for (let i = 0; i < chars.length; i += WORD_CHARS)
    words.push(`=?UTF-8?B?${Buffer.from(chars.slice(i, i + WORD_CHARS).join('')).toString('base64')}?=`)
  return words.join('\r\n ')
}

/** @param {Mailbox} box */
function written({ name, address }) {
  if (name === '') return address
  const plain = /^[ -~]*$/.test(name) && !name.includes('=?')
  return `${plain ? `"${name.replace(/["\\]/g, '\\$&')}"` : headerText(name)} <${address}>`
}

/** A MIME part with several inside. @param {string} kind @param {string[]} parts each with its own headers */
function multipart(kind, parts) {
  const boundary = `kovo-${randomBytes(18).toString('hex')}`
  const inner = parts.map(part => `--${boundary}\r\n${part}\r\n`).join('')
  return `Content-Type: multipart/${kind}; boundary="${boundary}"\r\n\r\n${inner}--${boundary}--`
}

/** The body stays readable text in the catcher's raw record (`8bit`). @param {string} type @param {string} text */
const textPart = (type, text) =>
  `Content-Type: ${type}; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n${text.replace(/\r\n|\r|\n/g, '\r\n')}`

/** @param {Attachment} attachment */
function attachmentPart({ filename, type, contentId, bytes }) {
  const plain = filename.replace(/[^ -~]|["\\]/g, '_')
  const exact = plain === filename ? '' : `; filename*=UTF-8''${encodeURIComponent(filename.toWellFormed())}`
  return [
    `Content-Type: ${type}`,
    `Content-Disposition: ${contentId === null ? 'attachment' : 'inline'}; filename="${plain}"${exact}`,
    ...(contentId === null ? [] : [`Content-ID: <${contentId}>`]),
    'Content-Transfer-Encoding: base64',
    '',
    bytes.toString('base64').replace(/.{76}(?=.)/g, '$&\r\n'),
  ].join('\r\n')
}

/**
 * The email as SMTP carries it. Bcc recipients are only in the envelope. Resend also derives a plain-text part when only
 * `html` is given; the fake sends what the app wrote and adds nothing.
 * @param {Email} email @param {{ id: string, now: number }} sent @returns {import('./smtp.mjs').OutgoingMail}
 */
export function toMail(email, { id, now }) {
  const { from, to, cc, bcc, replyTo, subject, html, text } = email
  const list = boxes => boxes.map(written).join(',\r\n ')
  const headers = [
    `From: ${written(from)}`,
    `To: ${list(to)}`,
    ...(cc.length === 0 ? [] : [`Cc: ${list(cc)}`]),
    ...(replyTo.length === 0 ? [] : [`Reply-To: ${list(replyTo)}`]),
    `Subject: ${headerText(subject)}`,
    `Date: ${new Date(now).toUTCString().replace('GMT', '+0000')}`,
    `Message-ID: <${id}@api.resend.com>`,
    'MIME-Version: 1.0',
    ...email.headers.map(([name, value]) => `${name}: ${headerText(value)}`),
  ]
  // `text: ""` opts out of a plain-text version.
  const bodies = [
    ...(text === null || (text === '' && html !== null) ? [] : [textPart('text/plain', text)]),
    ...(html === null ? [] : [textPart('text/html', html)]),
  ]
  const body = bodies.length === 1 ? bodies[0] : multipart('alternative', bodies)
  const files = email.attachments.map(attachmentPart)
  return {
    from: from.address,
    to: [...new Set([...to, ...cc, ...bcc].map(box => box.address))],
    raw: `${headers.join('\r\n')}\r\n${files.length === 0 ? body : multipart('mixed', [body, ...files])}`,
  }
}
