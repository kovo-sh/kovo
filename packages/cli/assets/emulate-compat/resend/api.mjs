// Resend's sending API (https://resend.com/docs/api-reference): `POST /emails` and `POST /emails/batch`, answered with
// the documented bodies and errors. The key is checked before anything else, and an email is answered with an id only
// once the lab's mail catcher took it. The fake keeps no mail itself: `kovo lab mail` reads it from the catcher.
import { createHash, randomUUID } from 'node:crypto'
import { ResendError, invalid, notServed, parseEmail, toMail } from './message.mjs'
import { deliver } from './smtp.mjs'

/**
 * @typedef {import('./message.mjs').Email} Email
 * @typedef {{ emails: Email[], body: (ids: string[]) => object }} Sending the checked emails of a request, and its answer
 * @typedef {{ at: number, hash: string, state: { kind: 'sending' } | { kind: 'sent', body: object } }} Remembered a
 *   request made with an idempotency key
 */

/** Documented limits: emails per batch, characters of an idempotency key, and how long a key is remembered. */
const MAX_BATCH = 100
const MAX_IDEMPOTENCY_KEY = 256
const IDEMPOTENCY_MS = 24 * 60 * 60 * 1000

/** @param {unknown} json @returns {Sending} */
const single = json => ({ emails: [parseEmail(json)], body: ([id]) => ({ id }) })

/**
 * `x-batch-validation` (sent by the official SDK): `strict`, the default, refuses the whole batch for one bad email;
 * `permissive` sends the good ones and lists the others in `errors`.
 * @param {unknown} json @param {Headers} headers @returns {Sending}
 */
function batch(json, headers) {
  if (!Array.isArray(json) || json.length === 0 || json.length > MAX_BATCH)
    throw invalid(`A batch must be an array of 1 to ${MAX_BATCH} emails.`)
  const permissive = headers.get('x-batch-validation') === 'permissive'
  /** @type {Email[]} */
  const emails = []
  /** @type {{ index: number, message: string }[]} */
  const errors = []
  for (const [index, raw] of json.entries()) {
    try {
      const email = parseEmail(raw)
      if (email.attachments.length > 0) throw invalid('The `attachments` field is not supported in a batch.')
      emails.push(email)
    } catch (error) {
      if (!permissive || !(error instanceof ResendError)) throw error
      errors.push({ index, message: error.message })
    }
  }
  return { emails, body: ids => ({ data: ids.map(id => ({ id })), ...(permissive ? { errors } : {}) }) }
}

const SENDS = new Map([['/emails', single], ['/emails/batch', batch]])

/** @param {string} text */
function parseJson(text) {
  try {
    return JSON.parse(text)
  } catch {
    throw invalid('The body is not valid JSON.')
  }
}

/**
 * @param {{ key: string, mailCatcher: import('./smtp.mjs').MailCatcher, now: () => number }} lab `key`: the one API key
 *   the fake accepts
 * @returns {((req: import('../proxy.mjs').FixRequest) => Promise<Response>) & { kept: import('../keep/keeper.mjs').Kept }}
 */
export function createResend({ key, mailCatcher, now }) {
  /** @type {Map<string, Remembered>} */
  const remembered = new Map()

  /** @param {Headers} headers @param {boolean} sending */
  const authorize = (headers, sending) => {
    const authorization = headers.get('authorization')
    if (authorization === null) throw new ResendError(401, 'missing_api_key', 'Missing API Key')
    const presented = /^Bearer +(re_\S+)$/i.exec(authorization)?.[1]
    if (presented === key) return
    // The sending endpoints answer 401 for a key that does not exist, every other one 400; a malformed header is 400.
    throw new ResendError(sending && presented !== undefined ? 401 : 400, 'validation_error', 'API key is invalid')
  }

  /** @param {Sending} sending */
  const send = async ({ emails, body }) => {
    const mails = emails.map(email => ({ email, id: randomUUID() }))
    try {
      if (mails.length > 0) await deliver(mailCatcher, mails.map(({ email, id }) => toMail(email, { id, now: now() })))
    } catch (error) {
      const why = error instanceof Error ? error.message : String(error)
      throw new ResendError(500, 'application_error', `Kovo's Resend fake could not hand the email to the lab's mail catcher: ${why}`)
    }
    return body(mails.map(({ id }) => id))
  }

  /** @param {import('../proxy.mjs').FixRequest} req */
  const answer = async req => {
    const path = req.url.pathname
    const parse = req.method === 'POST' ? SENDS.get(path) : undefined
    authorize(req.headers, parse !== undefined)
    if (parse === undefined) throw notServed(`${req.method} ${path}`)
    const idempotencyKey = req.headers.get('idempotency-key')
    const text = (await req.body()).toString('utf8')
    if (idempotencyKey === null) return send(parse(parseJson(text), req.headers))
    if (idempotencyKey.length < 1 || idempotencyKey.length > MAX_IDEMPOTENCY_KEY)
      throw new ResendError(
        400,
        'invalid_idempotency_key',
        `Idempotency keys, if present, must have between 1 and ${MAX_IDEMPOTENCY_KEY} characters.`,
      )

    for (const [name, { at }] of remembered) if (now() - at >= IDEMPOTENCY_MS) remembered.delete(name)
    const name = `${path} ${idempotencyKey}`
    const hash = createHash('sha256').update(text).digest('hex')
    const earlier = remembered.get(name)
    if (earlier?.state.kind === 'sending')
      throw new ResendError(
        409,
        'concurrent_idempotent_requests',
        'There is another request in progress with the same idempotency key.',
      )
    if (earlier !== undefined && earlier.hash !== hash)
      throw new ResendError(
        409,
        'invalid_idempotent_request',
        'This idempotency key has been used with this HTTP method and endpoint within the last 24 hours, but the request ' +
          "body was modified and doesn't match the original request.",
      )
    if (earlier?.state.kind === 'sent') return earlier.state.body
    const sending = parse(parseJson(text), req.headers)
    remembered.set(name, { at: now(), hash, state: { kind: 'sending' } })
    try {
      const body = await send(sending)
      remembered.set(name, { at: now(), hash, state: { kind: 'sent', body } })
      return body
    } catch (error) {
      // Nothing was answered as sent, so a retry with the same key sends.
      remembered.delete(name)
      throw error
    }
  }

  const serve = async req => {
    try {
      return Response.json(await answer(req))
    } catch (error) {
      if (!(error instanceof ResendError)) throw error
      const { status, code, message } = error
      return Response.json({ statusCode: status, name: code, message }, { status })
    }
  }
  /** @type {import('../keep/keeper.mjs').Kept} the mail itself is in the lab's mail catcher */
  const kept = {
    // A send the stop cut short was never answered, so a retry with its key sends.
    save: () => new Map([...remembered].filter(([, { state }]) => state.kind === 'sent')),
    load: saved => saved.forEach((value, name) => remembered.set(name, value)),
    start() {},
  }
  return Object.assign(serve, { kept })
}
