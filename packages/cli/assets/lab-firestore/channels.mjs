// The two long-lived channels of Google's browser library, `Listen` for data and `Write` for changes: a page reads everything but counts
// and transactions through the first, also a single `getDoc`. This server holds the page's channel (`page-channel.mjs`) and asks the
// emulator itself, so nothing goes on as it came, in either direction. What is said in a channel: `streams.mjs`.
import { hasToken, json } from './calls.mjs'
import { createPageChannel } from './page-channel.mjs'
import { readMessageBody } from '../lab-sign-in/read-message.mjs'
import { Refusal, REQUEST_END } from './refusals.mjs'
import { checkDatabase, LOOK_MS } from './streams.mjs'
import { authorizationsOf } from './who.mjs'

const PATH = /^\/google\.firestore\.v1\.Firestore\/(Listen|Write)\/channel$/
const TYPE = { 'content-type': 'text/plain; charset=utf-8' }

/**
 * The tokens among the header lines the library puts into its first message. A name is one only when the colon follows it at once: with
 * a space between them the line is none, as at the real service. @param {string[]} blocks
 */
const authorizationIn = blocks =>
  blocks
    .flatMap(block => block.split('\r\n'))
    .filter(line => /^authorization:/i.test(line))
    .map(line => line.slice(line.indexOf(':') + 1).trim())

/** The messages of a request, or null: it is not whole. @param {URLSearchParams} form */
function messagesIn(form) {
  /** The first of each name, as `form.get` has it, which walks the whole form for each. @type {Map<string, string>} */
  const fields = new Map()
  for (const [name, value] of form) if (!fields.has(name)) fields.set(name, value)
  const [first, count] = ['ofs', 'count'].map(name => (/^\d+$/.test(fields.get(name) ?? '') ? Number(fields.get(name)) : NaN))
  if (Number.isNaN(first) || Number.isNaN(count) || count > fields.size) return null
  const texts = []
  for (let i = 0; i < count; i++) {
    const text = fields.get(`req${i}___data__`)
    if (text === undefined) return null
    texts.push(text)
  }
  return { first, texts }
}

/** @param {{ now: () => number, project: string, streams: ReturnType<typeof import('./streams.mjs').createStreams> }} lab */
export function createChannels({ now, project, streams }) {
  /** By the names the pages know them by. @type {Map<string, { kind: string, page: import('./page-channel.mjs').PageChannel }>} */
  const channels = new Map()
  const looking = setInterval(() => [...channels.values()].forEach(({ page }) => page.look()), LOOK_MS).unref()

  /**
   * @param {import('./streams.mjs').StreamKind} kind @param {URLSearchParams} query @param {import('./who.mjs').Given} given
   * @returns {import('./page-channel.mjs').PageChannel}
   */
  function open(kind, query, given) {
    const page = createPageChannel({
      now,
      onMessage: text => stream.receive(() => json(text)),
      // The page was answered 200 for the changes it handed over, so they are made without it too. To listen for nobody is no use.
      onOver: () => void (kind === 'Write' ? page.whenTaken().then(stream.over) : stream.over()),
      onGone: () => channels.delete(page.id),
    })
    const stream = streams.open(kind, given, page)
    channels.set(page.id, { kind, page })
    stream.begin(() => checkDatabase(query.get('database'), project))
    return page
  }

  /**
   * Answers a request of a channel. @param {import('./server.mjs').Req} req @param {import('./server.mjs').Res} res
   * @param {Record<string, string>} headers of every answer @returns {Promise<boolean>} false: it is none
   */
  async function answer(req, res, headers) {
    const [path, ...rest] = String(req.url).split('?')
    const kind = /** @type {import('./streams.mjs').StreamKind | undefined} */ (PATH.exec(path)?.[1])
    if (kind === undefined || (req.method !== 'GET' && req.method !== 'POST')) return false
    const query = new URLSearchParams(rest.join('?'))
    const say = (status, text) => void res.writeHead(status, { ...headers, ...TYPE }).end(text)
    const sid = query.get('SID')
    const pageNow = () => {
      const found = channels.get(sid ?? '')
      return found?.kind === kind ? found.page : undefined
    }
    // The library says goodbye without waiting for an answer, by whatever request the browser lets it make.
    if (query.get('TYPE') === 'terminate') {
      pageNow()?.drop()
      say(200, '')
      return true
    }
    const mayOpen = sid === null && req.method === 'POST'
    // Whoever names a channel that is not there costs no memory: Node throws away what of a message nobody read.
    const isRead = req.method === 'POST' && (mayOpen || pageNow() !== undefined)
    let body = ''
    try {
      if (isRead) body = (await readMessageBody(req, REQUEST_END)).toString('utf8')
    } catch (error) {
      if (!(error instanceof Refusal)) throw error
      say(error.status, error.message)
      return true
    }
    const form = new URLSearchParams(body)
    // Not before the message is here: the channel may have ended meanwhile, and then nothing of it is taken.
    const page = pageNow()
    if (mayOpen) {
      const messages = messagesIn(form)
      if (messages === null) say(400, 'Bad request')
      else {
        const lines = authorizationIn([...form.getAll('headers'), ...query.getAll('$httpHeaders')])
        const authorization = [...authorizationsOf(req), ...lines]
        const opened = open(kind, query, { authorization, inAddress: hasToken(query) })
        opened.take(messages.first, messages.texts)
        say(200, opened.opening())
      }
      return true
    }
    const upTo = Number(query.get('AID') ?? NaN)
    // The library opens a new channel when it reads these words.
    if (page === undefined) say(400, 'Error: Unknown SID')
    else if (!Number.isInteger(upTo) || !page.confirm(upTo)) say(400, 'Bad request')
    else if (req.method === 'GET') {
      res.writeHead(200, { ...headers, ...TYPE })
      page.listen(res, upTo, query.get('CI') !== '1')
    } else {
      const messages = messagesIn(form)
      if (messages === null) say(400, 'Bad request')
      else {
        page.take(messages.first, messages.texts)
        say(200, page.state())
      }
    }
    return true
  }

  return {
    answer,
    close() {
      clearInterval(looking)
      for (const { page } of [...channels.values()]) page.drop()
    },
  }
}
