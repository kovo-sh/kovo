// The two long-lived channels of Google's browser library, `Listen` for data and `Write` for changes: a page reads everything but counts
// and transactions through the first, also a single `getDoc`. This server holds the page's channel (`page-channel.mjs`) and asks the
// emulator itself, so nothing goes on as it came, in either direction (`listen.mjs`, `write.mjs`).
import { checkNames, hasToken } from './calls.mjs'
import { openListen } from './listen.mjs'
import { createPageChannel } from './page-channel.mjs'
import { badRequest, fault, Refusal } from './refusals.mjs'
import { readMessageBody } from '../lab-firebase/read-message.mjs'
import { whoAsks } from './who.mjs'
import { openWrite } from './write.mjs'

const PATH = /^\/google\.firestore\.v1\.Firestore\/(Listen|Write)\/channel$/
const OPEN = { Listen: openListen, Write: openWrite }
const TYPE = { 'content-type': 'text/plain; charset=utf-8' }
/** How often the server looks whether a token has ended or a page is gone. No limit: both have their own. */
const LOOK_MS = 1000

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
  const [first, count] = ['ofs', 'count'].map(name => (/^\d+$/.test(form.get(name) ?? '') ? Number(form.get(name)) : NaN))
  if (Number.isNaN(first) || Number.isNaN(count)) return null
  const texts = []
  for (let i = 0; i < count; i++) {
    const text = form.get(`req${i}___data__`)
    if (text === null) return null
    texts.push(text)
  }
  return { first, texts }
}

/**
 * @param {{ keys: import('../lab-firebase/keys.mjs').LabKeys, now: () => number, project: string, database: string,
 *   emulator: ReturnType<typeof import('./emulator.mjs').createEmulator>, reader: ReturnType<typeof import('./messages.mjs').createReader>,
 *   log: (line: string) => void }} lab
 */
export function createChannels({ keys, now, project, database, emulator, reader, log }) {
  /**
   * By the names the pages know them by.
   * @type {Map<string, { kind: string, page: import('./page-channel.mjs').PageChannel, isStillTaken: () => boolean,
   *   dataChanged: () => void }>}
   */
  const channels = new Map()
  emulator.whenChanged(() => channels.forEach(({ dataChanged }) => dataChanged()))
  const looking = setInterval(() => {
    for (const { page, isStillTaken } of [...channels.values()]) if (isStillTaken()) page.look()
  }, LOOK_MS).unref()

  /** The names in a channel's address, judged. @param {string | null} asked */
  function checkDatabase(asked) {
    const [, itsProject, itsDatabase] = /^projects\/([^/]+)\/databases\/([^/]+)$/.exec(asked ?? '') ?? []
    if (itsProject === undefined) throw badRequest()
    checkNames({ project: itsProject, database: itsDatabase }, project)
  }

  /**
   * @param {'Listen' | 'Write'} kind @param {URLSearchParams} query @param {import('./who.mjs').Given} given
   * @returns {import('./page-channel.mjs').PageChannel}
   */
  function open(kind, query, given) {
    const who = whoAsks({ keys, now }, given)
    const note = (status, code) => log(`lab-firestore call="${kind}" who=${who.kind} status=${status} code=${code}`)
    /** Ends the channel over whatever was thrown. @param {unknown} error */
    const endOver = error => {
      if (!(error instanceof Refusal)) log(`lab-firestore call="${kind}" failed: ${error instanceof Error ? error.name : 'unknown'}`)
      const refusal = error instanceof Refusal ? error : fault()
      note(refusal.status, refusal.code)
      page.end(refusal)
    }
    /** A token ends for a channel when a plain call no longer takes it. */
    const isStillTaken = () => {
      if (who.kind === 'refused' || page.isOver()) return true
      const again = whoAsks({ keys, now }, given)
      if (again.kind !== 'refused') return true
      endOver(again.refusal)
      return false
    }
    const page = createPageChannel({
      now,
      onMessage: async text => {
        try {
          if (isStillTaken()) await asked.receive(text)
        } catch (error) {
          endOver(error)
        }
      },
      onOver: () => asked.over(),
      onGone: () => channels.delete(page.id),
    })
    const asked = OPEN[kind]({ who, database, page, emulator, reader, note, log })
    channels.set(page.id, { kind, page, isStillTaken, dataChanged: asked.dataChanged })
    try {
      if (who.kind === 'refused' && who.by === 'front') throw who.refusal
      checkDatabase(query.get('database'))
    } catch (error) {
      endOver(error)
    }
    return page
  }

  /**
   * Answers a request of a channel. @param {import('node:http').IncomingMessage} req @param {import('node:http').ServerResponse} res
   * @param {Record<string, string>} headers of every answer @returns {Promise<boolean>} false: it is none
   */
  async function answer(req, res, headers) {
    const [path, ...rest] = String(req.url).split('?')
    const kind = /** @type {'Listen' | 'Write' | undefined} */ (PATH.exec(path)?.[1])
    if (kind === undefined || (req.method !== 'GET' && req.method !== 'POST')) return false
    const query = new URLSearchParams(rest.join('?'))
    const say = (status, text) => void res.writeHead(status, { ...headers, ...TYPE }).end(text)
    const form = new URLSearchParams(req.method === 'GET' ? '' : (await readMessageBody(req)).toString('utf8'))
    const sid = query.get('SID')
    const found = channels.get(sid ?? '')
    const page = found?.kind === kind ? found.page : undefined
    // The library says goodbye without waiting for an answer, by whatever request the browser lets it make.
    if (query.get('TYPE') === 'terminate') {
      page?.drop()
      say(200, '')
      return true
    }
    if (sid === null && req.method === 'POST') {
      const messages = messagesIn(form)
      if (messages === null) say(400, 'Bad request')
      else {
        const lines = authorizationIn([...form.getAll('headers'), ...query.getAll('$httpHeaders')])
        const authorization = [...(req.headersDistinct.authorization ?? []), ...lines]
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
