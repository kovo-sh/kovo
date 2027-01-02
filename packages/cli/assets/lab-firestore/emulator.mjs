// Google's Firestore emulator, as the server beside it talks to it. The emulator judges the app's rules, and nothing else is left to
// it: it takes the word `owner` for the administrator and any text in the form of a token for a user, so it only ever hears of who asks
// what `who.mjs` has decided. Its own words never go on: a refusal by the rules quotes them.
import net from 'node:net'
import { changedDocuments, isInTransaction } from './calls.mjs'
import { openEmulatorChannel } from './emulator-channel.mjs'
import * as refusals from './refusals.mjs'

/**
 * @typedef {import('./calls.mjs').Asked} Asked
 * @typedef {import('./who.mjs').Asker} Asker
 * @typedef {{ kind: 'in_force', warnings: string[] } | { kind: 'refused', why: string }} RulesResult `why` and `warnings`: with the
 *   line and the column
 */

/** @param {string} text */
function jsonOrNull(text) {
  try {
    return JSON.parse(text)
  } catch {
    return null
  }
}

/** The error in an answer; one that is a list holds it in a list. @param {any} body */
const errorIn = body => (Array.isArray(body) ? body[0] : body)?.error

/** How long the server waits before it asks the emulator again: one that starts, or one that holds a document for a transaction. */
const PAUSE_MS = 100

/** @param {object} value */
const part = value => Buffer.from(JSON.stringify(value)).toString('base64url')
/** Who asks, in the emulator's own way. @param {Asker} asker @returns {Record<string, string>} */
function credentialOf(asker) {
  switch (asker.kind) {
    case 'visitor':
      return {}
    case 'administrator':
      return { authorization: 'Bearer owner' }
    case 'user':
      return { authorization: `Bearer ${part({ alg: 'none', typ: 'JWT' })}.${part(asker.claims)}.` }
    default:
      throw new Error(`unexpected asker ${JSON.stringify(asker)}`)
  }
}

/** The path below `documents` as the emulator writes it: `/a/b`; an id `__id7__` is the number 7 to it. @param {string} name */
const emulatorPath = name =>
  name
    .split('/')
    .slice(5)
    .map(id => `/${/^__id(-?\d+)__$/.exec(id)?.[1]?.concat('L') ?? id}`)
    .join('')

/** The same path out of a message with `Element { type: "a" name: "b" }` for each document on the way. @param {string} message */
function pathInElements(message) {
  const text = quoted => jsonOrNull(`"${quoted.replace(/\\([0-7]{3})/g, (_, octal) => String.fromCharCode(Number.parseInt(octal, 8)))}"`)
  return [...message.matchAll(/(?:type|name): "((?:[^"\\]|\\.)*)"|\bid: (-?\d+)/g)]
    .map(([, quoted, number]) => `/${quoted === undefined ? `${number}L` : text(quoted)}`)
    .join('')
}

/** Refusals of the emulator that are word for word those of the real service, as far as they were recorded. */
const SAME_WORDS = [
  /^Invalid transaction\.$/,
  /^Collection id ".*" is invalid because it is reserved\.$/s,
  /^'[A-Z_]+' supports up to \d+ comparison values\.$/,
  /^'[A-Z_]+' requires an non-empty ArrayValue\.$/,
  /^The value of property ".*" is longer than \d+ bytes\.$/s,
]

/**
 * A refusal of the emulator in the real service's words, or null: this server does not know it.
 * @param {Asked} asked @param {string} database @param {{ status: number, code: unknown, message: string }} said
 */
function inRealWords(asked, database, { status, code, message }) {
  const named = path => changedDocuments(asked, database).find(name => emulatorPath(name) === path)
  switch (`${status} ${code}`) {
    case '403 PERMISSION_DENIED':
      return refusals.notAllowed()
    case '404 NOT_FOUND': {
      if (asked.name === 'get') return refusals.noDocument(`${database}/documents/${asked.ids.join('/')}`)
      const name = message.startsWith('no entity to update: ') ? named(pathInElements(message)) : undefined
      return name === undefined ? null : refusals.nothingToUpdate(name)
    }
    case '409 ALREADY_EXISTS': {
      const name = named(/^entity already exists: EntityRef\[partitionRef=[^,]*, path=(.*)\]$/s.exec(message)?.[1])
      return name === undefined ? null : refusals.alreadyExists(name)
    }
    case '409 ABORTED':
      if (message === 'Transaction lock timeout.') return refusals.contention()
      return message === refusals.transactionOver().message ? refusals.transactionOver() : null
    case '400 FAILED_PRECONDITION':
      return /^the stored version \(\d+\) does not match the required base version \(\d+\)$/.test(message) ? refusals.otherVersion() : null
    case '400 INVALID_ARGUMENT':
      return SAME_WORDS.some(words => words.test(message)) ? refusals.invalid(message) : null
    default:
      return null
  }
}

/**
 * @param {{ emulator: { host: string, port: number }, database: string, log: (line: string) => void,
 *   reader: ReturnType<typeof import('./messages.mjs').createReader> }} lab
 */
export function createEmulator({ emulator: { host, port }, database, log, reader }) {
  const base = `http://${host}:${port}`

  /**
   * Waits for the emulator to answer, and holds a connection to it from then on.
   * @param {() => void} onLost the emulator ended: what comes back under its address has no rules, so it is open to everybody
   * @returns {Promise<() => void>} lets go of it
   */
  async function hold(onLost) {
    for (;;) {
      const socket = await new Promise(resolve => {
        const trying = net.connect({ host, port })
        trying.once('connect', () => resolve(trying)).once('error', () => resolve(null))
      })
      if (socket !== null) {
        socket.on('error', () => {}).once('close', onLost).resume()
        return () => {
          socket.off('close', onLost)
          socket.destroy()
        }
      }
      await new Promise(resolve => setTimeout(resolve, PAUSE_MS))
    }
  }

  /** Puts the app's rules in force. @param {string} project @param {string} content @returns {Promise<RulesResult>} */
  async function putRules(project, content) {
    const answer = await fetch(`${base}/emulator/v1/projects/${project}:securityRules`, {
      method: 'PUT',
      headers: { 'content-type': 'application/json', authorization: 'Bearer owner' },
      body: JSON.stringify({ rules: { files: [{ name: 'firestore.rules', content }] } }),
    })
    const body = jsonOrNull(await answer.text())
    if (answer.status !== 200) {
      const message = String(body?.error?.message ?? `the emulator answered ${answer.status}`)
      const why = message
        .replace(/^Error compiling rules:\s*/, '')
        .replace(/^L(\d+):(\d+) /gm, 'line $1, column $2: ')
        .trim()
        .replace(/\s*\n\s*/g, '; ')
      return { kind: 'refused', why }
    }
    const warnings = (body?.issues ?? []).map(({ sourcePosition: { line, column } = {}, description }) =>
      `line ${line}, column ${column}: ${description}`)
    return { kind: 'in_force', warnings }
  }

  /** The request, written anew. @param {Asked} asked @param {Asker} asker */
  async function send({ call, ids, query, body }, asker) {
    const path = ids.map(id => `/${encodeURIComponent(id)}`).join('')
    const words = Object.entries(query).flatMap(([name, value]) => [value].flat().map(one => [name, String(one)]))
    const search = words.length === 0 ? '' : `?${new URLSearchParams(words)}`
    const answer = await fetch(`${base}/v1/${database}/documents${path}${call.verb === null ? '' : `:${call.verb}`}${search}`, {
      method: call.method,
      headers: { ...credentialOf(asker), ...(body === null ? {} : { 'content-type': 'application/json' }) },
      ...(body === null ? {} : { body: JSON.stringify(body) }),
      redirect: 'manual',
    })
    return { status: answer.status, body: jsonOrNull(await answer.text()) }
  }

  /**
   * Asks, and again for as long as a transaction of somebody else holds the document: the real service lets a change that belongs to no
   * transaction wait for its end, and the emulator gives up after a few seconds. A transaction that lost is its caller's to start again.
   * @param {Asked} asked @param {Asker} asker @param {() => boolean} isAwaited
   */
  async function sendUntilFree(asked, asker, isAwaited) {
    for (;;) {
      const said = await send(asked, asker)
      const isHeldUp = said.status === 409 && errorIn(said.body)?.status === 'ABORTED'
      if (!isHeldUp || isInTransaction(asked) || !isAwaited()) return said
      await new Promise(resolve => setTimeout(resolve, PAUSE_MS))
    }
  }

  /** @type {(() => void)[]} */
  const onChange = []
  /**
   * The answer to a request that was judged, read into a new one.
   * @param {Asked} asked @param {Asker} asker @param {() => boolean} isAwaited whether the caller still waits @returns {Promise<object>}
   */
  async function ask(asked, asker, isAwaited) {
    try {
      return await answerTo(asked, asker, isAwaited)
    } finally {
      // Also after a refusal: one in words nobody knows may come after a change.
      if (asked.call.changes) for (const tell of onChange) tell()
    }
  }

  /** @param {Asked} asked @param {Asker} asker @param {() => boolean} isAwaited @returns {Promise<object>} */
  async function answerTo(asked, asker, isAwaited) {
    const { status, body } = await sendUntilFree(asked, asker, isAwaited)
    const { answer, streams } = asked.call
    /** @param {string} what never holds text of the request, of the rules or of the answer */
    const unknown = what => {
      log(`lab-firestore call=${JSON.stringify(asked.name)}: the emulator answered ${status} ${what}`)
      return refusals.fault()
    }
    if (status !== 200) {
      const error = errorIn(body)
      const code = typeof error?.status === 'string' && /^[A-Z_]+$/.test(error.status) ? error.status : 'without a code'
      const known = inRealWords(asked, database, { status, code, message: String(error?.message ?? '') })
      throw known ?? unknown(`${code} in words that Kovo does not know`)
    }
    if (body === null || streams !== Array.isArray(body)) throw unknown('in a form that Kovo does not know')
    try {
      return streams ? body.map(one => reader.readMessage(one, answer, '')) : reader.readMessage(body, answer, '')
    } catch (error) {
      if (error instanceof refusals.Refusal) throw unknown('with a field that Kovo does not know')
      throw error
    }
  }

  /**
   * Why the emulator refused what a channel asked, in the real service's words. @param {Asked} asked
   * @param {{ code?: number, message?: string }} cause
   */
  function refusalOf(asked, { code: number = 0, message = '' }) {
    const said = refusals.codeOfNumber(number)
    const known = said === null ? null : inRealWords(asked, database, { ...said, message })
    if (known === null) log(`lab-firestore call="Listen": the emulator refused with ${number} in words that Kovo does not know`)
    return known ?? refusals.fault()
  }

  /** A listening channel of its own for one asker. @param {Asker} asker @param {import('./emulator-channel.mjs').Heard} heard */
  const listen = (asker, heard) => openEmulatorChannel({ host, port, database, headers: credentialOf(asker) }, heard)

  return { hold, putRules, ask, refusalOf, listen, /** @param {() => void} tell */ whenChanged: tell => void onChange.push(tell) }
}
