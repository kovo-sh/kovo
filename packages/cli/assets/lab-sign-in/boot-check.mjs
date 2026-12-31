// What the check at every boot is made of, for each sign-in service of the lab: the way through the lab's gate, what must work, what
// must be refused, and the report. The questions are each service's own (`lab-firebase/check.mjs`). It runs in the service's container.
import { readFileSync } from 'node:fs'
import http from 'node:http'
import tls from 'node:tls'
import { readMessageBody } from './read-message.mjs'

/**
 * @typedef {{ host: string, method: 'GET' | 'POST' | 'DELETE', path: string, headers: Record<string, string>, body: string }} Question
 * @typedef {{ status: number, headers: http.IncomingHttpHeaders, text: string, body: any }} Reply `status` 0: no answer; `body`: null
 *   when `text` is no JSON
 * @typedef {(question: Question) => Promise<Reply>} Ask
 * @typedef {{ tried: string, result: 'refused' | 'accepted' | 'unproven', said: string, answered: boolean }} Check `said`: the
 *   answer's status and code; `answered`: false when there was none, or one of a server in trouble
 * @typedef {{ kind: 'asked', checks: Check[] } | { kind: 'not_working', tried: string, said: string, answered: boolean }
 *   | { kind: 'account_left', said: string }} Report
 */

/** @param {Reply} reply */
const isAnswer = ({ status }) => status !== 0 && status < 500
const isSuccess = ({ status }) => status >= 200 && status < 300
/** A redirect leads a browser on, so what was asked was taken. @param {Reply} reply */
const isTaken = ({ status }) => status >= 200 && status < 400

/** What must work did not. */
export class NotWorking extends Error {
  /** @param {string} tried @param {string} said @param {boolean} [answered] */
  constructor(tried, said, answered = true) {
    super(tried)
    this.report = /** @type {const} */ ({ kind: 'not_working', tried, said, answered })
  }
}

/** One check. @param {(reply: Reply) => string | null} codeOf the word an answer of this service says no with, never more of it */
export function bootCheck(codeOf) {
  /** @param {Reply} reply */
  const answerText = reply => {
    const code = codeOf(reply)
    return reply.status === 0 ? 'gave no answer' : `answered ${reply.status}${code === null ? '' : ` ${code}`}`
  }
  /** @param {string} tried @param {Promise<Reply>} asked @param {(reply: Reply) => boolean} isRight */
  const expects = async (tried, asked, isRight) => {
    const reply = await asked
    if (!isRight(reply)) throw new NotWorking(tried, answerText(reply), isAnswer(reply))
    return reply
  }
  /** @param {string} tried @param {Promise<Reply>} asked @returns {Promise<any>} the answer's body */
  const must = async (tried, asked) =>
    (await expects(tried, asked, reply => isSuccess(reply) && reply.body !== null)).body
  /** @type {Check[]} */
  const checks = []
  /** @param {string} tried @param {Promise<Reply>} asked @param {number} status @param {string} code the one right refusal */
  const refuses = async (tried, asked, status, code) => {
    const reply = await asked
    const isRefusal = reply.status === status && codeOf(reply) === code
    // The refusal first: a service may say no with a 200.
    const result = isRefusal ? 'refused' : isTaken(reply) ? 'accepted' : 'unproven'
    checks.push({ tried, result, said: answerText(reply), answered: isAnswer(reply) })
  }

  /**
   * @param {() => Promise<void>} askAll @param {() => Promise<void>} removeAccount takes away what `askAll` made
   * @returns {Promise<Report>}
   */
  const report = async (askAll, removeAccount) => {
    /** @type {Report} */
    let found
    try {
      await askAll()
      found = { kind: 'asked', checks }
    } catch (error) {
      if (!(error instanceof NotWorking)) throw error
      // An acceptance counts, whatever failed after it.
      found = checks.some(({ result }) => result === 'accepted') ? { kind: 'asked', checks } : error.report
    }
    try {
      await removeAccount()
    } catch (error) {
      if (!(error instanceof NotWorking)) throw error
      if (found.kind === 'asked' && checks.every(({ result }) => result === 'refused'))
        return { kind: 'account_left', said: `${error.report.tried} ${error.report.said}` }
    }
    return found
  }
  return { expects, must, refuses, report }
}

/** @typedef {{ gate: { host: string, port: number }, caFile: string, timeoutMs: number }} Way the lab's gate, and its certificate */

/**
 * An encrypted connection to a host of the lab through its gate, as Kovo's browsers open one.
 * @param {Way} way @returns {(host: string) => Promise<tls.TLSSocket>}
 */
export function connectThroughGate({ gate, caFile, timeoutMs }) {
  const ca = readFileSync(caFile, 'utf8')
  return host =>
    new Promise((resolve, reject) => {
      const none = () => reject(new Error('no connection through the gate'))
      const tunnel = http.request({ ...gate, method: 'CONNECT', path: `${host}:443`, timeout: timeoutMs, agent: false })
      tunnel.on('error', none).on('timeout', () => tunnel.destroy(new Error('timeout')))
      tunnel.on('response', none)
      tunnel.on('connect', (opened, socket) => {
        if (opened.statusCode !== 200) {
          socket.destroy()
          return none()
        }
        const secure = tls.connect({ socket, servername: host, ca: [ca] }, () => resolve(secure))
        secure.on('error', none)
      })
      tunnel.end()
    })
}

/** Ask through the lab's gate. @param {Way} way @returns {Ask} */
export function throughGate(way) {
  const connect = connectThroughGate(way)
  return async ({ host, method, path, headers, body }) => {
    const nothing = { status: 0, headers: {}, text: '', body: null }
    const secure = await connect(host).catch(() => null)
    if (secure === null) return nothing
    return new Promise(resolve => {
      const none = () => resolve(nothing)
      secure.on('error', none)
      const length = { 'content-length': String(Buffer.byteLength(body)) }
      const options = { createConnection: () => secure, method, path, headers: { host, connection: 'close', ...headers, ...length } }
      const asked = http.request({ ...options, timeout: way.timeoutMs }, async answer => {
        try {
          const text = (await readMessageBody(answer, null)).toString('utf8')
          resolve({ status: answer.statusCode ?? 0, headers: answer.headers, text, body: jsonOrNull(text) })
        } catch {
          none() // cut short: no answer
        }
      })
      asked.on('error', none).on('timeout', () => asked.destroy(new Error('timeout')))
      asked.end(body)
    })
  }
}

/** @param {string} text */
function jsonOrNull(text) {
  try {
    return JSON.parse(text)
  } catch {
    return null // a page or nothing: the caller goes by the status
  }
}
