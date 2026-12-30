// A strict Firestore for a Kovo lab: this server at Google's address `firestore.googleapis.com`, in front of Google's own emulator,
// which nobody else reaches. The emulator judges the app's rules as the real service does and is far looser around them, so this
// server decides everything else: who asks (`who.mjs`), which calls there are (`calls.mjs`), what may stand in them and in an answer
// (`messages.mjs`), and in which words it is refused (`refusals.mjs`). A request is judged by its headers, then its message is read and
// judged, and then it is written anew. Pages of the browser library ask through long-lived channels instead (`channels.mjs`).
// What the real service answers: `tests/fixtures/firestore-expected.json`.
// Start: `node server.mjs <settings.json>`:
//   { "project": "app-a", "keysDir": "/keys", "rulesFile": "/etc/app.rules", "rulesName": "firestore.rules",
//     "emulator": { "host": "127.0.0.1", "port": 8080 },
//     "listen": { "host": "0.0.0.0", "port": 9443, "certFile": "/tls/cert.pem", "keyFile": "/tls/key.pem" } }
// The port opens only when the rules are in force. The log names calls and answers, never a token, a document or an account.
import { readFileSync, realpathSync } from 'node:fs'
import https from 'node:https'
import { fileURLToPath } from 'node:url'
import { readJsonFile } from '../lab-firebase/files.mjs'
import { readKeys } from '../lab-firebase/keys.mjs'
import { readMessageBody } from '../lab-firebase/read-message.mjs'
import { checkNames, isForAdministrator, readAddress, readAsked } from './calls.mjs'
import { createChannels } from './channels.mjs'
import { createEmulator } from './emulator.mjs'
import { FIRESTORE_HOST, RULES_REFUSED } from './names.mjs'
import { createReader } from './messages.mjs'
import { fault, notAllowed, Refusal } from './refusals.mjs'
import { whoAsks } from './who.mjs'

/**
 * @typedef {{ project: string, keysDir: string, rulesFile: string, rulesName: string, emulator: { host: string, port: number },
 *   listen: { host: string, port: number, certFile: string, keyFile: string } }} Settings `rulesName`: the app's name of the file
 * @typedef {{ call: string, who: string, status: number, code: string, type: string, body: string }} Answer
 * @typedef {{ kind: 'listening', port: number, close: () => Promise<void> } | { kind: 'rules_refused' }} Started
 */

const NOT_KEPT = { 'cache-control': 'private', 'x-content-type-options': 'nosniff', vary: 'Origin, X-Origin, Referer' }
const JSON_TYPE = 'application/json; charset=UTF-8'
/** @type {Answer} */
const NOTHING = {
  call: 'unknown', who: '-', status: 404, code: 'NOT_FOUND', type: 'text/html; charset=UTF-8',
  body: '<!DOCTYPE html><title>Error 404 (Not Found)</title><p>Not found.</p>\n',
}

/** What a page of any origin may do with the answer. @param {import('node:http').IncomingMessage} req @returns {Record<string, string>} */
function forPage({ method, headers }) {
  if (headers.origin === undefined) return {}
  const allowed = { 'access-control-allow-origin': headers.origin, 'access-control-allow-credentials': 'true' }
  if (method !== 'OPTIONS') return allowed
  const { 'access-control-request-method': wanted, 'access-control-request-headers': named } = headers
  return {
    ...allowed,
    ...(wanted === undefined ? {} : { 'access-control-allow-methods': wanted }),
    ...(named === undefined ? {} : { 'access-control-allow-headers': named }),
  }
}

/**
 * @param {{ settings: Settings, now?: () => number, log?: (line: string) => void, onLost: () => void }} lab `onLost`: the emulator
 *   ended, and nothing may be answered any more
 * @returns {Promise<Started>}
 */
export async function startLabFirestore({ settings, now = Date.now, log = console.log, onLost }) {
  const { project, keysDir, rulesFile, rulesName, listen } = settings
  const keys = readKeys(keysDir, project)
  const database = `projects/${project}/databases/(default)`
  const reader = createReader(database)
  const emulator = createEmulator({ emulator: settings.emulator, database, log, reader })
  // Held before the rules go in, so an emulator that starts again after that is noticed.
  const letGo = await emulator.hold(onLost)
  const rules = await emulator.putRules(project, readFileSync(rulesFile, 'utf8'))
  if (rules.kind === 'refused') {
    letGo()
    log(`${RULES_REFUSED}${rulesName}, ${rules.why}`)
    return { kind: 'rules_refused' }
  }
  for (const warning of rules.warnings) log(`lab-firestore rules warning: ${rulesName}, ${warning}`)

  const channels = createChannels({ keys, now, project, database, emulator, reader, log })

  /** @param {string} call @param {string} who @param {number} status @param {string} code @param {object} body @returns {Answer} */
  const jsonAnswer = (call, who, status, code, body) => ({ call, who, status, code, type: JSON_TYPE, body: JSON.stringify(body) })

  /**
   * The address, the token and the names in the address stand in the headers, so whoever is refused over them costs no memory: Node
   * throws away what of a message nobody read. @param {import('node:http').IncomingMessage} req @returns {Promise<Answer>}
   */
  async function answerTo(req) {
    let call = 'unknown'
    let who = '-'
    let streams = false
    try {
      const address = readAddress(String(req.method), String(req.url))
      if (address === null) return NOTHING
      ;({ name: call } = address)
      ;({ streams } = address.call)
      const asker = whoAsks({ keys, now }, { authorization: req.headersDistinct.authorization ?? [], inAddress: address.inAddress })
      who = asker.kind
      if (asker.kind === 'refused') throw asker.refusal
      checkNames(address, project)
      const text = address.call.body === null ? '' : (await readMessageBody(req)).toString('utf8')
      const asked = readAsked(address, text, reader)
      if (isForAdministrator(asked) && asker.kind !== 'administrator') throw notAllowed()
      return jsonAnswer(call, who, 200, 'OK', await emulator.ask(asked, asker))
    } catch (error) {
      // The app went away in the middle of its message: there is nobody to answer.
      if (req.errored) throw error
      const what = error instanceof Error ? error.name : 'unknown'
      if (!(error instanceof Refusal)) log(`lab-firestore call=${JSON.stringify(call)} failed: ${what}`)
      const refusal = error instanceof Refusal ? error : fault()
      return jsonAnswer(call, who, refusal.status, refusal.code, streams ? [refusal.body()] : refusal.body())
    }
  }

  const server = https.createServer({ cert: readFileSync(listen.certFile), key: readFileSync(listen.keyFile) }, async (req, res) => {
    try {
      const headers = { ...NOT_KEPT, ...forPage(req) }
      if (req.method === 'OPTIONS') return void res.writeHead(200, headers).end()
      const isHere = String(req.headers.host).toLowerCase().replace(/:\d+$/, '') === FIRESTORE_HOST
      if (isHere && (await channels.answer(req, res, headers))) return
      const { call, who, status, code, type, body } = isHere ? await answerTo(req) : NOTHING
      log(`lab-firestore call=${JSON.stringify(call)} who=${who} status=${status} code=${code}`)
      res.writeHead(status, { ...headers, 'content-type': type }).end(body)
    } catch (error) {
      log(`lab-firestore request broke off: ${error instanceof Error ? error.name : 'unknown'}`)
      res.destroy()
    }
  })
  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(listen.port, listen.host, () => {
      server.off('error', reject)
      resolve(undefined)
    })
  })
  const { port } = /** @type {import('node:net').AddressInfo} */ (server.address())
  log(`lab-firestore ready on ${listen.host}:${port} project=${project}`)
  return {
    kind: 'listening',
    port,
    close: () =>
      new Promise(resolve => {
        letGo()
        channels.close()
        server.close(() => resolve(undefined))
        server.closeAllConnections()
      }),
  }
}

if (process.argv[1] !== undefined && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  if (process.argv.length !== 3) throw new Error('usage: node server.mjs <settings.json>')
  const onLost = () => {
    console.log("lab-firestore: Google's emulator ended, and its data with it, so this server ends too")
    process.exit(1)
  }
  const started = await startLabFirestore({ settings: readJsonFile(process.argv[2]), onLost })
  if (started.kind === 'rules_refused') process.exitCode = 1
  else for (const signal of ['SIGINT', 'SIGTERM']) process.once(signal, () => void started.close())
}
