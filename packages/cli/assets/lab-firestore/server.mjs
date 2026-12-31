// A strict Firestore for a Kovo lab: this server at Google's address `firestore.googleapis.com`, in front of Google's own emulator,
// which nobody else reaches. The emulator judges the app's rules as the real service does and is far looser around them, so this
// server decides everything else: who asks (`who.mjs`), which calls there are (`calls.mjs`), what may stand in them and in an answer
// (`messages.mjs`), and in which words it is refused (`refusals.mjs`). A request is judged by its headers, then its message is read and
// judged, and then it is written anew. What lasts, listening and the changes of the browser library, has a judge of its own
// (`streams.mjs`): pages reach it through channels (`channels.mjs`), servers through gRPC (`grpc-streams.mjs`).
// What the real service answers: `tests/fixtures/firestore-expected.json`.
// Calls come in two spellings at the same address: plain ones (REST), over HTTP/1.1 or HTTP/2 as the caller likes, and those of Google's
// libraries for servers (`grpc.mjs`). Both become the same {@link Request}, and {@link startLabFirestore} has one judge for it.
// A second port takes plain calls alone, over HTTP and under whatever name: a scan asks there, at an address that is the lab's own. The
// same judge answers, in the same words, and there are no channels and no gRPC.
// Start: `node server.mjs <settings.json>`:
//   { "project": "app-a", "keysDir": "/keys", "rulesFile": "/etc/app.rules", "rulesName": "firestore.rules",
//     "emulator": { "host": "127.0.0.1", "port": 8082 }, "plain": { "host": "0.0.0.0", "port": 8080 },
//     "listen": { "host": "0.0.0.0", "port": 9443, "certFile": "/tls/cert.pem", "keyFile": "/tls/key.pem" } }
// The ports open only when the rules are in force, the one for Google's address last. A server that crashes starts again by itself ({@link keepRunning}). The log names calls
// and answers, never a token, a document or an account.
import { fork } from 'node:child_process'
import { readFileSync, realpathSync } from 'node:fs'
import http from 'node:http'
import http2 from 'node:http2'
import { fileURLToPath } from 'node:url'
import { readJsonFile } from '../lab-sign-in/files.mjs'
import { readKeys } from '../lab-firebase/keys.mjs'
import { readMessageBody } from '../lab-sign-in/read-message.mjs'
import { checkNames, isForAdministrator, readAddress, readAsked } from './calls.mjs'
import { createChannels } from './channels.mjs'
import { createEmulator } from './emulator.mjs'
import { grpcRequest, isGrpc, sendGrpc } from './grpc.mjs'
import { createGrpcStreams } from './grpc-streams.mjs'
import { FIRESTORE_HOST, RULES_REFUSED } from './names.mjs'
import { createReader } from './messages.mjs'
import { fault, notAllowed, Refusal, REQUEST_END } from './refusals.mjs'
import { createStreams } from './streams.mjs'
import { authorizationsOf, whoAsks } from './who.mjs'
import { writeInParts } from './write-in-parts.mjs'

/**
 * @typedef {{ project: string, keysDir: string, rulesFile: string, rulesName: string, emulator: { host: string, port: number },
 *   plain: { host: string, port: number }, listen: { host: string, port: number, certFile: string, keyFile: string } }} Settings
 *   `rulesName`: the app's name of the file; `plain`: where plain calls are answered without TLS
 * @typedef {import('node:http').IncomingMessage | import('node:http2').Http2ServerRequest} Req
 * @typedef {import('node:http').ServerResponse | import('node:http2').Http2ServerResponse} Res
 * @typedef {{ call: string, streams: boolean, inAddress: boolean, asked: () => Promise<import('./calls.mjs').Asked>,
 *   write: (said: any) => Buffer }} Request a call, as far as its headers say what it is. `streams`: a list of messages answers
 *   it; `inAddress`: a token stands in the address; `asked`: reads the rest and judges its names and its message; `write`: the answer in
 *   the spelling of the call
 * @typedef {{ kind: 'nothing_here' } | { kind: 'said', call: string, who: string, body: Buffer }
 *   | { kind: 'refused', call: string, who: string, streams: boolean, refusal: Refusal }} Outcome
 * @typedef {{ kind: 'listening', port: number, plainPort: number, close: () => Promise<void> } | { kind: 'rules_refused' }} Started
 */

const NOT_KEPT = { 'cache-control': 'private', 'x-content-type-options': 'nosniff', vary: 'Origin, X-Origin, Referer' }
const JSON_TYPE = 'application/json; charset=UTF-8'
const NOTHING = '<!DOCTYPE html><title>Error 404 (Not Found)</title><p>Not found.</p>\n'

/** What a page of any origin may do with the answer. @param {Req} req @returns {Record<string, string>} */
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
 * Once the answer is out, ends what still comes of a message that was refused in its middle. One that was refused by its headers is
 * thrown away by Node. @param {Req} req @param {Res} res
 */
function cutOff(req, res) {
  const isCut = () => req.readableDidRead && !req.readableEnded
  if ('stream' in res) {
    const { stream } = res
    // The last word of every answer over HTTP/2 is its trailers, and they leave in the turn that asks for them. `NO_ERROR`: the answer
    // counts (RFC 9113 8.1).
    stream.once('wantTrailers', () => setImmediate(() => isCut() && stream.close(http2.constants.NGHTTP2_NO_ERROR)))
  } else res.once('finish', () => void (isCut() && req.socket.destroySoon()))
}

/**
 * @param {{ settings: Settings, now?: () => number, log?: (line: string) => void, onLost: () => void }} lab `onLost`: the emulator
 *   ended, and nothing may be answered any more
 * @returns {Promise<Started>}
 */
export async function startLabFirestore({ settings, now = Date.now, log = console.log, onLost }) {
  const { project, keysDir, rulesFile, rulesName, plain, listen } = settings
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

  const streams = createStreams({ keys, now, database, emulator, reader, log })
  const channels = createChannels({ now, project, streams })
  const grpcStreams = createGrpcStreams({ project, streams })

  /** A plain call, or null: there is none at this address. @param {Req} req @returns {Request | null} */
  function plainRequest(req) {
    const address = readAddress(String(req.method), String(req.url))
    if (address === null) return null
    const { name, call, inAddress } = address
    return {
      call: name,
      streams: call.streams,
      inAddress,
      async asked() {
        checkNames(address, project)
        return readAsked(address, call.body === null ? '' : (await readMessageBody(req, REQUEST_END)).toString('utf8'), reader)
      },
      write: said => Buffer.from(JSON.stringify(said)),
    }
  }
  /** @param {Res} res @param {Outcome} outcome @param {Record<string, string>} headers */
  async function sendPlain(res, outcome, headers) {
    switch (outcome.kind) {
      case 'nothing_here':
        return void res.writeHead(404, { ...headers, 'content-type': 'text/html; charset=UTF-8' }).end(NOTHING)
      case 'said':
        res.writeHead(200, { ...headers, 'content-type': JSON_TYPE })
        await writeInParts(res, outcome.body)
        return void res.end()
      case 'refused': {
        const { refusal, streams } = outcome
        const body = JSON.stringify(streams ? [refusal.body()] : refusal.body())
        return void res.writeHead(refusal.status, { ...headers, 'content-type': JSON_TYPE }).end(body)
      }
      default:
        throw new Error(`unexpected outcome ${JSON.stringify(outcome)}`)
    }
  }

  /**
   * The one judge, for both spellings. Who asks stands in the headers, and so do the names of a plain call, so whoever is refused over
   * them costs no memory: Node throws away what of a message nobody read.
   * @param {Req} req @param {() => Request | null} open @param {() => boolean} isAwaited whether the caller is still there
   * @returns {Promise<Outcome>}
   */
  async function outcomeOf(req, open, isAwaited) {
    let call = 'unknown'
    let who = '-'
    let streams = false
    try {
      const request = open()
      if (request === null) return { kind: 'nothing_here' }
      ;({ call, streams } = request)
      const asker = whoAsks({ keys, now }, { authorization: authorizationsOf(req), inAddress: request.inAddress })
      who = asker.kind
      if (asker.kind === 'refused') throw asker.refusal
      const asked = await request.asked()
      if (isForAdministrator(asked) && asker.kind !== 'administrator') throw notAllowed()
      return { kind: 'said', call, who, body: request.write(await emulator.ask(asked, asker, isAwaited)) }
    } catch (error) {
      // The app went away in the middle of its message: there is nobody to answer.
      if (req.errored || req.aborted) throw error
      const what = error instanceof Error ? error.name : 'unknown'
      if (!(error instanceof Refusal)) log(`lab-firestore call=${JSON.stringify(call)} failed: ${what}`)
      return { kind: 'refused', call, who, streams, refusal: error instanceof Refusal ? error : fault() }
    }
  }
  /** What the log says of it. @param {Outcome} outcome */
  function noted(outcome) {
    if (outcome.kind === 'nothing_here') return 'call="unknown" who=- status=404 code=NOT_FOUND'
    const { call, who } = outcome
    const [status, code] = outcome.kind === 'said' ? [200, 'OK'] : [outcome.refusal.status, outcome.refusal.code]
    return `call=${JSON.stringify(call)} who=${who} status=${status} code=${code}`
  }

  /**
   * What both ports do with a request, around the answer itself.
   * @param {(req: Req, res: Res, headers: Record<string, string>, isAwaited: () => boolean) => Promise<void>} answer
   * @returns {(req: Req, res: Res) => Promise<void>}
   */
  const answeredBy = answer => async (req, res) => {
    let isHere = true
    res.once('close', () => (isHere = false))
    cutOff(req, res)
    try {
      const headers = { ...NOT_KEPT, ...forPage(req) }
      if (req.method === 'OPTIONS') return void res.writeHead(200, headers).end()
      await answer(req, res, headers, () => isHere)
    } catch (error) {
      log(`lab-firestore request broke off: ${error instanceof Error ? error.name : 'unknown'}`)
      res.destroy()
    }
  }

  const plainServer = http.createServer(
    answeredBy(async (req, res, headers, isAwaited) => {
      const outcome = await outcomeOf(req, () => plainRequest(req), isAwaited)
      log(`lab-firestore ${noted(outcome)}`)
      await sendPlain(res, outcome, headers)
    }),
  )
  const tls = { cert: readFileSync(listen.certFile), key: readFileSync(listen.keyFile) }
  const server = http2.createSecureServer(
    { ...tls, allowHTTP1: true },
    answeredBy(async (req, res, headers, isAwaited) => {
      const host = String(req.headers[':authority'] ?? req.headers.host).toLowerCase().replace(/:\d+$/, '')
      const isOurs = host === FIRESTORE_HOST
      if (isOurs && ((await channels.answer(req, res, headers)) || (await grpcStreams.answer(req, res)))) return
      const inGrpc = isOurs && isGrpc(req)
      const open = () => (inGrpc ? grpcRequest(req, { project, reader }) : isOurs ? plainRequest(req) : null)
      const outcome = await outcomeOf(req, open, isAwaited)
      log(`lab-firestore ${noted(outcome)}`)
      if (inGrpc) await sendGrpc(res, outcome)
      else await sendPlain(res, outcome, headers)
    }),
  )
  // The lab waits for the port of Google's address (the container's health check), and by then the other one is open too.
  const forPlain = await opened(plainServer, plain)
  const forGoogle = await opened(server, listen)
  log(`lab-firestore ready on ${listen.host}:${forGoogle.port} and, for plain calls, ${plain.host}:${forPlain.port} project=${project}`)
  return {
    kind: 'listening',
    port: forGoogle.port,
    plainPort: forPlain.port,
    close: async () => {
      letGo()
      channels.close()
      streams.close()
      await Promise.all([forGoogle.close(), forPlain.close()])
    },
  }
}

/**
 * Opens a server's port. Its end takes every connection along.
 * @param {import('node:net').Server} server @param {{ host: string, port: number }} at
 */
async function opened(server, { host, port }) {
  /** @type {Set<import('node:net').Socket>} */
  const connections = new Set()
  server.on('connection', socket => {
    connections.add(socket)
    socket.once('close', () => connections.delete(socket))
  })
  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(port, host, () => {
      server.off('error', reject)
      resolve(undefined)
    })
  })
  return {
    port: /** @type {import('node:net').AddressInfo} */ (server.address()).port,
    /** @returns {Promise<void>} */
    close: () =>
      new Promise(resolve => {
        server.close(() => resolve())
        for (const socket of connections) socket.destroy()
      }),
  }
}

/** How the server says that it must not come back: the emulator is gone, and so is what it held. */
const EMULATOR_GONE = 3

/** The server itself, in the process that {@link keepRunning} starts. @param {string} settingsFile */
async function run(settingsFile) {
  const onLost = () => {
    console.log("lab-firestore: Google's emulator ended, and its data with it, so this server ends too")
    process.exit(EMULATOR_GONE)
  }
  const started = await startLabFirestore({ settings: readJsonFile(settingsFile), onLost })
  if (started.kind === 'rules_refused') {
    process.exitCode = 1
    return
  }
  for (const signal of ['SIGINT', 'SIGTERM']) process.once(signal, () => void started.close())
  process.send?.('listening')
}

/**
 * Starts the server, and again whenever it crashed after it had opened its port. The emulator goes on meanwhile and keeps the data, and
 * the new server puts the rules in force before it opens the port. Docker could not do this: a container that starts again has a new
 * network space, and the emulator stays in the old one, where nobody reaches it (`src/lab-firestore.mjs`).
 * @param {string} settingsFile
 */
function keepRunning(settingsFile) {
  let isStopping = false
  /** @type {import('node:child_process').ChildProcess} */
  let server
  const start = () => {
    let hasListened = false
    server = fork(fileURLToPath(import.meta.url), [settingsFile])
    server.once('message', () => (hasListened = true))
    server.once('exit', (code, signal) => {
      if (isStopping) return
      if (!hasListened || code === EMULATOR_GONE) process.exitCode = 1
      else {
        console.log(`lab-firestore: the server crashed (${signal ?? `exit code ${code}`}), so it starts again`)
        start()
      }
    })
  }
  for (const signal of /** @type {const} */ (['SIGINT', 'SIGTERM']))
    process.on(signal, () => {
      isStopping = true
      server.kill(signal)
    })
  start()
}

if (process.argv[1] !== undefined && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  if (process.argv.length !== 3) throw new Error('usage: node server.mjs <settings.json>')
  if (process.send === undefined) keepRunning(process.argv[2])
  else await run(process.argv[2])
}
