// A listening channel at Google's emulator, opened by this server for one page: the browser library's side of the protocol
// (`frames.mjs`). It ends with the page's channel.
import http from 'node:http'
import { createPieceReader } from './frames.mjs'

/**
 * @typedef {{ onMessage: (content: unknown) => void, onLost: (why: string) => void }} Heard `onLost`: the channel ended, and not because
 *   this server closed it; said once
 * @typedef {{ send: (message: object) => void, close: () => void }} EmulatorChannel
 */

/**
 * @param {{ host: string, port: number, database: string, headers: Record<string, string> }} to `headers`: who asks
 * @param {Heard} heard @returns {EmulatorChannel}
 */
export function openEmulatorChannel({ host, port, database, headers }, { onMessage, onLost }) {
  const path = '/google.firestore.v1.Firestore/Listen/channel'
  /** @type {string | null} */
  let sid = null
  let isOver = false
  let sent = 0
  let request = 1
  let seen = 0
  /** @type {http.ClientRequest | null} */
  let listening = null
  const address = params => `${path}?${new URLSearchParams({ VER: '8', database, ...(sid === null ? {} : { SID: sid }), ...params })}`

  /** @param {string} why never holds text of a message */
  function lost(why) {
    if (isOver) return
    isOver = true
    listening?.destroy()
    onLost(why)
  }

  /** @param {Record<string, string>} params @param {Record<string, string>} form */
  async function post(params, form) {
    const answer = await fetch(`http://${host}:${port}${address({ RID: String(request++), AID: String(seen), ...params })}`, {
      method: 'POST', headers, body: new URLSearchParams(form), redirect: 'manual',
    })
    return { status: answer.status, bytes: new Uint8Array(await answer.arrayBuffer()) }
  }

  /** @param {object} message */
  const formOf = message => ({ count: '1', ofs: String(sent++), req0___data__: JSON.stringify(message) })

  /** One answer that lasts, and after it the next one, until the channel ends. */
  function listen() {
    if (isOver) return
    const read = createPieceReader((number, content) => {
      // An answer begins where this side says it stopped; whatever comes twice counts once.
      if (isOver || number <= seen) return
      seen = number
      const [word] = /** @type {unknown[]} */ (content)
      if (word === 'close' || word === 'stop') lost('closed by the emulator')
      else if (word !== 'noop') onMessage(content)
    })
    listening = http.get({ host, port, headers, path: address({ RID: 'rpc', AID: String(seen), CI: '0', TYPE: 'xmlhttp' }) }, answer => {
      if (answer.statusCode !== 200) return lost(`answered with ${answer.statusCode}`)
      answer.on('data', bytes => {
        try {
          read(bytes)
        } catch (error) {
          lost(error instanceof SyntaxError ? 'sent what is no message' : `failed: ${error instanceof Error ? error.name : 'unknown'}`)
        }
      })
      answer.on('end', listen).on('error', () => lost('broke off'))
    })
    listening.on('error', () => lost('did not answer'))
  }

  /** @param {object} first */
  async function open(first) {
    const { status, bytes } = await post({ CVER: '22' }, formOf(first))
    if (status !== 200) return lost(`refused with ${status}`)
    createPieceReader((_, content) => (sid ??= String(/** @type {unknown[]} */ (content)[1])))(bytes)
    if (sid === null) return lost('opened without a name')
    listen()
  }

  /** Every request goes after the one before it. */
  let turn = Promise.resolve()
  const inTurn = step => {
    turn = turn.then(step).catch(error => lost(`failed: ${error instanceof Error ? error.name : 'unknown'}`))
  }
  return {
    send: message =>
      inTurn(async () => {
        if (isOver) return
        if (sid === null) return open(message)
        const { status } = await post({}, formOf(message))
        if (status !== 200) lost(`refused a message with ${status}`)
      }),
    close() {
      isOver = true
      listening?.destroy()
      inTurn(async () => {
        if (sid !== null) await post({ TYPE: 'terminate' }, {})
      })
    },
  }
}
