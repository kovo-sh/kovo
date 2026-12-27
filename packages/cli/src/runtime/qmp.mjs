// Minimal QMP (QEMU Machine Protocol) client over a line-delimited JSON stream. Zero dependencies: the stream is any
// Node `Duplex`-shaped object (`write`, `on('data'|'error'|'close')`, `destroy`), so tests pass an in-memory fake.
// Commands run one at a time and carry an `id` that QEMU echoes: only the reply with that `id` answers a command.
// Asynchronous `event` messages are buffered for `waitForEvent`. A timeout destroys the stream, so a late reply can
// never reach a later command.

/**
 * @typedef {{
 *   write(text: string): unknown,
 *   on(event: 'data', cb: (chunk: Buffer | string) => void): unknown,
 *   on(event: 'error', cb: (err: Error) => void): unknown,
 *   on(event: 'close', cb: () => void): unknown,
 *   destroy(): unknown,
 * }} QmpStream
 * @typedef {{ event: string, data?: Record<string, unknown>, timestamp?: { seconds: number, microseconds: number } }} QmpEvent
 *
 * `poisoned: true` means the session is dead and its stream destroyed; without it only this one command failed.
 * @typedef {{ kind: 'error', reason: string, poisoned?: true }} QmpError
 * @typedef {{ kind: 'ok', value: unknown } | QmpError} QmpReply
 * @typedef {{
 *   execute(command: string, args?: Record<string, unknown>): Promise<QmpReply>,
 *   waitForEvent(name: string): Promise<{ kind: 'ok', event: QmpEvent } | QmpError>,
 *   close(): void,
 * }} QmpSession
 */

export const QMP_REPLY_TIMEOUT_MS = 15_000

/**
 * Open a QMP session on a connected stream: wait for the greeting, negotiate capabilities, then hand out the session.
 * @param {QmpStream} stream
 * @param {{ timeoutMs?: number }} [opts]
 * @returns {Promise<{ kind: 'ok', session: QmpSession } | QmpError>}
 */
export async function openQmpSession(stream, opts = {}) {
  const timeoutMs = opts.timeoutMs ?? QMP_REPLY_TIMEOUT_MS
  /** @type {Set<{ accepts: (msg: any) => boolean, settle: (outcome: any) => void }>} */
  const waiters = new Set()
  /** @type {QmpEvent[]} */
  let events = []
  let dead = /** @type {QmpError | null} */ (null)
  let lastUncorrelated = ''
  let buffer = ''
  let nextId = 1

  /** End the session: destroy the stream and fail every waiter. The first reason wins. */
  const poison = reason => {
    if (dead) return
    dead = { kind: 'error', reason, poisoned: true }
    buffer = ''
    for (const waiter of [...waiters]) waiter.settle(dead)
    stream.destroy()
  }

  const dispatch = msg => {
    for (const waiter of waiters) {
      if (waiter.accepts(msg)) return waiter.settle({ kind: 'msg', msg })
    }
    if ('event' in msg) events.push(msg)
    else lastUncorrelated = JSON.stringify(msg)
  }

  stream.on('data', chunk => {
    if (dead) return
    buffer += typeof chunk === 'string' ? chunk : chunk.toString('utf8')
    let nl
    while ((nl = buffer.indexOf('\n')) >= 0) {
      const line = buffer.slice(0, nl).trim()
      buffer = buffer.slice(nl + 1)
      if (!line) continue
      let msg
      try {
        msg = JSON.parse(line)
      } catch (error) {
        return poison(`QMP sent malformed JSON: ${error?.message ?? error}`)
      }
      if (msg === null || typeof msg !== 'object') return poison('QMP sent a message that is not a JSON object')
      dispatch(msg)
    }
  })
  stream.on('error', err => poison(`QMP connection error: ${err?.message ?? err}`))
  stream.on('close', () => poison('QMP connection closed'))

  /**
   * First message `accepts` takes, or the error that ended the session.
   * @param {string} awaited
   * @param {(msg: any) => boolean} accepts
   * @returns {Promise<{ kind: 'msg', msg: any } | QmpError>}
   */
  const waitFor = (awaited, accepts) =>
    new Promise(resolve => {
      if (dead) return resolve(dead)
      const timer = setTimeout(() => {
        const detail = lastUncorrelated ? `; last uncorrelated message: ${lastUncorrelated}` : ''
        poison(`QMP did not answer within ${timeoutMs} ms (awaiting ${awaited}${detail})`)
      }, timeoutMs)
      const waiter = {
        accepts,
        settle: outcome => {
          clearTimeout(timer)
          waiters.delete(waiter)
          resolve(outcome)
        },
      }
      waiters.add(waiter)
    })

  const close = () => {
    poison('QMP session closed')
    events = []
  }

  const greeting = await waitFor('greeting', msg => !('event' in msg))
  if (greeting.kind === 'error') return greeting
  if (!greeting.msg.QMP) {
    poison('QMP greeting missing')
    return { kind: 'error', reason: 'QMP greeting missing', poisoned: true }
  }

  /** @type {Promise<unknown>} */
  let chain = Promise.resolve()
  /** @type {QmpSession['execute']} */
  const execute = (command, args) => {
    const run = async () => {
      if (dead) return dead
      const id = nextId++
      // Register before writing: the reply may arrive synchronously.
      const pending = waitFor(`reply to ${command}`, msg => !('event' in msg) && msg.id === id)
      try {
        stream.write(`${JSON.stringify(args ? { execute: command, arguments: args, id } : { execute: command, id })}\n`)
      } catch (error) {
        poison(`QMP write failed: ${error?.message ?? error}`)
      }
      const reply = await pending
      if (reply.kind === 'error') return reply
      if ('return' in reply.msg) return { kind: 'ok', value: reply.msg.return }
      if (reply.msg.error) {
        return { kind: 'error', reason: `${reply.msg.error.class ?? 'QMP error'}: ${reply.msg.error.desc ?? ''}`.trim() }
      }
      return { kind: 'error', reason: `unexpected QMP reply: ${JSON.stringify(reply.msg).slice(0, 200)}` }
    }
    const result = chain.then(run, run)
    chain = result
    return /** @type {Promise<QmpReply>} */ (result)
  }

  /**
   * Consume the oldest unread event called `name`, waiting for one if none is buffered. Events that arrived before a
   * command's reply, or just before the connection dropped, are still readable.
   * @type {QmpSession['waitForEvent']}
   */
  const waitForEvent = async name => {
    const buffered = events.findIndex(event => event.event === name)
    if (buffered >= 0) return { kind: 'ok', event: events.splice(buffered, 1)[0] }
    const arrived = await waitFor(`event ${name}`, msg => msg.event === name)
    return arrived.kind === 'error' ? arrived : { kind: 'ok', event: arrived.msg }
  }

  const caps = await execute('qmp_capabilities')
  if (caps.kind === 'error') {
    close()
    return caps
  }
  return { kind: 'ok', session: { execute, waitForEvent, close } }
}

/**
 * Run an HMP command through QMP. HMP reports failures as non-empty text in the return value.
 * @param {QmpSession} session
 * @param {string} commandLine
 * @returns {Promise<QmpReply>}
 */
export async function humanMonitorCommand(session, commandLine) {
  const reply = await session.execute('human-monitor-command', { 'command-line': commandLine })
  if (reply.kind === 'error') return reply
  const text = typeof reply.value === 'string' ? reply.value.trim() : ''
  return text ? { kind: 'error', reason: text } : { kind: 'ok', value: '' }
}
