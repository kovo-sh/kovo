// Minimal QMP (QEMU Machine Protocol) client over a line-delimited JSON stream. Zero dependencies: the stream is any
// Node `Duplex`-shaped object (`write`, `on('data'|'error'|'close')`, `destroy`), so tests pass an in-memory fake.
// One command is in flight at a time; asynchronous `event` messages are skipped.

/**
 * @typedef {{
 *   write(text: string): unknown,
 *   on(event: 'data', cb: (chunk: Buffer | string) => void): unknown,
 *   on(event: 'error', cb: (err: Error) => void): unknown,
 *   on(event: 'close', cb: () => void): unknown,
 *   destroy(): unknown,
 * }} QmpStream
 * @typedef {{ kind: 'ok', value: unknown } | { kind: 'error', reason: string }} QmpReply
 * @typedef {{ execute(command: string, args?: Record<string, unknown>): Promise<QmpReply>, close(): void }} QmpSession
 */

export const QMP_REPLY_TIMEOUT_MS = 15_000

/**
 * Open a QMP session on a connected stream: wait for the greeting, negotiate capabilities, then hand out `execute`.
 * @param {QmpStream} stream
 * @param {{ timeoutMs?: number }} [opts]
 * @returns {Promise<{ kind: 'ok', session: QmpSession } | { kind: 'error', reason: string }>}
 */
export async function openQmpSession(stream, opts = {}) {
  const timeoutMs = opts.timeoutMs ?? QMP_REPLY_TIMEOUT_MS
  /** @type {object[]} */
  const queue = []
  /** @type {((msg: object | null) => void) | null} */
  let waiter = null
  let closedReason = /** @type {string | null} */ (null)
  let buffer = ''

  const deliver = msg => {
    if (waiter) {
      const w = waiter
      waiter = null
      w(msg)
    } else if (msg) queue.push(msg)
  }
  stream.on('data', chunk => {
    buffer += typeof chunk === 'string' ? chunk : chunk.toString('utf8')
    let nl
    while ((nl = buffer.indexOf('\n')) >= 0) {
      const line = buffer.slice(0, nl).trim()
      buffer = buffer.slice(nl + 1)
      if (!line) continue
      try {
        deliver(JSON.parse(line))
      } catch (error) {
        closedReason = `QMP sent malformed JSON: ${error?.message ?? error}`
        deliver(null)
      }
    }
  })
  stream.on('error', err => {
    closedReason ??= `QMP connection error: ${err?.message ?? err}`
    deliver(null)
  })
  stream.on('close', () => {
    closedReason ??= 'QMP connection closed'
    deliver(null)
  })

  /** Next non-event message, or an error reason. */
  const next = () =>
    new Promise(resolve => {
      const take = () => {
        while (queue.length) {
          const msg = /** @type {any} */ (queue.shift())
          if (msg && typeof msg === 'object' && 'event' in msg) continue
          return resolve({ kind: 'msg', msg })
        }
        if (closedReason) return resolve({ kind: 'closed', reason: closedReason })
        const timer = setTimeout(() => {
          waiter = null
          resolve({ kind: 'closed', reason: `QMP did not answer within ${timeoutMs} ms` })
        }, timeoutMs)
        waiter = msg => {
          clearTimeout(timer)
          if (msg) queue.push(msg)
          take()
        }
      }
      take()
    })

  const close = () => {
    closedReason ??= 'QMP session closed'
    stream.destroy()
  }

  const greeting = /** @type {any} */ (await next())
  if (greeting.kind === 'closed') return close(), { kind: 'error', reason: greeting.reason }
  if (!greeting.msg?.QMP) return close(), { kind: 'error', reason: 'QMP greeting missing' }

  /** @type {Promise<unknown>} */
  let chain = Promise.resolve()
  /** @type {QmpSession['execute']} */
  const execute = (command, args) => {
    const run = async () => {
      if (closedReason) return { kind: 'error', reason: closedReason }
      stream.write(`${JSON.stringify(args ? { execute: command, arguments: args } : { execute: command })}\n`)
      const reply = /** @type {any} */ (await next())
      if (reply.kind === 'closed') return { kind: 'error', reason: reply.reason }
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

  const caps = await execute('qmp_capabilities')
  if (caps.kind === 'error') return close(), { kind: 'error', reason: caps.reason }
  return { kind: 'ok', session: { execute, close } }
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
