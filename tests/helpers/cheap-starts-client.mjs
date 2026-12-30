/**
 * One helper process that answers many calls a test would otherwise start a process for. It is a real process with a
 * working folder, environment and streams of its own, and it takes one call at a time, so no two calls share it at once.
 * What a call can leave behind for the next one is said in each helper (`cheap-starts-*-process.mjs`).
 *
 * Calls and answers are lines of JSON, on file descriptors 3 and 4 of the helper (`cheap-starts-channel.mjs`): its stdin is
 * empty, as programs it starts can inherit that. It ends by itself when this process ends, however that happens: 3 closes.
 */
import { once } from 'node:events'
import { createInterface } from 'node:readline'
import { startForTest } from './spawn-async.ts'

/** `$1`: a file for stderr, or empty. */
const MOVE_STREAMS =
  'exec 3<&0 4>&1 </dev/null >&2; [ -z "$1" ] || exec >>"$1" 2>&1; shift; exec "$@"'

/**
 * Start `node <args>`. `ask` sends one message and resolves with the answer; it rejects when the helper ends first. When
 * `signal` aborts, the helper and all it started are killed: a call that hangs must not outlive its test.
 * @param {string} node @param {string[]} args
 * @param {{ cwd: string, env: NodeJS.ProcessEnv, stderrFile?: string }} options
 */
export function startHelper(node, args, { cwd, env, stderrFile = '' }) {
  /** @type {(() => unknown)[]} */
  const teardown = []
  const { child, output } = startForTest(
    { after: stop => void teardown.push(stop) },
    '/bin/sh',
    ['-c', MOVE_STREAMS, 'sh', stderrFile, node, ...args],
    { cwd, env, stdin: 'pipe' },
  )
  const { stdin, stdout } = child
  if (stdin === null || stdout === null) throw new Error('the helper process has no pipes')
  // A helper that is gone does not read: how it ended is the error of the call.
  stdin.on('error', () => {})
  const answers = createInterface({ input: stdout })
  const ended = once(child, 'close').then(
    ([code, signal]) => `status ${code}, signal ${signal}`,
    error => String(error),
  )
  const kill = () => {
    try {
      if (child.pid !== undefined) process.kill(-child.pid, 'SIGKILL')
    } catch (error) {
      if (error.code !== 'ESRCH') throw error
    }
  }
  /** @type {Promise<unknown>} */
  let turn = Promise.resolve()
  const send = async (message, signal) => {
    signal?.throwIfAborted()
    signal?.addEventListener('abort', kill)
    try {
      const answer = once(answers, 'line').then(([line]) => JSON.parse(line))
      stdin.write(`${JSON.stringify(message)}\n`)
      const early = ended.then(how => {
        throw new Error(`the helper process ended early (${how}):\n${output()}`)
      })
      return await Promise.race([answer, early])
    } finally {
      signal?.removeEventListener('abort', kill)
    }
  }
  return {
    /**
     * @param {object} message @param {AbortSignal | undefined} signal of the test
     * @param {() => object} [collect] what else belongs to the answer, read before the next call starts
     * @returns {Promise<any>}
     */
    ask(message, signal, collect = () => ({})) {
      const answer = turn.then(async () => ({ ...(await send(message, signal)), ...collect() }))
      turn = answer.catch(() => {})
      return answer
    },
    /** After the last call: let it end by itself, then be sure that nothing it started is left. */
    async stop() {
      await turn
      stdin.end()
      await ended
      for (const stop of teardown) await stop()
    },
  }
}
