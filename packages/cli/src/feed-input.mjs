// @ts-check
// A program that reads a file, or what another program prints, as its input: no shell and no pipe of the system's between them, so
// no quoting, and no second copy on the disk. Kovo passes the bytes on, and so knows how much the program has got.
import { spawn } from 'node:child_process'
import { createReadStream } from 'node:fs'
import { Transform } from 'node:stream'
import { pipeline } from 'node:stream/promises'
import { windowsExe } from './windows-exe.mjs'

/**
 * @typedef {{ kind: 'file', path: string } | { kind: 'command', command: string, args: string[] }} Feed where the input comes from
 * @typedef {{ stream: import('node:stream').Readable, failure: (broke: any) => Promise<string | null> }} Source `failure`: why it did
 *   not give everything; `broke`: the error that ended the stream too early, null when none did
 */

/** What an error of the file itself names; every other one is of the program that reads. */
const FILE_CALLS = new Set(['open', 'fstat', 'read'])

/** @param {string} path @returns {Source} */
const fileSource = path => ({
  stream: createReadStream(path),
  failure: async broke => (FILE_CALLS.has(broke?.syscall) ? `${path} could not be read: ${broke.message}` : null),
})

/** @param {string} command @param {string[]} args @param {NodeJS.ProcessEnv} env @returns {Source} */
function commandSource(command, args, env) {
  const child = spawn(windowsExe(command), args, { env, stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true })
  let said = ''
  child.stderr.setEncoding('utf8').on('data', text => (said += text))
  /** @type {Promise<{ kind: 'not_started', reason: string } | { kind: 'ended', code: number | null }>} */
  const end = new Promise(resolve => {
    child.on('error', error => resolve({ kind: 'not_started', reason: error.message }))
    child.on('close', code => resolve({ kind: 'ended', code }))
  })
  return {
    stream: child.stdout,
    failure: async broke => {
      const ended = await end
      if (ended.kind === 'not_started') return `${command} did not start: ${ended.reason}`
      // Nobody reads any more: that ends this program too, and is no fault of its own.
      return broke !== null || ended.code === 0 ? null : `${command} failed (exit ${ended.code}): ${said.trim()}`
    },
  }
}

/**
 * Pass everything from `feed` on to `stdin`, and end it.
 * @param {Feed} feed @param {import('node:stream').Writable} stdin @param {NodeJS.ProcessEnv} env
 * @param {(chunk: Buffer) => void} onFed gets every piece on its way
 * @returns {Promise<string | null>} why the program did not get everything; null when it did, or when it stopped reading by itself:
 *   its own exit code says whether it had enough
 */
export async function feedInput(feed, stdin, env, onFed) {
  const { stream, failure } = feed.kind === 'file' ? fileSource(feed.path) : commandSource(feed.command, feed.args, env)
  const count = new Transform({
    transform(chunk, _encoding, done) {
      onFed(chunk)
      done(null, chunk)
    },
  })
  return failure(await pipeline(stream, count, stdin).then(() => null, error => error))
}
