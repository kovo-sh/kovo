// @ts-check
// A program that reads a file, what another program prints, or what Kovo makes piece by piece, as its input: no shell and no pipe of the system's between them, so
// no quoting, and no second copy on the disk. Kovo passes the bytes on, and so knows how much the program has got.
import { spawn } from 'node:child_process'
import { createReadStream } from 'node:fs'
import { Readable, Transform, Writable } from 'node:stream'
import { pipeline } from 'node:stream/promises'
import { windowsExe } from './windows-exe.mjs'

/**
 * @typedef {{ kind: 'file', path: string } | { kind: 'command', command: string, args: string[] }
 *   | { kind: 'pieces', pieces: Iterable<Buffer> }} Feed where the input comes from; `pieces`: each is made only when the reader has taken
 *   those before it, so what is too large for the memory can go through
 * @typedef {{ stdin: import('node:stream').Writable, ended: Promise<number | null> }} Reader the program that gets the input; `ended`:
 *   its exit code, null when it was killed
 * @typedef {(chunk: Buffer) => void} OnFed gets every piece on its way
 */

/** What an error of the file itself names; every other one is of the program that reads. */
const FILE_CALLS = new Set(['open', 'fstat', 'read'])

/** Passes on what it gets. @param {OnFed} onFed */
const counter = onFed =>
  new Transform({
    transform(chunk, _encoding, done) {
      onFed(chunk)
      done(null, chunk)
    },
  })

/** @param {string} path @param {Reader} reader @param {OnFed} onFed @returns {Promise<string | null>} */
async function feedFile(path, { stdin }, onFed) {
  const broke = await pipeline(createReadStream(path), counter(onFed), stdin).then(() => null, error => error)
  return FILE_CALLS.has(broke?.syscall) ? `${path} could not be read: ${broke.message}` : null
}

/** @param {Iterable<Buffer>} pieces @param {Reader} reader @param {OnFed} onFed @returns {Promise<string | null>} */
async function feedPieces(pieces, { stdin }, onFed) {
  /** @type {{ error: any } | null} what making a piece failed with; every other error is of the program that reads */
  let broke = null
  const made = function* () {
    const each = pieces[Symbol.iterator]()
    for (;;) {
      let next
      // Only around the making: the stream throws an error of the reader in at the `yield`.
      try {
        next = each.next()
      } catch (error) {
        broke = { error }
        throw error
      }
      if (next.done) return
      yield next.value
    }
  }
  await pipeline(Readable.from(made()), counter(onFed), stdin).catch(() => {})
  return broke === null ? null : String(broke.error?.message ?? broke.error)
}

/**
 * The output of the program is taken to its end, also when nobody reads it any more: a closed pipe would end the program, and hide
 * whether it fails by itself. So a reader that has ended well waits for the end of the feed. Kovo stops the program only when the
 * reader has failed, at once. That is a SIGKILL, which no program can answer with an exit code: so an exit code is always the program's own.
 * @param {string} command @param {string[]} args @param {Reader} reader @param {NodeJS.ProcessEnv} env @param {OnFed} onFed
 * @returns {Promise<string | null>}
 */
async function feedOutput(command, args, { stdin, ended }, env, onFed) {
  const child = spawn(windowsExe(command), args, { env, stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true })
  let said = ''
  child.stderr.setEncoding('utf8').on('data', text => (said += text))
  let stopped = false
  /** @type {Promise<{ kind: 'not_started', reason: string } | { kind: 'stopped' } | { kind: 'ended', code: number | null, by: string }>} */
  const end = new Promise(resolve => {
    child.on('error', error => resolve({ kind: 'not_started', reason: error.message }))
    child.on('exit', (_code, signal) => {
      if (!stopped || signal !== 'SIGKILL') return
      // What it started may still hold this pipe.
      child.stderr.destroy()
      resolve({ kind: 'stopped' })
    })
    child.on('close', (code, signal) => resolve({ kind: 'ended', code, by: String(code ?? signal) }))
  })
  const stop = () => {
    // All its output is there: its exit code is next.
    if (child.stdout.readableEnded) return
    stopped = true
    child.kill('SIGKILL')
    child.stdout.destroy()
  }
  let settled = false
  void ended.then(code => {
    if (!settled && code !== 0) stop()
  })
  const taker = new Writable({
    write(chunk, _encoding, done) {
      if (stdin.destroyed) return done()
      onFed(chunk)
      // An error here is of the reader, which has stopped reading.
      stdin.write(chunk, () => done())
    },
    final(done) {
      // `end` never calls back on a stream that is gone.
      if (stdin.destroyed) return done()
      stdin.end(() => done())
    },
  })
  const broke = await pipeline(child.stdout, taker).then(() => null, error => error)
  if (broke !== null) stdin.destroy()
  const how = await end
  settled = true
  if (how.kind === 'not_started') return `${command} did not start: ${how.reason}`
  if (how.kind === 'stopped') return null
  if (how.code !== 0) return `${command} failed (exit ${how.by}): ${said.trim()}`
  return broke === null || stopped ? null : `The output of ${command} could not be read: ${broke.message}`
}

/**
 * Pass everything from `feed` on to the reader, and end its input.
 * @param {Feed} feed @param {Reader} reader @param {NodeJS.ProcessEnv} env @param {OnFed} onFed
 * @returns {Promise<string | null>} why the reader did not get everything, or what feeds it failed; null when neither, or when the
 *   reader stopped reading by itself: its own exit code says whether it had enough
 */
export function feedInput(feed, reader, env, onFed) {
  switch (feed.kind) {
    case 'file':
      return feedFile(feed.path, reader, onFed)
    case 'command':
      return feedOutput(feed.command, feed.args, reader, env, onFed)
    case 'pieces':
      return feedPieces(feed.pieces, reader, onFed)
    default:
      throw new Error(`unknown feed ${JSON.stringify(feed)}`)
  }
}
