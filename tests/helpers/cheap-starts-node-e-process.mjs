/**
 * The helper process behind `cheap-starts-node-e.mjs`: runs the scripts of many `node -e <script>` calls, one after the
 * other. Each has a `process` of its own for stdin, arguments, exit and output. A script ends as it does in `node -e`: when
 * it exits, throws, or nothing is left that keeps a process alive. Scripts share only the global objects.
 */
import { createRequire } from 'node:module'
import { PassThrough, Writable } from 'node:stream'
import { runInThisContext } from 'node:vm'
import { answer, onCall, waitForCalls } from './cheap-starts-channel.mjs'

/** @type {((code: number) => void) | null} ends the script that runs */
let end = null
/** What to do when nothing keeps the process alive, and with an error nobody caught. */
let finish = () => {}
let fail = error => {
  throw error
}
process.on('beforeExit', () => finish())
process.on('uncaughtException', error => fail(error))

const sink = add =>
  new Writable({
    write(chunk, _encoding, done) {
      add(chunk)
      done()
    },
  })

onCall(({ script, args, cwd, input }) => {
  process.chdir(cwd)
  const out = { stdout: [], stderr: [] }
  const stdout = sink(chunk => out.stdout.push(chunk))
  const stderr = sink(chunk => out.stderr.push(chunk))
  end = code => {
    end = null
    waitForCalls(true)
    const text = chunks => Buffer.concat(chunks).toString('utf8')
    answer({ status: code, stdout: text(out.stdout), stderr: text(out.stderr) })
  }
  const mine = Object.create(process, {
    stdin: { value: new PassThrough().end(Buffer.from(input, 'base64')) },
    stdout: { value: stdout },
    stderr: { value: stderr },
    argv: { value: [process.execPath, ...args] },
    exitCode: { value: undefined, writable: true },
    exit: { value: code => end?.(Number(code ?? mine.exitCode ?? 0)) },
  })
  finish = () => end?.(Number(mine.exitCode ?? 0))
  fail = error => {
    out.stderr.push(Buffer.from(`${error?.stack ?? error}\n`))
    end?.(1)
  }
  // From here only what the script itself waits for keeps this process alive.
  waitForCalls(false)
  try {
    const body = runInThisContext(`(function (process, console, require) {${script}\n})`, '[eval]')
    const itsConsole = new console.Console({ stdout, stderr })
    body.call(globalThis, mine, itsConsole, createRequire(`${process.cwd()}/[eval]`))
  } catch (error) {
    fail(error)
  }
})
