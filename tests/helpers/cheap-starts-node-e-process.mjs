/**
 * The helper process behind `cheap-starts-node-e.mjs`: runs the scripts of many `node -e <script>` calls, one after the
 * other. Each has a `process` of its own for stdin, arguments, environment, exit and output. A script ends as it does in
 * `node -e`: when it exits, throws (an unhandled rejection too), or nothing is left that keeps a process alive. Scripts share
 * the global objects, so one that adds or replaces a global fails: the next one would see it.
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

/** Thrown by `process.exit`, as nothing after it runs. An `Error`: Node wraps any other unhandled rejection in one. */
const EXITED = new Error('process.exit')

/** The globals that hold a value now. Node sets some of its own on first use: those are getters until then. */
const globalsNow = () => {
  const all = Object.entries(Object.getOwnPropertyDescriptors(globalThis))
  return new Map(all.map(([name, own]) => [name, 'value' in own ? own : null]))
}
/** @param {ReturnType<typeof globalsNow>} before */
const changedGlobals = before => {
  const now = globalsNow()
  return [...new Set([...before.keys(), ...now.keys()])].filter(name => {
    if (!before.has(name) || !now.has(name)) return true
    const was = before.get(name)
    return was !== null && !Object.is(was?.value, now.get(name)?.value)
  })
}

const sink = add =>
  new Writable({
    write(chunk, _encoding, done) {
      add(chunk)
      done()
    },
  })

onCall(({ script, args, cwd, input }) => {
  process.chdir(cwd)
  const globals = globalsNow()
  const out = { stdout: [], stderr: [] }
  const stdout = sink(chunk => out.stdout.push(chunk))
  const stderr = sink(chunk => out.stderr.push(chunk))
  end = code => {
    end = null
    waitForCalls(true)
    const left = changedGlobals(globals)
    if (left.length > 0) {
      code = 1
      out.stderr.push(Buffer.from(`the script changed globals: ${left.join(', ')}\n`))
    }
    const text = chunks => Buffer.concat(chunks).toString('utf8')
    answer({ status: code, stdout: text(out.stdout), stderr: text(out.stderr) })
  }
  const mine = Object.create(process, {
    stdin: { value: new PassThrough().end(Buffer.from(input, 'base64')) },
    stdout: { value: stdout },
    stderr: { value: stderr },
    env: { value: { ...process.env } },
    argv: { value: [process.execPath, ...args] },
    exitCode: { value: undefined, writable: true },
    exit: {
      value: code => {
        end?.(Number(code ?? mine.exitCode ?? 0))
        throw EXITED
      },
    },
  })
  finish = () => end?.(Number(mine.exitCode ?? 0))
  fail = error => {
    if (error === EXITED) return
    // It comes from a script that has its answer already: end this process, so that the next call fails.
    if (end === null) throw error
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
