/**
 * The `docker` executable of `process-container-engine.ts`: a script the engine writes first on `PATH`. It sends its argv
 * to the engine socket `DOCKER_HOST` names and runs the shell text the engine answers with (`shimReply`). One scan calls
 * it over a hundred times, mostly one after another, so it is `sh` + `curl` and not a Node process per call.
 */
import { shellQuote } from '../../scripts/lib/shell-quote.mts'

// The request holds none of the caller's stdio, so a killed `docker` never leaves the caller waiting on `curl`.
export const DOCKER_SHIM = `#!/bin/sh
reply=$(
  exec </dev/null 2>/dev/null
  printf '%s\\0' "$@" |
    curl -q -s -f --noproxy '*' --unix-socket "\${DOCKER_HOST#unix://}" --data-binary @- http://engine/argv
) || { echo 'docker: no answer from the test container engine' >&2; exit 125; }
eval "$reply"
`

/** The argv a shim request carries: every argument ends in NUL. */
export const shimArgv = (body: string): string[] => body.split('\0').slice(0, -1)

/** What one `docker` call does once the engine answered: print and exit, or run a process on the caller's own stdio. */
export type ShimReply =
  | { readonly code: number; readonly stdout: string; readonly stderr: string }
  | { readonly attach: object }

/** `reply` as the shell text the shim runs. */
export function shimReply(reply: ShimReply, attachScript: string): string {
  if ('attach' in reply)
    return `exec ${[process.execPath, attachScript, JSON.stringify(reply.attach)].map(shellQuote).join(' ')}`
  const { code, stdout, stderr } = reply
  // A shell drops NUL bytes silently: as an escape in the format of `printf` they arrive.
  const format = (text: string): string =>
    shellQuote(text.replaceAll('\\', '\\\\').replaceAll('%', '%%').replaceAll('\0', '\\000'))
  return `printf -- ${format(stderr)} >&2; printf -- ${format(stdout)}; exit ${code}`
}

/**
 * An attached session (`start --attach`, `exec -i`): it runs the process on the shim's own stdio, one line at a time, with
 * container paths rewritten both ways.
 */
export const ATTACH_SCRIPT = `'use strict'
const http = require('node:http')
const { spawn } = require('node:child_process')
const socketPath = (process.env.DOCKER_HOST || '').slice('unix://'.length)
const post = (path, body) => new Promise((resolve, reject) => {
  const req = http.request({ socketPath, path, method: 'POST' }, res => {
    let text = ''
    res.setEncoding('utf8').on('data', c => (text += c)).on('end', () => resolve(JSON.parse(text)))
  })
  req.on('error', reject)
  req.end(JSON.stringify(body))
})
const rewriter = pairs => {
  const to = new Map(pairs)
  const froms = [...to.keys()].sort((a, b) => b.length - a.length).map(RegExp.escape)
  return text => (froms.length === 0 ? text : text.replace(new RegExp(froms.join('|'), 'g'), m => to.get(m)))
}
const lines = (stream, onLine) => new Promise(done => {
  let held = ''
  let chain = Promise.resolve()
  const push = line => { chain = chain.then(() => onLine(line)) }
  stream.setEncoding('utf8').on('data', chunk => {
    const parts = (held + chunk).split('\\n')
    held = parts.pop()
    for (const line of parts) push(line)
  }).on('end', () => { if (held) push(held); chain.then(done) })
})
async function attach({ argv, env, paths, session }) {
  const inHost = rewriter(paths)
  const inContainer = rewriter(paths.map(([target, dir]) => [dir, target]))
  const child = spawn(argv[0], argv.slice(1), { env, stdio: ['pipe', 'pipe', 'inherit'] })
  child.stdin.on('error', () => undefined)
  if (session) await post('/attached', { container: session, pid: child.pid })
  void lines(process.stdin, async line => {
    const { kill } = session ? await post('/line', { container: session, line }) : {}
    child.stdin.write(inHost(line) + '\\n')
    if (kill) child.kill('SIGKILL')
  }).then(() => child.stdin.end())
  const drained = lines(child.stdout, line => void process.stdout.write(inContainer(line) + '\\n'))
  const code = await new Promise(done => child.once('close', c => done(c ?? 137)))
  await drained
  if (session) await post('/detached', { container: session })
  process.exit(code)
}
void attach(JSON.parse(process.argv[2]))
`
