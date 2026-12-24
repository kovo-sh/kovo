/**
 * The `docker` executable of `process-container-engine.ts`: a self-contained script the engine writes first on `PATH`. It
 * sends its argv to the engine socket `DOCKER_HOST` names and prints the answer; an attached session (`start --attach`,
 * `exec -i`) it runs itself on its own stdio, one line at a time, with container paths rewritten both ways.
 */
export const DOCKER_SHIM = `#!${process.execPath}
'use strict'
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
const argv = process.argv.slice(2)
post('/argv', { argv }).then(async out => {
  if (out.attach) return attach(out.attach)
  process.stderr.write(out.stderr)
  process.stdout.write(out.stdout, () => { process.exitCode = out.code })
}).catch(err => { process.stderr.write(String(err) + '\\n'); process.exitCode = 125 })
`
