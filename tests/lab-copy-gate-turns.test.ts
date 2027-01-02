/**
 * The lab copy gate as a program (`lab-copy-gate/main.ts`) tells a caller when its request has its turn: `102 Processing`, so
 * the server's clock for a copy does not run while the gate works for others. The engine is a fake on a socket.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { request } from 'node:http'
import type { ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { listenDisposable as listenOnHost } from '../src/server/runtime/disposable-handles.ts'
import { fromTest, listenDisposable, spawnDisposable } from './helpers/disposable.ts'

const PROGRAM = join(import.meta.dirname, '../src/server/runtime/lab-copy-gate/main.ts')

test('a request that waits for its turn is told of it only when it comes', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'copy-turns-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = (name: string, text: string): string => {
    writeFileSync(join(dir, name), text)
    return join(dir, name)
  }
  const ids = { one: 'c'.repeat(64), two: 'd'.repeat(64) }
  const held = Promise.withResolvers<ServerResponse>()
  const socketPath = join(dir, 'engine.sock')
  const gone = (response: ServerResponse): void => void response.writeHead(404).end('{}')
  let started = false
  await listenOnHost(
    fromTest(t),
    (asked, response) => {
      const url = asked.url ?? ''
      if (!started) return void response.end(url.includes('/volumes') ? '{"Volumes":[]}' : '[]')
      // The first question about the first lab stays open: the gate works on that lab until the test answers.
      if (url.includes(ids.one)) return held.resolve(response)
      gone(response)
    },
    { socketPath },
  )
  const free = await listenDisposable(t, () => {})
  await free.close()
  mkdirSync(join(dir, 'state'))
  const labs = Object.entries(ids).map(([lab, container]) => ({
    ...{ lab, app: { container, port: 3000 }, services: [], kovo: [] },
  }))
  const settings = {
    ...{ host: '127.0.0.1', port: String(free.port), socketPath, stateDir: join(dir, 'state') },
    ...{ recordFile: file('labs.json', JSON.stringify({ version: 1, labs })) },
    ...{ helperImage: 'helper', reachNetwork: 'reach', egressFile: file('egress.mjs', '') },
  }
  const { child } = spawnDisposable(t, process.execPath, [
    PROGRAM,
    file('settings.json', JSON.stringify(settings)),
  ])
  assert.ok(child.stdout !== null)
  await once(child.stdout, 'data')
  started = true

  const heard: string[] = []
  const freeze = (lab: string) => {
    const answer = Promise.withResolvers<string>()
    const call = request({ host: '127.0.0.1', port: free.port, method: 'POST', path: '/' })
    call.on('information', ({ statusCode }) => heard.push(`${lab}: ${statusCode}`))
    call.on('response', response => {
      let text = ''
      response.on('data', chunk => (text += String(chunk)))
      response.on('end', () => {
        heard.push(`${lab}: answer`)
        answer.resolve(JSON.parse(text).kind)
      })
    })
    call.on('error', answer.reject)
    call.end(JSON.stringify({ kind: 'freeze', lab }))
    return answer.promise
  }
  const one = freeze('one')
  const response = await held.promise
  const two = freeze('two')
  // A request that is refused unread needs no turn, so its answer shows that the gate still takes requests.
  const probe = await fetch(`http://127.0.0.1:${free.port}/`, { method: 'POST', body: '{}' })
  assert.equal((await probe.json()).kind, 'malformed_request')
  heard.push('the engine answers')
  gone(response)
  assert.equal(await one, await two)
  const [of1, of2] = ['one', 'two'].map(lab =>
    heard.filter(line => line.startsWith(`${lab}:`) || line === 'the engine answers'),
  )
  assert.deepEqual(of1, ['one: 102', 'the engine answers', 'one: answer'])
  assert.deepEqual(of2, ['the engine answers', 'two: 102', 'two: answer'])

  // The program that watches the gate is told to stop, and the gate then ends in order.
  const ended = once(child, 'exit')
  child.kill('SIGTERM')
  assert.deepEqual(await ended, [0, null])
})
