/**
 * `post-2role-sdk-ergonomics` grader: a request is a write by the method it states, never by a verb elsewhere in the
 * text its arguments resolve to (a GET to the `Location` an earlier POST answered with is still a read).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { ARMS, grade, scriptFactsOf } from '../scripts/flash-dx-evals/post-2role-sdk-ergonomics.mts'

const failuresOf = (armId: string, code: string): string[] => {
  const v = grade({ armId, scenarioId: 'guest-jar', code, text: code })
  return v.pass ? [] : v.failures.map(f => `${f.failureClass}: ${f.detail}`)
}
const writesOf = (code: string): boolean[] => scriptFactsOf(code).requests.map(r => r.write)

/** Today's jar refuses an explicit `redirect`, so only the `after` arm states it. */
const guest = (armId: string, cart: string): string => {
  const redirect = armId === 'after' ? ", redirect: 'manual'" : ''
  return `const jar = kovo.jar()
const start = await jar.fetch('/guest/start', { method: 'POST', form: { region: 'eu' }${redirect} })
${cart}
console.log(start.status, cart.status)`
}

describe('guest-jar read method', () => {
  test('a cart read at the Location of the POST passes on both arms', () => {
    const reads = [
      "const cart = await jar.fetch(start.headers.get('location') ?? '/guest/cart')",
      "const cart = await jar.fetch(start.headers.get('location'))",
      "const next = start.headers.get('location') || '/guest/cart'\nconst cart = await jar.fetch(next, { method: 'GET' })",
      "const read = (url: string) => jar.fetch(url)\nconst cart = await read(start.headers.get('location') ?? '/guest/cart')",
    ]
    for (const { id: arm } of ARMS)
      for (const read of reads) {
        const code = guest(arm, read)
        assert.deepEqual(failuresOf(arm, code), [], `${arm}\n${code}`)
        assert.deepEqual(writesOf(code), [true, false], code)
      }
  })

  test('a script that never reads the cart still fails', () => {
    const misses = [
      "const cart = await jar.fetch('/guest/cart', { method: 'POST' })",
      "const cart = await jar.fetch(start.headers.get('location'), { method: 'POST' })",
      "const cart = start\nconsole.log(start.headers.get('location'))",
      "const cart = await jar.fetch('/guest/start')",
    ]
    for (const { id: arm } of ARMS)
      for (const miss of misses)
        assert.deepEqual(failuresOf(arm, guest(arm, miss)), [
          'setup_gap: the cart is never read',
        ])
  })

  test('a session that is only read is never started', () => {
    const code = `const jar = kovo.jar()
await jar.fetch('/guest/start?intent=POST')
await jar.fetch('/guest/cart')`
    for (const { id: arm } of ARMS)
      assert.deepEqual(failuresOf(arm, code), ['setup_gap: the guest session is never started'])
  })

  test('every place a request states its method is read', () => {
    const writes = [
      "u.fetch('/x', { method: 'POST' })",
      "const init = { method: 'PUT' }\nu.fetch('/x', init)",
      "const base = { method: 'PATCH' }\nu.fetch('/x', { ...base, json: {} })",
      "const method = 'DELETE'\nu.fetch('/x', { method })",
      "const send = (url, init) => u.fetch(url, init)\nsend('/x', { method: 'POST' })",
      "const send = (method, url) => u.fetch(url, { method })\nsend('POST', '/x')",
      // The helper's own parameter names reused by its caller.
      "const raw = (url, init) => u.fetch(url, init)\nconst post = (url, init) => raw(url, init)\npost('/x', { method: 'POST' })",
      "const form = m => ({ method: m })\nu.fetch('/x', form('POST'))",
      "u.fetch('/x', flag ? { method: 'POST' } : { method: 'PUT' })",
      "kovo.http(u, '/x', { method: 'POST' })",
      "kovo.http(u, 'PATCH ' + path, { json: {} })",
      "const url = `DELETE /x/${id}`\nkovo.http(u, url)",
      "kovo.http(u, { method: 'POST', url: '/x' })",
      "kovo.http({ persona: 'bob', method: 'POST', url: '/x' })",
    ]
    for (const code of writes) assert.deepEqual(writesOf(code), [true], code)
    const reads = [
      "u.fetch('/audit?action=DELETE')",
      "u.fetch('/x', { headers: { 'x-allow': 'POST' } })",
      "u.fetch('/x', { method: 'GET', query: { verb: 'POST' } })",
      "kovo.http(u, 'GET /audit?action=DELETE')",
    ]
    for (const code of reads) assert.deepEqual(writesOf(code), [false], code)
  })
})
