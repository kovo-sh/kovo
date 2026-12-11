/**
 * Rail-2 host seam regressions found by `mechanism-kit` cassette playback forensics:
 *  1. `ctx.http.get/.post/.put/.patch/.delete/.head/.options/.request/.send` were missing (`TypeError` → claims_missing).
 *  2. Descriptive arm roles (`anon_control`, `before_readback`, `victim_setup`, ...) were strict-rejected by the
 *     verify RPC instead of normalizing onto the canonical `setup|control|probe|cleanup` groups. The host owns that
 *     mapping; the SDK never guesses — it canonicalizes only exact group names and forwards any other label raw.
 *  3. Signed host-transcript entries carry no origin, so fact-log-replayed receipts carried `target.origin: ''`
 *     and failed schema validation before the kernel ever saw them.
 * (Signed entries still omit origin — populating it there wakes dormant kernel origin checks and needs kernel review — so
 * fact-log replay backfills from an explicit host-recorded exchangeId -> origin map.)
 * Everything runs against a real `VerifyRpcServer` + `RequestBroker` + staged SDK `VerifyContext` over loopback.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { makeHttpApi, type HttpOptions, type HttpTarget } from '../worker/kovo_verify/kovo_verify.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

/** Untyped worker scripts pass descriptive arm labels the strict `HttpRole` type does not list. */
const opts = (o: Record<string, unknown>): HttpOptions => o as HttpOptions
const UNMAPPED_ROLES = ['banana', 'admin', '', '   ', 'constructor', '__proto__', 'toString', 'x'.repeat(80)]

test('makeHttpApi: callable + request/send/verb helpers delegate to the same call; explicit verb wins; axios-style bodies', async () => {
  const calls: Array<{ input: HttpTarget; options: HttpOptions | undefined }> = []
  const api = makeHttpApi(async (input, options) => { calls.push({ input, options }); return {} as never })
  await api('/a', { method: 'GET' })
  await api.request('/b', { method: 'PUT' })
  await api.send('/c')
  await api.get('/d', { method: 'POST', as: 'member_a' })
  await api.head('/e'); await api.options('/f'); await api.delete('/g', opts({ role: 'anon_control' }))
  await api.post('/h', { name: 'x' })
  await api.post('/i', { json: { name: 'y' }, as: 'member_a' })
  await api.patch('/j', { role: 'admin' })
  await api.put('/k', 'raw', { headers: { 'content-type': 'text/plain' } })
  await api.post('/l')
  assert.deepEqual(calls.map(c => [c.input, c.options?.method ?? null]), [
    ['/a', 'GET'], ['/b', 'PUT'], ['/c', null], ['/d', 'GET'], ['/e', 'HEAD'], ['/f', 'OPTIONS'], ['/g', 'DELETE'],
    ['/h', 'POST'], ['/i', 'POST'], ['/j', 'PATCH'], ['/k', 'PUT'], ['/l', 'POST'],
  ])
  assert.equal(calls[3]!.options?.as, 'member_a')
  assert.equal(calls[6]!.options?.role, 'anon_control')
  assert.deepEqual(calls[7]!.options?.body, { name: 'x' }, 'plain data object is a body')
  assert.deepEqual(calls[8]!.options?.json, { name: 'y' }, 'known option keys stay options')
  assert.equal(calls[8]!.options?.body, undefined)
  assert.deepEqual(calls[9]!.options?.body, { role: 'admin' }, 'a JSON body with a non-arm role is not mistaken for options')
  assert.equal(calls[9]!.options?.role, undefined)
  assert.equal(calls[10]!.options?.body, 'raw')
  assert.deepEqual(calls[10]!.options?.headers, { 'content-type': 'text/plain' })
  assert.equal('body' in (calls[11]!.options ?? {}), false)
})
