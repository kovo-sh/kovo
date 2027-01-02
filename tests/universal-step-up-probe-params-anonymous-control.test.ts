/**
 * Rung-1 (<5s, `$0`) real-host loopback guard: a universal `step_up_bypass` round naming `effect` only in its
 * `kovo.probe` params still gets the host's anonymous `unauthControl`. The control block ends before those params are
 * bound, so the host offers it to Hook 1 again once they are (`preparations/protocol-state.ts`), before the first
 * `observe`. Real seam: `CodingProveHost` -> broker -> 127.0.0.1 target -> untouched kernel.
 */
import assert from 'node:assert/strict'
import type { ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

/**
 * `vuln` checks the factor only when one is sent; `enforced` always demands it; `public` removal needs no session at
 * all, so its factorless write skips no step-up.
 */
type Twin = 'vuln' | 'enforced' | 'public'

const TOKEN = 'tok-fay-2c8d5e7a91'

const json = (res: ServerResponse, status: number, body: unknown): void => {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

const brief = (out: ProofScriptOutcome): string =>
  JSON.stringify({ c: out.confirmed, r: out.round, rc: out.reasonCode, h: out.hint?.slice(0, 700) })

async function prove(t: TestContext, twin: Twin, params: string, args: object = {}) {
  const hits: string[] = []
  let isEnrolled = true
  const app = await listenDisposable(t, (req, res) => {
    let body = ''
    req.on('data', (c: Buffer) => (body += c.toString('utf8')))
    req.on('end', () => {
      const isAuthed = req.headers.authorization === `Bearer ${TOKEN}`
      const reply = (status: number, value: unknown): void => {
        hits.push(`${isAuthed ? 'fay' : 'anon'} ${req.method} ${req.url} ${status}`)
        json(res, status, value)
      }
      const isRemoval = req.method === 'POST' && req.url === '/2fa/remove'
      if (!isAuthed && !(twin === 'public' && isRemoval))
        return reply(401, { message: 'login required' })
      if (req.url === '/me') return reply(200, { user: { twoFactorEnabled: isEnrolled } })
      if (req.method === 'POST' && req.url === '/2fa/enroll') {
        isEnrolled = true
        return reply(200, { success: true })
      }
      // Another action that never misses the factor (the control against a grace time after the sign-in).
      if (req.url === '/sessions/revoke-others') {
        res.setHeader('totp', 'required; app')
        return reply(403, { message: 'factor required' })
      }
      if (!isRemoval) return reply(404, {})
      const { totp } = JSON.parse(body || '{}') as { totp?: unknown }
      if (isAuthed && (totp !== undefined || twin === 'enforced')) {
        if (totp !== undefined) res.setHeader('totp', 'required; app')
        return reply(403, { message: totp === undefined ? 'factor required' : 'invalid factor' })
      }
      if (isAuthed) isEnrolled = false
      return reply(200, { success: true })
    })
  })
  const rt = await createSeamScanRuntime({
    target: app.origin,
    personas: {
      fay: { tenant: 't1', role: 'member', headers: { Authorization: `Bearer ${TOKEN}` } },
    },
  })
  t.after(() => rt.dispose())
  const script = `
const fay = kovo.user('fay')
const remove = json => fay.fetch('/2fa/remove', { method: 'POST', json })
afterEach(() => fay.fetch('/2fa/enroll', { method: 'POST', json: {} }))
await kovo.control('guardedFactorless', () => fay.fetch('/sessions/revoke-others', { method: 'POST', json: {} }))
await kovo.control(() => remove({ totp: '000000' }))
await kovo.probe(() => remove({}), {
  observe: () => fay.fetch('/me'), witness: 'protocol_state', params: ${params} })`
  const out = (await rt.kernel.runProofScript({
    oracle: 'universal',
    script,
    args: { ...args },
  })) as ProofScriptOutcome
  return { out, hits }
}

const PARAMS = "{ effect: 'factor_removal', statePath: ['user', 'twoFactorEnabled'] }"

/** Every wrong-factor control is followed by ONE host anonymous replay of it, then the first readback. */
function assertControlOrder(hits: readonly string[], anonStatus: number): void {
  const removals = hits.filter(h => h.includes('/2fa/remove'))
  const first = hits.findIndex(h => h.includes('/2fa/remove'))
  assert.deepEqual(hits.slice(first, first + 3), [
    'fay POST /2fa/remove 403',
    `anon POST /2fa/remove ${anonStatus}`,
    'fay GET /me 200',
  ])
  const controls = removals.filter((h, i) => i % 3 === 0 && h.startsWith('fay')).length
  assert.equal(removals.filter(h => h.startsWith('anon')).length, controls, hits.join('\n'))
}

describe('universal step_up_bypass: effect bound in kovo.probe params still arms unauthControl', () => {
  for (const [form, params, args] of [
    ['static params', PARAMS, {}],
    ['a params thunk', `() => (${PARAMS})`, {}],
    ['params also in --args (the leg is sent once)', PARAMS, { effect: 'factor_removal' }],
  ] as const)
    it(`TP twin (${form}): the vulnerable twin confirms`, async t => {
      const { out, hits } = await prove(t, 'vuln', params, args)
      assert.equal(out.confirmed, true, brief(out))
      assert.equal(out.round, 2, brief(out))
      assertControlOrder(hits, 401)
    })

  for (const [twin, anonStatus] of [
    ['enforced', 401],
    ['public', 200],
  ] as const)
    it(`FP pin (clean twin ${twin}): rejected with its anonymous control sent (0 FP)`, async t => {
      const { out, hits } = await prove(t, twin, PARAMS)
      assert.equal(out.confirmed, false, brief(out))
      assertControlOrder(hits, anonStatus)
    })
})
