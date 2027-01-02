/**
 * `step_up_bypass` in-session proofs beside another worker of the run (real loopback wire, prove host and kernel). A
 * write the other worker sends between the refused factor and the probe (here: factor enforcement turned off) explains
 * the accepted probe, so the round is refused, once and without a replay: enforcement stays off, so a replay in a quiet
 * window would confirm a correct target. A read in the same place, or a write that ended before the round, costs nothing.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { originDispatchLedgerOf } from '../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const SID = 'member-session-91c7e02d5a4b8f36'
/** `vulnerable` checks a factor only when one is sent; `correct` demands one while enforcement is on. */
type App = 'vulnerable' | 'correct'

async function runtimeOf(t: TestContext, app: App) {
  let present = true
  let enforced = true
  let onRefusal: () => Promise<void> = async () => {}
  let refusals = 0
  const server = await listenDisposable(t, (req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const send = (status: number, body: unknown, headers: Record<string, string> = {}) => {
        res.writeHead(status, { 'content-type': 'application/json', ...headers })
        res.end(JSON.stringify(body))
      }
      if (req.url === '/org/settings') {
        if (req.method === 'PATCH')
          enforced = (JSON.parse(raw) as { mfa_enforced: boolean }).mfa_enforced
        return send(200, { mfa_enforced: enforced })
      }
      if (req.url === '/reset') {
        present = true
        return send(200, {})
      }
      // Another action that never misses the factor (the control against a grace time after the sign-in).
      if (req.url === '/sessions/others')
        return send(403, { error: 'step_up' }, { otp: 'required; app' })
      if (req.url !== '/items/7') return send(404, {})
      if (!(req.headers.cookie ?? '').includes(`sid=${SID}`)) return send(401, { error: 'login' })
      if (req.method === 'GET')
        return present ? send(200, { item: { id: 7 } }) : send(404, { error: 'gone' })
      const { otp } = JSON.parse(raw) as { otp?: string }
      if (otp !== undefined) {
        refusals += 1
        void onRefusal().then(
          () => send(403, { error: 'step_up' }, { otp: 'required; app' }),
          (err: Error) => res.destroy(err),
        )
        return
      }
      if (app === 'correct' && enforced) return send(403, { error: 'step_up' })
      present = false
      return send(200, { ok: true })
    })
  })
  const rt = await createSeamScanRuntime({
    target: server.origin,
    personas: { member: { tenant: 't1', role: 'member', cookies: { sid: SID } } },
  })
  t.after(() => rt.dispose())
  let sent = 0
  /** One request of another worker: real wire traffic, admitted to the run's own dispatch ledger and fact log. */
  const sibling = async (method: 'GET' | 'PATCH') => {
    const factLog = rt.cell.seam.swarmRuntime?.factLog
    assert.ok(factLog)
    const dispatch = originDispatchLedgerOf(factLog).dispatch(server.origin, method, {
      kind: 'canonical',
    })
    dispatch.admitted()
    try {
      const requestHeaders = { 'content-type': 'application/json' }
      const body = method === 'PATCH' ? '{"mfa_enforced":false}' : null
      const init = { method, headers: requestHeaders, ...(body === null ? {} : { body }) }
      const res = await fetch(`${server.origin}/org/settings`, init)
      const fact = factLog.recordExchange({
        exchangeId: `sibling-${++sent}`,
        origin: server.origin,
        method,
        pathAndQuery: '/org/settings',
        status: res.status,
        requestHeaders,
        rawRequestBody: body,
        responseHeaders: Object.fromEntries(res.headers),
        rawResponseBody: await res.text(),
      })
      assert.equal(dispatch.recorded(fact), 'recorded')
    } finally {
      dispatch.settle()
    }
  }
  const prove = (duringRefusal: () => Promise<void> = async () => {}) => {
    onRefusal = duringRefusal
    return rt.kernel.runProofScript({
      oracle: 'step_up_bypass',
      args: { effect: 'resource_deletion', statePath: ['item', 'id'] },
      script: `
const { member, anon } = kovo.users
const remove = (user, json) => user.fetch('/items/7', { method: 'DELETE', json })
await anon.fetch('/reset', { method: 'POST', json: {} })
await kovo.control('guardedFactorless', () => member.fetch('/sessions/others', { method: 'DELETE' }))
await kovo.control('wrongFactor', () => remove(member, { reason: 'x', otp: '000000' }))
await kovo.control('unauthControl', () => remove(anon, { reason: 'x' }))
await kovo.probe(() => remove(member, { reason: 'x' }), { observe: () => member.fetch('/items/7') })`,
    })
  }
  return { prove, sibling, sentBySibling: () => sent, refusals: () => refusals }
}

describe('step_up_bypass beside another worker of the run', () => {
  for (const app of ['correct', 'vulnerable'] as const)
    it(`${app}: a policy write between the refusal and the probe refuses the round`, async t => {
      const { prove, sibling, refusals } = await runtimeOf(t, app)
      const out = await prove(() => sibling('PATCH'))
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, 'step_up_bypass_run_window_policy_write', JSON.stringify(out))
      assert.equal(refusals(), 1, 'the round is never replayed')
    })

  it('vulnerable: a read of another worker in the window still confirms', async t => {
    const { prove, sibling, sentBySibling, refusals } = await runtimeOf(t, 'vulnerable')
    const out = await prove(() => sibling('GET'))
    assert.ok(sentBySibling() > 0 && sentBySibling() === refusals(), 'one read per proof round')
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })

  it('vulnerable: a write that ended before the round still confirms', async t => {
    const { prove, sibling, sentBySibling } = await runtimeOf(t, 'vulnerable')
    await sibling('PATCH')
    const out = await prove()
    assert.equal(sentBySibling(), 1)
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })

  it('correct: no sibling traffic, the factorless call is refused', async t => {
    const { prove } = await runtimeOf(t, 'correct')
    const out = await prove()
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.match(out.reasonCode ?? '', /probe_rejected/)
  })
})
