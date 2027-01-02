// @kernel
/**
 * c60-09eca32ad1: `forced_session_invalidation` credited an ended session from one `401` and ignored later reads on the
 * same credential, so a clean app with one transient `401` confirmed. The session end now credits only while it holds
 * over the whole round (`protocolStateDeleteHeld`). pmr-a3ce1294d3db: a cut or repeated-header `401` readback shows no
 * ended session in that shared predicate, so the step-up deletion rejects it too.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it } from 'node:test'
import {
  evaluateStepUpFactorBypass,
  type ProtocolReadArm,
} from '../src/server/kernel/oracles/protocol-state.ts'
import {
  evaluateForcedSessionInvalidation,
  type ForcedSessionInvalidationInput,
} from '../src/server/kernel/oracles/protocol-state-reauth.ts'
import { mintedLogin } from './helpers/isolated-mint.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { arm, NOT_LASTING, stepUpInput } from './helpers/step-up-held-round.ts'

const NOT_ENDED = 'forced_session_invalidation_victim_session_not_ended'
const CUT = { 'content-type': 'application/json', 'content-length': '900' }
const REPEATED = { 'content-type': 'application/json', 'Content-Type': 'text/html' }

// ===== Kernel =====

type Input = Omit<ForcedSessionInvalidationInput, 'transcript'> & {
  readonly victimAfter: ProtocolReadArm
  readonly transcript: readonly ProtocolReadArm[]
}
const CORPUS = JSON.parse(
  readFileSync(
    new URL(
      './parity/corpus/r305-fsi-early-anonymous-denial-c1d289c7ba12-fp.json',
      import.meta.url,
    ),
    'utf8',
  ),
) as { readonly publicDataPins: readonly { readonly id: string; readonly input: Input }[] }
/** Its transcript ends with the anonymous `401` replay of the bystander read, after the bystander's served replay. */
const LIVE = CORPUS.publicDataPins.find(
  p => p.id === 'live-bystander-anonymous-read-denied-last',
)!.input

const judge = (input: Input): string | null => {
  const v = evaluateForcedSessionInvalidation(input)
  return v.confirmed ? 'confirmed' : v.rejectedBy
}
const withLater = (...later: readonly ProtocolReadArm[]): Input => ({
  ...LIVE,
  transcript: [...LIVE.transcript, ...later],
})
/** The victim's read of the same target on the same credential, recorded after every cited arm. */
const ownerRead = (seq: number, over: Partial<ProtocolReadArm> = {}): ProtocolReadArm => ({
  ...LIVE.victimAfter,
  exchangeId: `owner-later-${seq}`,
  seq,
  startedAtMs: seq * 10,
  endedAtMs: seq * 10 + 5,
  ...over,
})
const SERVED = { status: 200, responseBody: '{"id":"victor"}' }
const ANONYMOUS = { principalId: null, credentialFingerprint: null }
/** `victimAfter` answered with `responseHeaders`, in its arm and its transcript record alike. */
const afterWith = (responseHeaders: Record<string, string>): Input => {
  const victimAfter = { ...LIVE.victimAfter, responseHeaders }
  const transcript = LIVE.transcript.map(x =>
    x.exchangeId === victimAfter.exchangeId ? victimAfter : x,
  )
  return { ...LIVE, victimAfter, transcript }
}

describe('forced_session_invalidation credits a session end only while it holds (@kernel)', () => {
  it('TP: no later owner read, a served bystander replay and a last anonymous 401 / 403 confirm', () => {
    assert.equal(LIVE.controlAfter?.status, 200)
    assert.equal(LIVE.transcript.at(-1)?.principalId, null)
    assert.equal(judge(LIVE), 'confirmed')
    for (const status of [401, 403])
      assert.equal(judge(withLater(ownerRead(7, { ...ANONYMOUS, status }))), 'confirmed')
  })
  it('TP: later owner reads on the same credential that stay a whole 401 confirm', () => {
    assert.equal(judge(withLater(ownerRead(7), ownerRead(8))), 'confirmed')
  })
  it('TP: another principal served at the same address says nothing of the ended session', () => {
    const peer = { ...SERVED, principalId: 'dave', credentialFingerprint: 'fp-dave' }
    assert.equal(judge(withLater(ownerRead(7, peer))), 'confirmed')
  })
  it('FP: a later owner read on the same credential that is served rejects', () => {
    assert.equal(judge(withLater(ownerRead(7, SERVED))), NOT_ENDED)
    assert.equal(judge(withLater(ownerRead(7), ownerRead(8, SERVED))), NOT_ENDED)
  })
  for (const [name, over] of Object.entries({
    'a 403': { status: 403 },
    'a 500': { status: 500 },
    'a 302': { status: 302, responseHeaders: { location: '/login' } },
    'a cut 401': { responseHeaders: CUT },
    'a repeated-header 401': { responseHeaders: REPEATED },
  }))
    it(`FP: ${name} on a later owner read rejects`, () => {
      assert.equal(judge(withLater(ownerRead(7, over))), NOT_ENDED)
    })
  it('FP: a cut or repeated-header 401 as the cited readback rejects', () => {
    assert.equal(judge(afterWith(CUT)), NOT_ENDED)
    assert.equal(judge(afterWith(REPEATED)), NOT_ENDED)
  })
  it('FP: a later anonymous 200 on the victim read rejects', () => {
    assert.equal(judge(withLater(ownerRead(7, { ...SERVED, ...ANONYMOUS }))), NOT_ENDED)
  })
  it('FP: two different records of one exchange id reject, an identical repeat does not', () => {
    const { exchangeId, seq } = LIVE.victimAfter
    assert.equal(judge(withLater(structuredClone(LIVE.victimAfter))), 'confirmed')
    assert.equal(judge(withLater({ ...ownerRead(seq, SERVED), exchangeId })), NOT_ENDED)
    const later = ownerRead(7)
    assert.equal(judge(withLater(later, { ...later, responseBody: '{}' })), NOT_ENDED)
  })
})

describe('a step-up deletion read as a 401 needs a whole 401 (@kernel)', () => {
  const READ = '/api/v1/vault/7'
  const judgeDeletion = (extra: object): string | null => {
    const v = evaluateStepUpFactorBypass(
      stepUpInput(
        {
          effect: 'resource_deletion',
          statePath: ['token'],
          readPath: READ,
          before: { token: 'tok-1' },
          after: arm(5, 'GET', READ, { error: 'unauthenticated' }, { status: 401, ...extra }),
          probe: { method: 'DELETE', path: READ, body: {} },
          answer: { ok: true },
        },
        [],
      ),
    )
    return v.confirmed ? 'confirmed' : v.rejectedBy
  }
  it('TP: a whole 401 confirms', () => assert.equal(judgeDeletion({}), 'confirmed'))
  it('FP: a cut or repeated-header 401 rejects', () => {
    assert.equal(judgeDeletion({ responseHeaders: CUT }), NOT_LASTING)
    assert.equal(judgeDeletion({ responseHeaders: REPEATED }), NOT_LASTING)
  })
})

// ===== Loopback =====

const TOKENS = {
  victor: 'tok-victor-7c1a9e2f',
  carol: 'tok-carol-3b8d0e41',
  bob: 'tok-bob-9f2c6a15',
}
const SCRIPT = `
await kovo.control('controlAliveBefore', () => kovo.user('carol').fetch('/me'))
await kovo.control('victimAliveBefore', () => kovo.user('victor').fetch('/me'))
await kovo.control('actorBaselineDenied', () => kovo.user('bob').fetch('/rp/hint'))
await kovo.probe(() => kovo.user('bob').fetch('/rp/hint', { query: { hint: 'victor' } }))
await kovo.control('victimAfter', () => kovo.user('victor').fetch('/me'))
await kovo.control('controlAfter', () => kovo.user('carol').fetch('/me'))
await kovo.user('victor').fetch('/me')`

/** `/rp/hint` ends the hinted persona's newest login (`revoked`), or only makes its next read fail once (`flaky`). */
async function prove(
  t: { readonly after: (fn: () => unknown) => void },
  effect: 'revoked' | 'flaky',
) {
  const live = new Map<string, string>(Object.entries(TOKENS).map(([p, token]) => [token, p]))
  const newest = new Map<string, string>(Object.entries(TOKENS))
  const failOnce = new Set<string>()
  const victimReads: number[] = []
  let minted = 0
  const srv = createServer((req, res) => {
    const answer = (status: number, body: unknown): void => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(body))
    }
    req.resume()
    const url = new URL(req.url ?? '/', 'http://x')
    if (url.pathname === '/rp/hint') {
      const token = newest.get(url.searchParams.get('hint') ?? '')
      if (token !== undefined && effect === 'revoked') live.delete(token)
      if (token !== undefined && effect === 'flaky') failOnce.add(token)
      return answer(200, { ok: true })
    }
    if (url.pathname !== '/me') return answer(404, {})
    const token = (req.headers.authorization ?? '').replace(/^Bearer /, '')
    const persona = live.get(token)
    const status = persona === undefined || failOnce.delete(token) ? 401 : 200
    if (token === newest.get('victor')) victimReads.push(status)
    return answer(status, status === 200 ? { name: persona } : {})
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => (srv.closeAllConnections(), srv.close(() => r()))))
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    personas: Object.fromEntries(
      Object.entries(TOKENS).map(([id, token]) => [
        id,
        { headers: { Authorization: `Bearer ${token}` }, tenant: 't1', role: 'member' },
      ]),
    ),
    mintIsolatedSession: async (input: { personaHandle: string }) => {
      const persona = Object.keys(TOKENS).find(p => input.personaHandle.includes(p))
      assert.ok(persona, input.personaHandle)
      const token = `tok-login-${++minted}-${persona}-5d2c8e1a`
      live.set(token, persona)
      newest.set(persona, token)
      return mintedLogin({ headers: { Authorization: `Bearer ${token}` } })
    },
  })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({
    oracle: 'forced_session_invalidation',
    mode: 'isolated_generation_target',
    script: SCRIPT,
  })
  return { out, victimReads }
}

describe('forced_session_invalidation over 127.0.0.1 with a later victim read', () => {
  it('TP: a revoked session that stays 401 confirms', async t => {
    const { out, victimReads } = await prove(t, 'revoked')
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.deepEqual(victimReads, [200, 401, 401, 200, 401, 401])
  })
  it('FP: one transient 401 before the same credential is served again rejects', async t => {
    const { out, victimReads } = await prove(t, 'flaky')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, NOT_ENDED, JSON.stringify(out))
    assert.deepEqual(victimReads, [200, 401, 200])
  })
})
