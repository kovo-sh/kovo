// @kernel
/**
 * recall-e25561e708: a script that reads the bystander's page anonymously before the bystander does lost a real forced
 * logout: the denied read counted as a possible login that made the bystander session younger. It mints nothing once the
 * bystander's attested identity is one vault credential and a later anonymous read is denied too, so the denial can only
 * come from the missing session. An early denial alone, a pre-W1 record, a second credential, a served replay or any other
 * unattributed request keeps rejecting.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it } from 'node:test'
import type { ProtocolReadArm } from '../src/server/kernel/oracles/protocol-state.ts'
import {
  evaluateForcedSessionInvalidation,
  type ForcedSessionInvalidationInput,
} from '../src/server/kernel/oracles/protocol-state-reauth.ts'
import { mintedLogin } from './helpers/isolated-mint.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const NOT_OLDER = 'forced_session_invalidation_bystander_not_older'
const UNPROVEN = 'forced_session_invalidation_bystander_read_unproven'
const CONTROL_ENDED = 'forced_session_invalidation_control_session_ended'

// ===== Kernel =====

type Input = Omit<ForcedSessionInvalidationInput, 'transcript'> & {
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
const pin = (id: string): Input => {
  const found = CORPUS.publicDataPins.find(p => p.id === id)
  assert.ok(found, id)
  return found.input
}
const ONE_CREDENTIAL = pin('live-bystander-one-session-cookie-denied-401')
const TWO_COOKIES = pin('edge-gate-401-last-expired-bystander-two-cookies')
const PRE_W1 = pin('live-bystander-anonymous-read-denied-last')

/** `input` with a copy of its last anonymous read, changed by `over`, recorded before every other exchange. */
const withEarly = (input: Input, over: Partial<ProtocolReadArm> = {}): Input => {
  const last = input.transcript.at(-1)!
  assert.equal(last.principalId, null)
  const early = { ...last, exchangeId: 'anon-early', seq: 0, startedAtMs: 0, endedAtMs: 1, ...over }
  return { ...input, transcript: [early, ...input.transcript] }
}
const judge = (input: Input): string | null => {
  const v = evaluateForcedSessionInvalidation(input)
  return v.confirmed ? 'confirmed' : v.rejectedBy
}

describe('an anonymous bystander read denied before the bystander read (@kernel)', () => {
  for (const status of [401, 403])
    it(`TP: a ${status} beside one attested vault credential confirms`, () => {
      assert.equal(judge(ONE_CREDENTIAL), 'confirmed')
      assert.equal(judge(withEarly(ONE_CREDENTIAL, { status })), 'confirmed')
    })
  it('FP: early denials alone reject: the page may have turned public before the bystander read', () => {
    const early = withEarly(ONE_CREDENTIAL)
    assert.equal(judge({ ...early, transcript: early.transcript.slice(0, -1) }), NOT_OLDER)
  })
  it('FP: a pre-W1 record proves no single credential and rejects', () => {
    assert.equal(judge(PRE_W1), 'confirmed')
    assert.equal(judge(withEarly(PRE_W1)), NOT_OLDER)
  })
  it('FP: a second cookie on the bystander read may be the gate and rejects', () => {
    assert.equal(judge(withEarly(TWO_COOKIES)), UNPROVEN)
  })
  it('FP: a single credential that is not from the vault rejects', () => {
    const toJar = (x: ProtocolReadArm): ProtocolReadArm => {
      const id = x.armIdentity
      if (id?.kind !== 'attested') return x
      const atoms = id.atoms.map(a => ({
        ...a,
        source: { kind: 'jar_entry', guest: false } as const,
      }))
      return { ...x, armIdentity: { ...id, atoms } }
    }
    const input = withEarly(ONE_CREDENTIAL)
    const jar: Input = {
      ...input,
      controlAliveBefore: toJar(input.controlAliveBefore!),
      controlAfter: toJar(input.controlAfter!),
      transcript: input.transcript.map(x =>
        x.principalId === input.controlAliveBefore!.principalId ? toJar(x) : x,
      ),
    }
    assert.equal(judge(jar), UNPROVEN)
  })
  it('FP: an early anonymous read that was served rejects', () => {
    assert.equal(judge(withEarly(ONE_CREDENTIAL, { status: 200 })), UNPROVEN)
  })
  it('FP: any other early unattributed request may be a login and rejects, even when denied', () => {
    for (const over of [
      { method: 'POST', pathAndQuery: '/login' },
      { pathAndQuery: '/other' },
      { armIdentity: null },
    ])
      assert.equal(judge(withEarly(ONE_CREDENTIAL, over)), NOT_OLDER, JSON.stringify(over))
  })
})

// ===== Loopback =====

/**
 * `revokes_victim`: the flaw. `revokes_everyone`: a global expiry. `gated_public`: a global expiry too, but the page is
 * public behind a gate cookie and refuses only the victim's ended session.
 */
type Effect = 'revokes_victim' | 'enforced' | 'revokes_everyone' | 'gated_public'

const ROUND = `
await kovo.control('controlAliveBefore', () => kovo.user('carol').fetch('/me'))
await kovo.control('actorBaselineDenied', () => kovo.user('bob').fetch('/logout'))
await kovo.probe(() => kovo.user('bob').fetch('/logout', { query: { user: 'victor' } }), {
  observe: () => kovo.user('victor').fetch('/me'),
})`
const EARLY_ROUND = `
await kovo.control(() => kovo.user('anonymous').fetch('/me'))${ROUND}`

async function prove(
  t: { readonly after: (fn: () => unknown) => void },
  effect: Effect,
  script: string,
) {
  const owner = new Map(['victor', 'carol', 'bob'].map(p => [`tok-static-${p}-7c1a9e2f`, p]))
  const newest = new Map([...owner].map(([token, p]) => [p, token]))
  const live = new Set(owner.keys())
  const ended = new Set<string>()
  const wire: string[] = []
  let minted = 0
  const srv = createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://x')
    const token = (req.headers.authorization ?? '').replace(/^Bearer /, '')
    const json = (status: number, body: unknown): void => {
      wire.push(`${owner.get(token) ?? 'anon'} ${url.pathname} ${status}`)
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(body))
    }
    req.resume()
    if (url.pathname === '/logout') {
      const victim = newest.get(url.searchParams.get('user') ?? '')
      if (victim !== undefined && effect !== 'enforced') {
        ended.add(victim)
        if (effect === 'revokes_victim') live.delete(victim)
        else live.clear()
      }
      return json(200, { ok: true })
    }
    if (url.pathname !== '/me') return json(404, {})
    const gated = (req.headers.cookie ?? '').includes('gate=') && !ended.has(token)
    const served = effect === 'gated_public' ? gated : live.has(token)
    return served ? json(200, { page: 'home' }) : json(401, {})
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => (srv.closeAllConnections(), srv.close(() => r()))))
  const headersOf = (token: string): Record<string, string> => ({
    Authorization: `Bearer ${token}`,
    ...(effect === 'gated_public' ? { Cookie: `gate=gate-${owner.get(token)}-41d7c0b9` } : {}),
  })
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    personas: Object.fromEntries(
      [...owner].map(([token, p]) => [
        p,
        { headers: headersOf(token), tenant: 't1', role: 'member' },
      ]),
    ),
    mintIsolatedSession: async (input: { personaHandle: string }) => {
      const persona = [...newest.keys()].find(p => input.personaHandle.includes(p))
      assert.ok(persona, input.personaHandle)
      const token = `tok-login-${++minted}-${persona}-5d2c8e1a`
      owner.set(token, persona)
      newest.set(persona, token)
      live.add(token)
      return mintedLogin({ headers: headersOf(token) })
    },
  })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({
    oracle: 'forced_session_invalidation',
    mode: 'isolated_generation_target',
    script,
  })
  return { out, wire }
}

describe('an early anonymous bystander read over 127.0.0.1', () => {
  for (const [label, script] of [
    ['without', ROUND],
    ['with', EARLY_ROUND],
  ] as const)
    it(`TP: a forced logout confirms ${label} the early anonymous read`, async t => {
      const { out, wire } = await prove(t, 'revokes_victim', script)
      assert.equal(wire[0], script === ROUND ? 'carol /me 200' : 'anon /me 401')
      assert.equal(out.confirmed, true, JSON.stringify(out))
    })
  for (const [effect, code] of [
    ['enforced', 'forced_session_invalidation_victim_session_not_ended'],
    ['revokes_everyone', CONTROL_ENDED],
    ['gated_public', UNPROVEN],
  ] as const)
    it(`FP: the clean twin (${effect}) rejects`, async t => {
      const { out, wire } = await prove(t, effect, EARLY_ROUND)
      assert.equal(wire[0], 'anon /me 401')
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, code, JSON.stringify(out))
    })
})
