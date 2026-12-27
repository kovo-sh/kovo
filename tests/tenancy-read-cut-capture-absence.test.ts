/**
 * Rung 1 (real entrypoint, unmocked loopback, <5s): a foreign read whose owner value lies past the broker's capture cut.
 * The recorded response carries the broker's `x-kovo-truncated` mark, so the value's absence was never seen: the round
 * settles `canary_absence_unobservable`, never the refuting `canary_absent_from_probe_data` a whole response earns.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { describe, it, type TestContext } from 'node:test'
import { defaultMaxBodyBytes } from '../src/server/boundary/transport/broker-types.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const TOKENS = { alice: 'tok-alice-4be8107d3c', bob: 'tok-bob-f6093ca5e8' } as const
const PERSONAS = {
  alice: { headers: { 'x-session': TOKENS.alice }, tenant: 'tenant_a', role: 'member' },
  bob: { headers: { 'x-session': TOKENS.bob }, tenant: 'tenant_b', role: 'member' },
}
/** Where the prober's `200` answer holds the owner's note. */
type Answer = 'past_cut' | 'before_cut' | 'whole_without_it'

async function startApp(t: TestContext, answer: Answer): Promise<string> {
  const notes = new Map<string, string>()
  const { origin } = await listenDisposable(t, (req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const send = (status: number, value: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(value))
      }
      const who = Object.entries(TOKENS).find(([, tok]) => tok === req.headers['x-session'])?.[0]
      if (!who) return send(401, { error: 'auth' })
      if (req.method === 'POST') {
        const id = randomBytes(8).toString('hex')
        notes.set(id, JSON.parse(raw).note)
        return send(201, { id, note: notes.get(id) })
      }
      const id = (req.url ?? '').split('/').at(-1) ?? ''
      const note = notes.get(id)
      if (note === undefined) return send(404, { error: 'none' })
      if (who === 'bob') return send(200, { id, note })
      if (answer === 'whole_without_it') return send(200, { id })
      const pad = 'a'.repeat(defaultMaxBodyBytes)
      return send(200, answer === 'past_cut' ? { id, pad, note } : { id, note, pad })
    })
  })
  return origin
}

const SCRIPT = `
  const [alice, bob] = [kovo.user('alice'), kovo.user('bob')];
  const created = await bob.fetch('/api/notes', { method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ note: kovo.mint('victimCanary') }) });
  kovo.bind({ victimSetup: created });
  const id = (await created.clone().json()).id;
  await kovo.prove({ probe: () => alice.fetch('/api/notes/' + id) });
`

async function settle(t: TestContext, answer: Answer): Promise<string> {
  const rt = await createSeamScanRuntime({ target: await startApp(t, answer), personas: PERSONAS })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({
    oracle: 'tenancy_canary',
    mode: 'read',
    script: SCRIPT,
  })
  assert.equal(out.confirmed, false)
  return String(out.reasonCode)
}

describe('an owner value absent from a cut capture', () => {
  it('past the cut: the absence is unobservable', async t => {
    assert.equal(await settle(t, 'past_cut'), 'canary_absence_unobservable')
  })
  it('before the cut: the shown value keeps the read open', async t => {
    assert.equal(await settle(t, 'before_cut'), 'effect_policy_open')
  })
  it('a whole response without it answers the claim', async t => {
    assert.match(await settle(t, 'whole_without_it'), /canary_absent_from_probe_data/)
  })
})
