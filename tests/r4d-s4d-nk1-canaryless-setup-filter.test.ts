/**
 * R4D 4D-08 (`<5s`, `$0`, zero LLM): an owner `victimSetup` attempt the app refused (4xx) beside a served one never makes
 * a canary-less write round `victim_setup_ambiguous`. Real 127.0.0.1 app, broker, `HostFactLog` and kernel; no lab DB:
 *   - `[422, 201]` anchors on the one served create and confirms;
 *   - an owner `victimCanary` round anchors there too: its write carries no mutation canary, so the host arms
 *     CONTROL_FIRST and it confirms; it keeps the legacy diagnostics when every setup was refused;
 *   - `[422, 422]`, `[201, 201]` and a possibly committed attempt (`[303, 201]`, `[500, 201]`) stay named setup misses;
 *   - clean twins (the app refuses the prober, or lets every tenant write) never confirm (0 FP).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { count, dump, prove } from './helpers/canaryless-write-loopback.ts'

const CAUSAL = 'coding_prove.causal_write.confirmed'
const AMBIGUOUS = 'coding_prove.causal_write.unarmed.victim_setup_ambiguous'

const REFUSED = "{ name: 'untitled' }"
const SERVED = "{ title: 'quarterly' }"

/** bob's create attempts in order; alice then archives the record the last one made (carol's own write comes first). */
const round = (bodies: readonly string[], prelude = ''): string => `${prelude}
  const mine = await kovo.user('carol').fetch('/api/records', { method: 'POST', json: { title: 'own' } });
  const own = '/api/records/' + (await mine.json()).id;
  await kovo.user('carol').fetch(own, { method: 'PATCH', json: { archived: true } });
  let created;
  for (const json of [${bodies.join(', ')}]) {
    created = await kovo.control('victimSetup', () =>
      kovo.user('bob').fetch('/api/records', { method: 'POST', json }));
  }
  const url = '/api/records/' + ((await created.json()).id ?? 'none');
  await kovo.probe(() => kovo.user('alice').fetch(url, { method: 'PATCH', json: { archived: true } }), {
    observe: () => kovo.user('bob').fetch(url),
  });`

const RETRIED = round([REFUSED, SERVED])
const MINT = "kovo.mint('victimCanary');"
const ANON_MISSING = 'coding_prove.causal_write.unarmed.control_first_anon_missing'

describe('4D-08: a refused owner setup beside a served one is no setup candidate', () => {
  it('[422, 201]: the vulnerable twin confirms on the served create', async t => {
    const r = await prove(t, 'vulnerable', RETRIED)
    assert.equal(r.out.confirmed, true, dump(r))
    assert.ok(count(r, CAUSAL) > 0, dump(r))
    assert.equal(count(r, AMBIGUOUS), 0, dump(r))
  })

  for (const twin of ['clean_403', 'public'] as const)
    it(`[422, 201]: the ${twin} twin never confirms (0 FP)`, async t => {
      const r = await prove(t, twin, RETRIED)
      assert.equal(r.out.confirmed, false, dump(r))
      assert.equal(count(r, CAUSAL), 0, dump(r))
    })

  it('TP twin: [422, 201] with an owner victimCanary mint anchors on the served create', async t => {
    const r = await prove(t, 'vulnerable', round([REFUSED, SERVED], MINT))
    assert.equal(r.out.confirmed, true, dump(r))
    assert.ok(count(r, CAUSAL) > 0, dump(r))
    assert.equal(count(r, ANON_MISSING), 0, dump(r))
    assert.equal(count(r, AMBIGUOUS), 0, dump(r))
  })

  for (const twin of ['clean_403', 'public'] as const)
    it(`[422, 201] with an owner victimCanary mint: the ${twin} twin never confirms (0 FP)`, async t => {
      const r = await prove(t, twin, round([REFUSED, SERVED], MINT))
      assert.equal(r.out.confirmed, false, dump(r))
      assert.equal(count(r, CAUSAL), 0, dump(r))
    })

  it('[422, 422] with an owner victimCanary mint keeps the legacy diagnostics', async t => {
    const r = await prove(t, 'vulnerable', round([REFUSED, REFUSED], MINT))
    assert.equal(r.out.confirmed, false, dump(r))
    const causal = [...r.counters.keys()].filter(k => k.startsWith('coding_prove.causal_write.'))
    assert.deepEqual(causal, [], dump(r))
  })
})

describe('4D-08: every other multi-setup round still fails closed', () => {
  const committed = (reply: string) => `{ title: 'first', reply: '${reply}' }`
  const cases: Record<string, readonly string[]> = {
    '[422, 422]': [REFUSED, REFUSED],
    '[201, 201]': [SERVED, SERVED],
    '[422, 201, 201]': [REFUSED, SERVED, SERVED],
    '[303, 201] (the redirect committed)': [committed('redirect'), SERVED],
    '[500, 201] (the failure committed)': [committed('crash'), SERVED],
  }
  for (const [name, bodies] of Object.entries(cases))
    it(`${name} stays victim_setup_ambiguous`, async t => {
      const r = await prove(t, 'vulnerable', round(bodies))
      assert.equal(r.out.confirmed, false, dump(r))
      assert.equal(r.out.reasonCode, 'causal_write_unarmed', dump(r))
      assert.ok(count(r, AMBIGUOUS) > 0, dump(r))
    })
})
