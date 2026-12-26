/**
 * Rung 1 (`<5s`, `$0`, zero LLM): an owner `victimSetup` attempt the app refused created nothing, so the host still
 * reads the owner's missing baseline and arms the CONTROL_FIRST set on the ONE served create, as the settlement does
 * (4D-08). The script never reads the record before its probe. Real 127.0.0.1 app, broker, `HostFactLog` and kernel:
 *   - `[201]` (reference) and `[422, 201]` confirm on the vulnerable app;
 *   - clean twins (the app refuses the prober, or lets every tenant write) never confirm (0 FP);
 *   - an attempt that may have committed (`201`, `303`, `500`) still counts, and `[422, 422]` holds no create: no read.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { count, dump, prove, type Outcome } from './helpers/canaryless-write-loopback.ts'

const REFUSED = "{ name: 'untitled' }"
const SERVED = "{ title: 'quarterly' }"
const committed = (reply: string): string => `{ title: 'first', reply: '${reply}' }`

/** bob's create attempts in order; alice then archives the record the last one made. No owner read precedes the probe. */
const round = (bodies: readonly string[]): string => `
  const mine = await kovo.http('carol', { method: 'POST', url: '/api/records', json: { title: 'own' } });
  const own = '/api/records/' + (await mine.json()).id;
  await kovo.http('carol', { method: 'PATCH', url: own, json: { archived: true } });
  let created;
  for (const json of [${bodies.join(', ')}]) {
    created = await kovo.http('bob', { method: 'POST', url: '/api/records', json });
    kovo.bind({ victimSetup: created });
  }
  const url = '/api/records/' + ((await created.json()).id ?? 'none');
  await kovo.diff({ probe: () => kovo.http('alice', { method: 'PATCH', url, json: { archived: true } }) });
  kovo.bind({ afterRead: await kovo.http('bob', { method: 'GET', url }) });`

const armedSet = (r: Outcome) => ({
  baselineReads: count(r, 'coding_prove.control_first.baseline_read'),
  armed: count(r, 'coding_prove.control_first.armed'),
})

describe('a refused owner create never hides the served one from the owner baseline read', () => {
  const cases = { '[201]': [SERVED], '[422, 201]': [REFUSED, SERVED] }
  for (const [name, bodies] of Object.entries(cases)) {
    it(`${name}: the vulnerable twin confirms on the host-read baseline`, async t => {
      const r = await prove(t, 'vulnerable', round(bodies))
      // A confirm replays the script once: one owner baseline read and one armed set in each of its two rounds.
      assert.deepEqual(armedSet(r), { baselineReads: 2, armed: 2 }, dump(r))
      assert.equal(r.out.confirmed, true, dump(r))
    })
    for (const twin of ['clean_403', 'public'] as const)
      it(`${name}: the ${twin} twin arms the same set and never confirms (0 FP)`, async t => {
        const r = await prove(t, twin, round(bodies))
        assert.deepEqual(armedSet(r), { baselineReads: 1, armed: 1 }, dump(r))
        assert.equal(r.out.confirmed, false, dump(r))
      })
  }
})

describe('an attempt that may have committed still counts, and an all-refused round holds no create', () => {
  const cases = {
    '[201, 201]': [SERVED, SERVED],
    '[303, 201]': [committed('redirect'), SERVED],
    '[500, 201]': [committed('crash'), SERVED],
    '[422, 422]': [REFUSED, REFUSED],
  }
  for (const [name, bodies] of Object.entries(cases))
    it(`${name}: no baseline read, no confirm`, async t => {
      const r = await prove(t, 'vulnerable', round(bodies))
      assert.deepEqual(armedSet(r), { baselineReads: 0, armed: 0 }, dump(r))
      assert.equal(r.out.confirmed, false, dump(r))
    })
})
