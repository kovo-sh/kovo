/**
 * Rung-1 (<5s, real 127.0.0.1 apps, no internal mocks) pins of an external sign-in's position around `kovo.setup` in a
 * race on a target that never proved able to fork (`prove-fork-blocks.ts`): each live twin re-runs the setup blocks
 * alone, so a sign-in made before or between the blocks stays and only one made inside a setup is made again.
 *   - every position confirms the check-then-act app, and the atomic clean twin never does.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { listen, MEMBER } from './helpers/coupon-fork-lab.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { racePayment, voucherApp } from './helpers/voucher-race-app.ts'

const LOGIN = `await kovo.users.anon.loginAs({ label: 'shop', steps: [
  { request: { method: 'POST', url: '/api/login', body: '{}' }, capture: { kind: 'set_cookie' } }] })`
const orderAs = (who: string): string =>
  `(await (await ${who}.fetch('/orders', { method: 'POST', json: {} })).json()).id`
const SETUP = `await kovo.setup(async () => ({ id: ${orderAs(`kovo.user('member')`)} }))`

/** `rewound`: whether the twins drop the sign-in, since the setup they re-run makes it again. */
const POSITIONS = [
  {
    name: 'before the setup',
    script: `const user = ${LOGIN}\n${SETUP}${racePayment('user')}`,
    rewound: false,
  },
  {
    name: 'between setup and probe',
    script: `${SETUP}\nconst user = ${LOGIN}${racePayment('user')}`,
    rewound: false,
  },
  {
    name: 'between two setups, the second one using it',
    script: `${SETUP}\nconst user = ${LOGIN}
      await kovo.setup(async () => ({ id: ${orderAs('user')} }))${racePayment('user')}`,
    rewound: false,
  },
  {
    name: 'inside the setup',
    script: `await kovo.setup(async () => { const user = ${LOGIN}; return { user, id: ${orderAs('user')} } })
      ${racePayment('s.user')}`,
    rewound: true,
  },
] as const

describe('a live race keeps a sign-in its setup blocks did not make', () => {
  for (const { name, script, rewound } of POSITIONS)
    for (const twin of ['vulnerable', 'clean'] as const)
      it(`${name}: the ${twin} twin`, async t => {
        const log: string[] = []
        const { origin } = await listen(t, voucherApp(twin, log))
        const rt = await createSeamScanRuntime({ target: origin, personas: MEMBER })
        t.after(() => rt.dispose())
        const out = await rt.kernel.runProofScript({ oracle: 'serial_twin_race', script })
        const dump = JSON.stringify([out, log], null, 1)
        assert.equal(out.confirmed, twin === 'vulnerable', dump)
        if (twin === 'clean')
          assert.equal(out.reasonCode, 'serial_twin_race_parallel_within_limit', dump)
        const dropped = rt.counters()['coding_prove.race_twin.sign_in_rewound'] ?? 0
        assert.equal(dropped > 0, rewound, dump)
      })
})
