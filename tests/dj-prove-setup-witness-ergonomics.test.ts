/**
 * `kovo.prove` / `kovo.bind` `setup` and `witness` ergonomics: `setup` takes a recorded response OR a thunk the host
 * runs first (`setup < control < probe`), `kovo.bind({ setup })` applies the same owner-canary rule (`victimSetup`),
 * and `witness` takes the bare kind string as the `{ kind }` shorthand. Every verdict is a REAL loopback round through
 * `settleRound` and the untouched kernel; the clean twin never confirms, and unknown witness kinds, extra witness
 * fields, impossible setup orders and unrecorded setup ids fail closed as `sandbox_api_misuse`. Hermetic, `$0`, < 5s.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
  type FixtureRequest,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'owner', tenant: 'tenant-a', role: 'member', token: 'owner-session-5c19e7a2d0' },
  { handle: 'peer', tenant: 'tenant-b', role: 'member', token: 'peer-session-8b03f4c6e1' },
]

/** Records; `vulnerable`: no tenant check on the read (the flaw), `clean`: a foreign read is a 404. */
function recordsApp(twin: 'vulnerable' | 'clean') {
  const records = new Map<string, { id: string; note: string; tenant: string }>()
  let nextId = 700
  return ({ actor, method, url, json }: FixtureRequest): FixtureReply => {
    if (actor === null) return [401, { error: 'unauthorized' }]
    const tenant = PERSONAS.find(p => p.handle === actor)!.tenant
    if (method === 'POST' && url.pathname === '/api/records') {
      const rec = { id: String(++nextId), note: String(json['note']), tenant }
      records.set(rec.id, rec)
      return [201, rec]
    }
    const rec = records.get(url.pathname.split('/')[3] ?? '')
    const foreign = rec !== undefined && rec.tenant !== tenant
    return rec && !(twin === 'clean' && foreign) ? [200, rec] : [404, { error: 'not_found' }]
  }
}

const PRELUDE = `
  const canary = kovo.mint('victimCanary')
  const plant = () => kovo.user('owner').fetch('/api/records', { method: 'POST', json: { note: canary } })
  const read = (who, id) => kovo.user(who).fetch('/api/records/' + id)
`
/** The owner plant recorded up front, then `body` (it sees `created` and `rec`). */
const recorded = (body: string) =>
  `${PRELUDE}
  const created = await plant()
  const rec = await created.json()
  ${body}`

async function run(
  t: Pick<TestContext, 'after'>,
  script: string,
  twin: 'vulnerable' | 'clean' = 'vulnerable',
) {
  const origin = await startJsonFixture(t, PERSONAS, recordsApp(twin))
  const { host } = loopbackProveHost(t, origin, PERSONAS)
  return host.runProofScript({ oracle: UNIVERSAL_PROVE_ORACLE, script })
}

/** `setup` as a thunk: the host plants first, and every later thunk receives what it returned (the record id). */
const SETUP_THUNK = `${PRELUDE}
  await kovo.setup(async () => (await (await plant()).json()).id)
  await kovo.control(id => read('owner', id))
  await kovo.probe(id => read('peer', id))`

/** `kovo.bind({ setup })` names the recorded owner plant; the marker then runs the differential. */
const BIND_SETUP = recorded(`
  kovo.bind({ setup: created })
  await kovo.prove({ control: () => read('owner', rec.id), probe: () => read('peer', rec.id) })`)

const witnessed = (witness: string) =>
  `${PRELUDE}
  await kovo.setup(async () => (await (await plant()).json()).id)
  await kovo.control(id => read('owner', id))
  await kovo.probe(id => read('peer', id), { witness: ${witness} })`

describe('kovo.setup / kovo.bind setup: a thunk or a recorded response, one owner-canary rule', () => {
  for (const [name, script] of [
    ['kovo.setup(thunk)', SETUP_THUNK],
    ['kovo.bind({ setup: res }) + kovo.prove', BIND_SETUP],
  ] as const) {
    it(`${name}: leaves open the vulnerable twin through the kernel (no misuse)`, async t => {
      const out = await run(t, script)
      assert.notEqual(out.reasonCode, 'sandbox_api_misuse', JSON.stringify(out))
      assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
      assert.equal(out.oracle, 'cross_tenant_read')
    })
    it(`${name}: never confirms the clean twin (0 FP)`, async t => {
      const out = await run(t, script, 'clean')
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.notEqual(out.reasonCode, 'sandbox_api_misuse', JSON.stringify(out))
    })
  }

  const refused = [
    [
      'a setup thunk beside a recorded probe',
      recorded(`await kovo.prove({ setup: () => plant(), probe: await read('peer', rec.id) })`),
      /a setup thunk needs a probe thunk/,
    ],
    [
      'a setup thunk beside a recorded control',
      recorded(`await kovo.prove({ setup: () => plant(), control: await read('owner', rec.id),
        probe: () => read('peer', rec.id) })`),
      /a setup thunk runs before the control/,
    ],
    [
      'kovo.bind setup naming an unrecorded exchange',
      recorded(`kovo.bind({ setup: 'ex-forged' })`),
      /kovo\.bind setup: ex-forged is not a recorded exchange of this round/,
    ],
  ] as const
  for (const [name, script, why] of refused)
    it(`${name} fails closed as sandbox_api_misuse`, async t => {
      const out = await run(t, script)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, 'sandbox_api_misuse', JSON.stringify(out))
      assert.match(out.hint ?? '', why)
    })
})

describe('kovo.probe witness: the bare kind string is the { kind } shorthand', () => {
  it("witness: 'secondary_fk' settles exactly like witness: { kind: 'secondary_fk' } (both twins)", async t => {
    for (const twin of ['vulnerable', 'clean'] as const) {
      const bare = await run(t, witnessed("'secondary_fk'"), twin)
      const obj = await run(t, witnessed("{ kind: 'secondary_fk' }"), twin)
      assert.notEqual(bare.reasonCode, 'sandbox_api_misuse', JSON.stringify(bare))
      assert.deepEqual(
        [bare.confirmed, bare.oracle, bare.reasonCode],
        [obj.confirmed, obj.oracle, obj.reasonCode],
      )
      if (twin === 'clean') assert.equal(bare.confirmed, false, JSON.stringify(bare))
    }
  })

  for (const [name, witness, why] of [
    ['an unknown witness string', "'tenant_leak'", /witness 'tenant_leak' is not a witness kind/],
    ['an unknown witness kind', "{ kind: 'tenant_leak' }", /witness\.kind must be one of/],
    [
      'a witness field beside kind',
      "{ kind: 'secondary_fk', field: 'orgId' }",
      /witness\.field is not a witness field/,
    ],
    ['a witness with no kind', '{}', /witness\.kind must be one of/],
    [
      'a non-string, non-object witness',
      '42',
      /witness must be \{ kind \} or the bare kind string/,
    ],
  ] as const)
    it(`${name} fails closed as sandbox_api_misuse`, async t => {
      const out = await run(t, witnessed(witness))
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, 'sandbox_api_misuse', JSON.stringify(out))
      assert.match(out.hint ?? '', why)
    })
})
