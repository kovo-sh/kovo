/**
 * Rung-1 (<5s, real loopback wire, untouched kernel) guards for proof rounds a setup gap used to reject before the
 * kernel, each with its clean twin (0 FP):
 *   - stored `compute_expr`: a round binding only the challenge's `after` read keeps its unbound same-route baseline and
 *     control renders; a read of another route is neither, and the gap names the observed steps;
 *   - `field_scope_rls` through one `kovo.prove({ setup, params, control, observe, probe, witness })`: `control` is the
 *     privileged baseline and the `params` thunk names the setup thunk's object;
 *   - `kovo.prove` `roles` takes recorded responses only and never a slot `kovo.prove` marks itself;
 *   - role-slot gaps name every missing arm at once, and an over-filled slot is `ambiguous_witness_role`.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { oracleModeContractsOf } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import {
  arityRoleSlotGap,
  roleSlotGapReject,
} from '../src/server/verify/coding-prove/prove-role-arity.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
  type FixtureRequest,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Twin = 'vulnerable' | 'clean'

const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'owner', tenant: 'tenant-a', role: 'admin', token: 'sess-owner-4f2a90c1d7' },
  { handle: 'viewer', tenant: 'tenant-a', role: 'member', token: 'sess-viewer-b81e6630fa' },
]

/** The vulnerable twin's template engine: `{{a*b}}` renders the product. */
const evaluate = (text: string): string =>
  text.replace(/\{\{(\d+)\*(\d+)\}\}/g, (_m, a: string, b: string) => String(BigInt(a) * BigInt(b)))

/** `/profile` stores and renders one bio; `/status` renders nothing of it. */
function profileApp(twin: Twin) {
  let bio = 'welcome'
  return ({ actor, method, url, json }: FixtureRequest): FixtureReply => {
    if (actor === null) return [401, { error: 'unauthorized' }]
    if (url.pathname === '/status') return [200, { ok: true }]
    if (url.pathname !== '/profile') return [404, { error: 'not_found' }]
    if (method === 'POST') {
      bio = String(json['bio'] ?? '')
      return [200, { saved: true }]
    }
    return [200, { bio: twin === 'vulnerable' ? evaluate(bio) : bio }]
  }
}

/** Notes are the owner's; the viewer's canonical read omits them. The vulnerable activity feed serves them anyway. */
function docsApp(twin: Twin) {
  const docs = new Map<string, string>()
  return ({ actor, method, url, json }: FixtureRequest): FixtureReply => {
    if (actor === null) return [401, { error: 'unauthorized' }]
    if (method === 'POST' && url.pathname === '/docs') {
      const id = `doc-${docs.size + 1}`
      docs.set(id, String(json['notes'] ?? ''))
      return [201, { id }]
    }
    const [, root, id = '', tail] = url.pathname.split('/')
    const notes = docs.get(id)
    if (method !== 'GET' || root !== 'docs' || notes === undefined) return [404, { error: 'none' }]
    const served = actor === 'owner' || (tail === 'activity' && twin === 'vulnerable')
    return [200, { id, title: 'Doc', ...(served ? { notes } : {}) }]
  }
}

async function prove(
  t: TestContext,
  app: (req: FixtureRequest) => FixtureReply,
  script: string,
  oracle: string = UNIVERSAL_PROVE_ORACLE,
) {
  const origin = await startJsonFixture(t, PERSONAS, app)
  const { host, counters } = loopbackProveHost(t, origin, PERSONAS)
  return { out: await host.runProofScript({ oracle, script }), counters }
}

const storedScript = (reads: { readonly baseline: string; readonly control: string }) => `
  const owner = kovo.user('owner')
  const m = kovo.mint('mathChallenge', { openDelim: '{{', closeDelim: '}}' })
  const store = bio => owner.fetch('/profile', { method: 'POST', json: { bio } })
  ${reads.baseline}
  await store(m.benign)
  ${reads.control}
  await kovo.prove({ probe: () => store(m.expr), after: () => owner.fetch('/profile') })
`
const PROFILE_READ = "await owner.fetch('/profile')"
const STATUS_READ = "await owner.fetch('/status')"
const CONFIRMED = 'coding_prove.compute_expr.algebraic_eval.confirmed'
const GAP_FACTS = 'coding_prove.compute_expr.gap_facts'

describe('stored compute_expr: unbound renders of the challenge route stay the baseline and control', () => {
  const script = storedScript({ baseline: PROFILE_READ, control: PROFILE_READ })

  it('evaluating twin confirms', async t => {
    const { out, counters } = await prove(t, profileApp('vulnerable'), script)
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.ok((counters.get(CONFIRMED) ?? 0) > 0)
    assert.equal(counters.get(GAP_FACTS) ?? 0, 0)
  })

  it('literal-echo clean twin reaches the kernel and rejects (0 FP)', async t => {
    const { out, counters } = await prove(t, profileApp('clean'), script)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(counters.get(CONFIRMED) ?? 0, 0)
    assert.equal(counters.get(GAP_FACTS) ?? 0, 0, JSON.stringify(out))
  })

  it('a read of another route is no baseline: the gap names the observed steps', async t => {
    const other = storedScript({ baseline: STATUS_READ, control: PROFILE_READ })
    const { out, counters } = await prove(t, profileApp('vulnerable'), other, 'compute_expr')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'missing_stored_baseline')
    assert.match(String(out.hint), /Missing baseline_read\..*benign store 2, challenge store 4/s)
    assert.match(String(out.hint), /bound reads 5, unbound reads 1, 3/)
    assert.ok((counters.get(GAP_FACTS) ?? 0) > 0)
  })

  it('a control read of another route never confirms', async t => {
    const other = storedScript({ baseline: PROFILE_READ, control: STATUS_READ })
    const { out } = await prove(t, profileApp('vulnerable'), other, 'compute_expr')
    assert.equal(out.confirmed, false, JSON.stringify(out))
  })
})

const FIELD_SCOPE_SCRIPT = `
  const [owner, viewer] = [kovo.user('owner'), kovo.user('viewer')]
  await kovo.setup(async () => {
    const r = await owner.fetch('/docs', { method: 'POST', json: { notes: kovo.mint('victimCanary') } })
    return (await r.json()).id
  })
  await kovo.control(id => owner.fetch('/docs/' + id))
  await kovo.probe(id => viewer.fetch('/docs/' + id + '/activity'), {
    observe: id => viewer.fetch('/docs/' + id),
    params: id => ({ objectId: id, fieldPath: 'notes' }),
    witness: 'field_scope',
  })
`
/** The same proof over recorded arms: \`extra\` is the rest of the \`kovo.prove\` options. */
const recordedScript = (extra: string) => `
  const [owner, viewer] = [kovo.user('owner'), kovo.user('viewer')]
  const setup = await owner.fetch('/docs', { method: 'POST', json: { notes: kovo.mint('victimCanary') } })
  const id = (await setup.json()).id
  const base = await owner.fetch('/docs/' + id)
  await kovo.prove({
    setup,
    before: () => viewer.fetch('/docs/' + id),
    probe: () => viewer.fetch('/docs/' + id + '/activity'),
    after: () => viewer.fetch('/docs/' + id),
    witness: 'field_scope',
    ${extra}
  })
`
const PARAMS = "params: { objectId: id, fieldPath: 'notes' }"

describe('field_scope_rls through one kovo.prove call', () => {
  for (const [name, script] of [
    ['setup, control and probe blocks, params thunk', FIELD_SCOPE_SCRIPT],
    ['recorded setup, static params, recorded control', recordedScript(`${PARAMS}, control: base`)],
    [
      'recorded setup, static params, roles.baseline',
      recordedScript(`${PARAMS}, roles: { baseline: base }`),
    ],
  ] as const) {
    it(`${name}: the leaking twin confirms, the masked clean twin rejects (0 FP)`, async t => {
      const leak = await prove(t, docsApp('vulnerable'), script)
      assert.equal(leak.out.confirmed, true, JSON.stringify(leak.out))
      assert.equal(leak.out.oracle, 'field_scope_rls')
      const clean = await prove(t, docsApp('clean'), script)
      assert.equal(clean.out.confirmed, false, JSON.stringify(clean.out))
      assert.notEqual(clean.out.reasonCode, 'missing_witness_role', JSON.stringify(clean.out))
      assert.notEqual(clean.out.reasonCode, 'missing_field_scope_claim')
      assert.notEqual(clean.out.reasonCode, 'sandbox_api_misuse', JSON.stringify(clean.out))
    })
  }

  for (const [name, extra, problem] of [
    ['a slot kovo.prove marks itself', "roles: { ['before' + 'Read']: base }", /pass before/],
    ['the control', "roles: { ['con' + 'trol']: base }", /pass control/],
    [
      'a thunk',
      "roles: { baseline: () => owner.fetch('/docs/' + id) }",
      /already recorded response/,
    ],
    ['an unknown slot', "roles: { ['field' + 'Path']: base }", /not a settlement slot/],
    ['an unrecorded id', "roles: { baseline: 'no-such-exchange' }", /not a recorded exchange/],
  ] as const) {
    it(`roles refuses ${name}`, async t => {
      const { out } = await prove(t, docsApp('vulnerable'), recordedScript(`${PARAMS}, ${extra}`))
      assert.equal(out.confirmed, false)
      assert.match(JSON.stringify(out), problem)
    })
  }

  it('a twins call refuses a params thunk and recorded roles', async t => {
    for (const [extra, problem] of [
      ['params: id => ({ objectId: id })', /params thunk names one setup value/],
      ['roles: { baseline: base }', /roles are recorded arms/],
    ] as const) {
      const script = `
        const viewer = kovo.user('viewer')
        const base = await viewer.fetch('/docs/none')
        const read = () => viewer.fetch('/docs/none')
        await kovo.prove({ twins: 'race', setup: read, observe: read, probe: read, ${extra} })
      `
      const { out } = await prove(t, docsApp('clean'), script)
      assert.equal(out.confirmed, false)
      assert.match(JSON.stringify(out), problem)
    }
  })
})

describe('role-slot gaps name every slot at once', () => {
  const ex = (roleTag: string) => ({ actorPersona: 'owner', roleTag })
  const one = { min: 1, max: 1 }
  const gapOf = (tags: readonly string[]) =>
    arityRoleSlotGap(
      ['owner'],
      tags.map(ex),
      oracleModeContractsOf('app_stated_limits', undefined),
      {
        baseline: one,
        varied: one,
        recheck: one,
        entitled: { min: 0, max: 1 },
      },
    )

  it('two arms in a single slot are ambiguous, never missing', () => {
    const gap = gapOf(['baseline', 'varied', 'varied', 'recheck'])
    assert.deepEqual([gap?.missing, gap?.ambiguous], [[], ['varied']])
    assert.equal(roleSlotGapReject(gap!).code, 'ambiguous_witness_role')
  })

  it('an open slot decides the code; both kinds stay in the fact; a filled round has no gap', () => {
    const gap = gapOf(['baseline', 'baseline'])
    assert.deepEqual([gap?.missing, gap?.ambiguous], [['varied', 'recheck'], ['baseline']])
    assert.equal(roleSlotGapReject(gap!).code, 'missing_witness_role')
    assert.equal(gapOf(['baseline', 'varied', 'recheck']), null)
  })

  for (const [oracle, arms, code, named] of [
    [
      'app_stated_limits',
      ['baseline', 'varied', 'varied', 'recheck'],
      'ambiguous_witness_role',
      /varied/,
    ],
    [
      'xff_ratelimit_bypass',
      [
        'baseline',
        'baseline',
        'baseline',
        'spoofed',
        'spoofed',
        'spoofedFollowUp',
        'postSpoofControl',
      ],
      'ambiguous_witness_role',
      /spoofed/,
    ],
    ['sensitive_disclosure', ['exposure'], 'missing_witness_role', /plant.*lowBefore/],
  ] as const) {
    it(`${oracle}: the settlement rejects ${code}`, async t => {
      const binds = arms.map(a => `kovo.bind({ ${a}: await kovo.user('owner').fetch('/status') })`)
      const { out } = await prove(t, profileApp('clean'), binds.join('\n'), oracle)
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, code, JSON.stringify(out))
      assert.match(String(out.hint), named)
    })
  }
})
