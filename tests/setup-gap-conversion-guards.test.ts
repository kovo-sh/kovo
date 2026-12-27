/**
 * Rung-1 (<5s, real loopback wire, untouched kernel) guards for proof rounds a setup gap used to reject before the
 * kernel, each with its clean twin (0 FP):
 *   - stored `compute_expr`: a round binding only the challenge's `after` read keeps its unbound same-route baseline and
 *     control renders; a read of another route is neither, and the gap names the observed steps;
 *   - `field_scope_rls` through `kovo.setup`, `kovo.control` and `kovo.probe`: the control is the privileged baseline and
 *     the probe's `params` thunk names the setup block's object;
 *   - a named `kovo.control` takes a thunk only and never a slot the other blocks fill;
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
  await kovo.probe(() => store(m.expr), { after: () => owner.fetch('/profile') })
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
/** The same proof with static params and split readbacks: \`control\` is the statement that runs the owner's \`base\` read. */
const splitScript = (control: string) => `
  const [owner, viewer] = [kovo.user('owner'), kovo.user('viewer')]
  const setup = await kovo.setup(() =>
    owner.fetch('/docs', { method: 'POST', json: { notes: kovo.mint('victimCanary') } }))
  const id = (await setup.json()).id
  const base = () => owner.fetch('/docs/' + id)
  ${control}
  await kovo.probe(() => viewer.fetch('/docs/' + id + '/activity'), {
    before: () => viewer.fetch('/docs/' + id),
    after: () => viewer.fetch('/docs/' + id),
    params: { objectId: id, fieldPath: 'notes' },
    witness: 'field_scope',
  })
`

describe('field_scope_rls through the phase blocks', () => {
  for (const [name, script] of [
    ['setup, control and probe blocks, params thunk', FIELD_SCOPE_SCRIPT],
    ['static params, the plain control', splitScript('await kovo.control(base)')],
    ['static params, the named baseline', splitScript("await kovo.control('baseline', base)")],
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

  for (const [name, args, problem] of [
    ['the slot kovo.probe fills', "['probe'].join(), base", /\\"probe\\" is not a slot/],
    ['the plain control by name', "['control'].join(), base", /\\"control\\" is not a slot/],
    ['an unknown slot', "['fieldPath'].join(), base", /\\"fieldPath\\" is not a slot/],
    ['a recorded response', "'baseline', Object(await base())", /expected a function/],
    ['an exchange id', `'baseline', JSON.parse('"no-such-exchange"')`, /expected a function/],
  ] as const) {
    it(`a named control refuses ${name}`, async t => {
      const { out } = await prove(
        t,
        docsApp('vulnerable'),
        splitScript(`await kovo.control(${args})`),
      )
      assert.equal(out.confirmed, false)
      assert.match(JSON.stringify(out), problem)
    })
  }

  it('a kovo.sync probe refuses a params thunk and a named control', async t => {
    for (const [control, params, problem] of [
      ['', 'params: id => ({ objectId: id })', /params thunk names one setup value/],
      ["await kovo.control('baseline', read)", '', /omit `kovo\.control`/],
    ] as const) {
      const script = `
        const viewer = kovo.user('viewer')
        const read = () => viewer.fetch('/docs/none')
        await kovo.setup(async () => { await read(); return 'none' })
        ${control}
        await kovo.probe(() => kovo.sync([read, read]), { observe: read, ${params} })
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
      'app_stated_limits',
      ['baseline', 'varied', 'probe', 'recheck'],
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
    it(`${oracle} (${arms.join(', ')}): the settlement rejects ${code}`, async t => {
      // A named `kovo.control` fills its slot once, so a round with several arms in one slot is still bound by hand.
      const repeats = new Set(arms).size < arms.length
      const read = "kovo.user('owner').fetch('/status')"
      const armOf = (a: string): string => {
        if (repeats) return `kovo.bind({ ${a}: await ${read} })`
        return a === 'probe'
          ? `await kovo.probe(() => ${read})`
          : `await kovo.control('${a}', () => ${read})`
      }
      const binds = arms.map(armOf)
      const { out } = await prove(t, profileApp('clean'), binds.join('\n'), oracle)
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, code, JSON.stringify(out))
      assert.match(String(out.hint), named)
    })
  }
})
