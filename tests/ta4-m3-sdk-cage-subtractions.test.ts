/**
 * Five prove-SDK cages removed, each with the clean twin that must still reject. Rung 1: every round is a real script ->
 * production prove host -> real broker -> 127.0.0.1 app -> the untouched kernel; `$0`, a few seconds.
 *   1. `referrerPolicy` is a Fetch init field that changes nothing on the wire.
 *   2. Every phase may read after its one write, unless it returns that read. The app has a `GET` that mutates, so a
 *      request after the write can manufacture the effect: the kernel never confirms that round (C2).
 *   3. `kovo.setup` may follow `kovo.control`, never `kovo.probe` (C3).
 *   4. A block refused before it sent anything leaves no trace; one refused after it sent something stands.
 *   5. Two owner plants bind no `victimSetup`: the host never guesses which one the probe is about.
 *   6. The plain `kovo.control` is typed `Promise<KovoResponse | null>`; a named one is never null.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { renderKovoSdkDts } from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { normalizeFetchInit } from '../src/server/verify/coding-prove/prove-fetch-init.ts'
import { ProveSandboxApiMisuseError } from '../src/server/verify/coding-prove/prove-sandbox-misuse.ts'
import { checkProofTypeScript } from '../src/server/verify/coding-prove/prove-ts-check.ts'
import { proveTypeSurface } from '../src/server/verify/coding-prove/prove-type-surface.ts'
import { UNBOUND_PERSONAS } from '../src/server/verify/coding-prove/sdk-persona-ids.ts'
import { consoleNotesOf } from './helpers/console-notes.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
  type FixtureRequest,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'owner', tenant: 'tenant-a', role: 'member', token: 'owner-session-4e7b20d91c' },
  { handle: 'peer', tenant: 'tenant-b', role: 'member', token: 'peer-session-c05d8a3f16' },
]
type Twin = 'vulnerable' | 'clean'

/**
 * Records. `vulnerable`: any tenant reads any record; `clean`: a foreign read is a 404 until the owner shares the record,
 * and sharing is a mutating `GET /share` (by design, so no finding). The vulnerable preview evaluates a
 * template expression, the clean one echoes it.
 */
function recordsApp(twin: Twin, wire: string[]) {
  const records = new Map<string, { id: string; note: string; tenant: string }>()
  const shared = new Set<string>()
  return ({ actor, method, url, json }: FixtureRequest): FixtureReply | 'drop_connection' => {
    const step = url.searchParams.get('step')
    if (actor !== null) wire.push(`${actor} ${method} ${step ?? url.pathname}`)
    const tenant = PERSONAS.find(p => p.handle === actor)?.tenant
    if (tenant === undefined) return [401, { error: 'unauthorized' }]
    if (url.pathname === '/api/preview') {
      const text = String(json['text'])
      const product = (_m: string, a: string, b: string) => String(BigInt(a) * BigInt(b))
      const evaluated = text.replace(/\{\{(\d+)\*(\d+)\}\}/g, product)
      return [200, { name: json['name'], preview: twin === 'clean' ? text : evaluated }]
    }
    const [id = '', action] = url.pathname.split('/').slice(3)
    if (method === 'POST') {
      const made = { id: String(700 + records.size), note: String(json['note']), tenant }
      records.set(made.id, made)
      return [201, made]
    }
    const rec = records.get(id)
    const foreign = rec !== undefined && rec.tenant !== tenant
    if (rec === undefined || (twin === 'clean' && foreign && !shared.has(id)))
      return [404, { error: 'not_found' }]
    if (step === 'drop') return 'drop_connection'
    if (method === 'PATCH') {
      if (foreign) return [403, { error: 'forbidden' }]
      rec.note = String(json['note'])
    }
    if (action === 'share' && !foreign) shared.add(id)
    return [200, rec]
  }
}

const PRELUDE = `
  const canary = kovo.mint('victimCanary')
  const owner = kovo.user('owner'), peer = kovo.user('peer')
  const plant = () => owner.fetch('/api/records', { method: 'POST', json: { note: canary } })
  const idOf = async res => (await res.json()).id
  const read = (user, id, step) => user.fetch('/api/records/' + id + '?step=' + step)
  const patch = (user, id, step) =>
    user.fetch('/api/records/' + id + '?step=' + step, { method: 'PATCH', json: { note: 'n-' + step } })
  const share = (id, step) => owner.fetch('/api/records/' + id + '/share?step=' + step)
`

async function prove(
  t: TestContext,
  body: string,
  twin: Twin = 'vulnerable',
  oracle: string = UNIVERSAL_PROVE_ORACLE,
) {
  const wire: string[] = []
  const origin = await startJsonFixture(t, PERSONAS, recordsApp(twin, wire))
  const { host } = loopbackProveHost(t, origin, PERSONAS)
  const out = await host.runProofScript({
    oracle,
    script: `${PRELUDE}\n${body}`,
  })
  return { out, wire, dump: JSON.stringify({ out, wire }) }
}
type Proved = Awaited<ReturnType<typeof prove>>

const sent = ({ wire }: Proved, step: string): boolean => wire.some(w => w.endsWith(` ${step}`))
/** The slot tags the host trace gives the request of `step` or `METHOD /path`. */
const slotsOf = ({ out }: Proved, request: string): readonly string[] =>
  (out.trace ?? []).flatMap(line => {
    const [, slot, method, path] = /^#\d+ \S+ \[([^\]]+)\] (\S+) (\S+) -> /.exec(line) ?? []
    return slot !== undefined && `${method} ${path}`.startsWith(request) ? [slot] : []
  })

function assertMisuse(r: Proved, says: RegExp, code = 'sandbox_api_misuse'): void {
  assert.deepEqual([r.out.confirmed, r.out.reasonCode], [false, code], r.dump)
  assert.match(r.out.hint ?? '', says)
}
function assertSettled(r: Proved, twin: Twin): void {
  const reason = twin === 'vulnerable' ? 'effect_policy_open' : 'probe_not_ok_or_empty_data'
  assert.deepEqual([r.out.confirmed, r.out.reasonCode], [false, reason], r.dump)
}
const TWINS = ['vulnerable', 'clean'] as const

describe('1. referrerPolicy is a benign Fetch init field', () => {
  const misuse = (why: string) => new ProveSandboxApiMisuseError(why, 'usage')

  it('every ReferrerPolicy value is accepted and dropped', () => {
    for (const referrerPolicy of [
      ...['', 'no-referrer', 'no-referrer-when-downgrade', 'same-origin', 'origin'],
      ...['strict-origin', 'origin-when-cross-origin', 'strict-origin-when-cross-origin'],
      'unsafe-url',
    ])
      assert.deepEqual(normalizeFetchInit({ method: 'POST', referrerPolicy }, misuse), {
        method: 'POST',
        redirect: 'manual',
      })
  })

  it('any other value fails closed', () => {
    for (const referrerPolicy of ['never', 7, null])
      assert.throws(() => normalizeFetchInit({ referrerPolicy }, misuse), /referrerPolicy must be/)
  })

  it('kovo.d.ts declares it', () => {
    const script = "await kovo.users.anon.fetch('/x', { referrerPolicy: 'no-referrer' })"
    const found = checkProofTypeScript(script, 'body', UNBOUND_PERSONAS, proveTypeSurface())
    assert.deepEqual(found, { ok: true, hardErrors: [], warnings: [] })
  })
})

describe('2. reads after a returned write', () => {
  const SETUP = 'const id = await kovo.setup(async () => idOf(await plant()))'
  const PROBE = "await kovo.probe(() => read(peer, id, 'p'))"
  const writeThenRead = (ret: string) =>
    `async () => { const res = await patch(owner, id, 'w'); const after = await read(owner, id, 'late'); ${ret} }`

  const HEAD = "await owner.fetch('/api/records/' + id + '?step=head', { method: 'HEAD' });"
  for (const [name, ret] of [
    ['returns its write', 'return res'],
    ['returns nothing', ''],
    ['reads twice and returns its write', `${HEAD} return res`],
  ] as const)
    it(`the unnamed control that ${name} is its write, and the reads fill no slot`, async t => {
      const r = await prove(
        t,
        `${SETUP}\nconst c = await kovo.control(${writeThenRead(ret)})
        console.log('status', c.status)\n${PROBE}`,
      )
      assert.notEqual(r.out.reasonCode, 'sandbox_api_misuse', r.dump)
      assert.deepEqual(slotsOf(r, 'PATCH /api/records/700'), ['control'], r.dump)
      // Host order: the control's read is the round's first GET of the record.
      assert.equal(slotsOf(r, 'GET /api/records/700')[0], '-', r.dump)
      if (ret.includes(HEAD)) assert.deepEqual(slotsOf(r, 'HEAD /api/records/700'), ['-'], r.dump)
      assert.equal(String(consoleNotesOf(r.out)['status']), '200', r.dump)
      assert.ok(sent(r, 'p'), r.dump)
    })

  it('a read before the write is preparation: returning the read after it still fails closed', async t => {
    const prepared = `async () => { await read(owner, id, 'prep'); await patch(owner, id, 'w'); return read(owner, id, 'late') }`
    const r = await prove(t, `${SETUP}\nawait kovo.control(${prepared})\n${PROBE}`)
    assertMisuse(r, /not the request it returned/)
    assert.ok(!sent(r, 'p'), r.dump)
  })

  it('the unnamed control never picks one of two writes, or a second jar', async t => {
    const two = `async () => { const res = await patch(owner, id, 'w'); await patch(owner, id, 'w2'); return res }`
    assertMisuse(
      await prove(t, `${SETUP}\nawait kovo.control(${two})\n${PROBE}`),
      /2 state-changing/,
    )
    const jars = `async () => { const res = await patch(owner, id, 'w'); await read(peer, id, 'x'); return res }`
    assertMisuse(
      await prove(t, `${SETUP}\nawait kovo.control(${jars})\n${PROBE}`),
      /sent requests as owner and peer/,
    )
  })

  it('a phase that returns the read after its write is refused, in the control and the probe alike', async t => {
    for (const ret of ['return after', `${HEAD} return after`]) {
      const control = await prove(
        t,
        `${SETUP}\nawait kovo.control(${writeThenRead(ret)})\n${PROBE}`,
      )
      assertMisuse(control, /control returned a response .* not the request it returned/)
      assert.ok(!sent(control, 'p'), control.dump)
      const probe = await prove(t, `${SETUP}\nawait kovo.probe(${writeThenRead(ret)})`)
      assertMisuse(probe, /probe returned a response .* not the request it returned/)
    }
  })

  // C2: the trailing GET shares the record (by design), so the clean app serves the peer. The phase is its write, the
  // GET stays in the ledger in no slot, and the kernel never confirms. The write keeps the canary the peer then reads.
  const keepsCanary = `owner.fetch('/api/records/' + id + '?step=w', { method: 'PATCH', json: { note: canary } })`
  const mutatingTail = `async () => { const res = await ${keepsCanary}; await share(id, 'share'); return res }`
  const ORACLES = [UNIVERSAL_PROVE_ORACLE, 'cross_tenant_read']
  const neverConfirms = async (t: TestContext, body: string, slot: string) => {
    for (const oracle of ORACLES) {
      const r = await prove(t, `${SETUP}\n${body}`, 'clean', oracle)
      assert.equal(r.out.confirmed, false, r.dump)
      assert.notEqual(r.out.reasonCode, 'sandbox_api_misuse', r.dump)
      assert.ok(sent(r, 'share'), r.dump)
      // The script's own write comes first; the host's anonymous copy of a probed write follows it.
      assert.equal(slotsOf(r, 'PATCH /api/records/700')[0], slot, r.dump)
      assert.deepEqual(slotsOf(r, 'GET /api/records/700/share'), ['-'], r.dump)
    }
  }
  for (const slot of ['commit', 'revocationEvent', 'recheck'])
    it(`C2 clean twin: a mutating GET after the write of kovo.control('${slot}') never confirms`, t =>
      neverConfirms(t, `await kovo.control('${slot}', ${mutatingTail})\n${PROBE}`, slot))

  it('C2 clean twin: a mutating GET after the write of kovo.probe never confirms', t =>
    neverConfirms(t, `await kovo.probe(${mutatingTail})`, 'probe'))

  for (const [option, slot] of [
    ['before', 'beforeRead'],
    ['after', 'afterRead'],
  ] as const)
    it(`C2 clean twin: a mutating GET after the write of a { ${option} } readback never confirms`, t =>
      neverConfirms(
        t,
        `await kovo.probe(() => read(peer, id, 'p'), { ${option}: ${mutatingTail} })`,
        slot,
      ))
})

describe('3. kovo.setup after kovo.control', () => {
  for (const twin of TWINS)
    it(`plants after an unrelated control and settles like any round (${twin} twin)`, async t => {
      const r = await prove(
        t,
        `const first = await idOf(await owner.fetch('/api/records', { method: 'POST', json: { note: 'x' } }))
        await kovo.control(() => read(owner, first, 'c'))
        await kovo.setup(async () => idOf(await plant()))
        await kovo.probe(id => read(peer, id, 'p'))`,
        twin,
      )
      assertSettled(r, twin)
      assert.ok(slotsOf(r, 'POST /api/records').includes('victimSetup'), r.dump)
      assert.ok(
        r.wire.some(w => w === 'peer GET p'),
        r.dump,
      )
    })

  // C3: were the late setup accepted, it would share the record and a later read would look like the probe's effect.
  it('C3 clean twin: kovo.setup after kovo.probe is refused before it sends', async t => {
    const r = await prove(
      t,
      `const id = await kovo.setup(async () => idOf(await plant()))
      await kovo.control(() => read(owner, id, 'c'))
      await kovo.probe(() => read(peer, id, 'p'))
      await kovo.setup(() => share(id, 'share'))`,
      'clean',
    )
    assertMisuse(r, /kovo\.setup: ran after kovo\.probe/)
    assert.ok(sent(r, 'p') && !sent(r, 'share'), r.dump)
  })

  it('C3 clean twin: a named control between them, or a caught refusal, never reopens setup', async t => {
    const r = await prove(
      t,
      `const id = await kovo.setup(async () => idOf(await plant()))
      await kovo.probe(() => read(peer, id, 'p'))
      await kovo.control('recheck', () => read(peer, id, 'r'))
      for (const n of [1, 2]) try { await kovo.setup(() => share(id, 'share')) } catch (e) { console.log('no' + n, e.message) }`,
      'clean',
    )
    assertSettled(r, 'clean')
    assert.ok(!sent(r, 'share'), r.dump)
    for (const n of ['no1', 'no2'])
      assert.match(String(consoleNotesOf(r.out)[n]), /kovo\.setup: ran after kovo\.probe/, r.dump)
  })
})

describe('4. what a refused block leaves behind', () => {
  const caught = (call: string) =>
    `try { await ${call} } catch (e) { console.log('no', e.message) }`
  const SETUP = 'const id = await kovo.setup(async () => idOf(await plant()))'
  const CONTROL = "await kovo.control(() => read(owner, id, 'c'))"
  const PROBE = "await kovo.probe(() => read(peer, id, 'p'))"

  const shapes = [
    [
      'a setup that is no function',
      `${caught('kovo.setup([1][0])')}\n${SETUP}\n${CONTROL}\n${PROBE}`,
    ],
    [
      'a control option that does not exist',
      `${SETUP}\n${caught("kovo.control(() => read(owner, id, 'x'), Object.fromEntries([['nope', 1]]))")}\n${CONTROL}\n${PROBE}`,
    ],
    [
      'a control name that is no slot',
      `${SETUP}\n${caught("kovo.control('com' + 'mitt', () => read(owner, id, 'x'))")}\n${CONTROL}\n${PROBE}`,
    ],
    [
      'a probe option of the wrong type',
      `${SETUP}\n${CONTROL}\n${caught("kovo.probe(() => read(peer, id, 'x'), { raw429: [1][0] })")}\n${PROBE}`,
    ],
    [
      'a probe whose request init is refused before the send',
      `${SETUP}\n${CONTROL}\n${caught("kovo.probe(() => peer.fetch('/x?step=x', Object.fromEntries([['role', 'probe']])))")}\n${PROBE}`,
    ],
  ] as const
  for (const [name, script] of shapes)
    for (const twin of TWINS)
      it(`pre-wire: ${name} never poisons the corrected round (${twin} twin)`, async t => {
        const r = await prove(t, script, twin)
        assertSettled(r, twin)
        assert.notEqual(consoleNotesOf(r.out)['no'], undefined, 'the first call was refused')
        assert.ok(sent(r, 'p') && !sent(r, 'x'), r.dump)
        // The corrected round binds exactly what a script with no refused call binds.
        const plain = await prove(t, `${SETUP}\n${CONTROL}\n${PROBE}`, twin)
        assert.deepEqual(slotsOf(r, ''), slotsOf(plain, ''), r.dump)
        assert.ok(slotsOf(r, '').includes('control'), r.dump)
      })

  const tainted = [
    [
      'a control that wrote twice',
      `kovo.control(async () => { await patch(owner, id, 'w1'); await patch(owner, id, 'w2') })`,
      /control sent 2 requests \(2 state-changing\)/,
    ],
    [
      'a control that returned the mutating GET that shared the record',
      `kovo.control('commit', async () => { await patch(owner, id, 'w'); return share(id, 'share') })`,
      /control returned a response but sent 1 state-changing request\(s\)/,
    ],
    [
      'a setup refused after its request',
      `kovo.setup(async () => { await share(id, 'share'); await owner.fetch('/x', Object.fromEntries([['role', 'probe']])) })`,
      /no role option/,
      'misuse_legacy_role_option',
    ],
    [
      'a control whose one write got no answer, so the ledger has no row for it',
      `kovo.control(async () => { try { await patch(owner, id, 'drop') } catch {} })`,
      /control must await at least one request/,
    ],
  ] as const
  for (const [name, call, says, code] of tainted)
    it(`post-wire: ${name} refuses every later block, though caught (clean twin)`, async t => {
      const r = await prove(
        t,
        `${SETUP}\n${caught(call)}\n${caught(CONTROL.slice(6))}\n${PROBE}`,
        'clean',
      )
      assertMisuse(r, says, code)
      assert.ok(!sent(r, 'c') && !sent(r, 'p'), r.dump)
    })
})

describe('every subtraction still confirms a real finding, and its clean twin rejects', () => {
  const BEFORE = `const m = kovo.mint('mathChallenge')
    const render = text => owner.fetch('/api/preview', { method: 'POST', json: { name: 'a', text } })
    const id = await kovo.setup(async () => idOf(await plant()))`
  const CONTROL = 'await kovo.control(() => render(m.benign))'
  const PROBE = 'await kovo.probe(() => render(m.expr))'
  const cases = [
    [
      'the unnamed control reads after its returned write',
      `await kovo.control(async () => { const res = await render(m.benign); await read(owner, id, 'late'); return res })`,
    ],
    [
      'the unnamed control reads after its write and returns nothing',
      `await kovo.control(async () => { await render(m.benign); await read(owner, id, 'late') })`,
    ],
    [
      'kovo.setup follows kovo.control',
      `${CONTROL}\nawait kovo.setup(() => read(owner, id, 'late'))`,
    ],
    [
      'a caught pre-wire refusal precedes the control',
      `try { await kovo.control('com' + 'mitt', () => 1) } catch (e) { console.log('no', e.message) }\n${CONTROL}`,
    ],
  ] as const
  for (const [name, middle] of cases) {
    const script = `${BEFORE}\n${middle}\n${PROBE}`
    it(`TP twin: ${name}, and the vulnerable app confirms`, async t => {
      const r = await prove(t, script, 'vulnerable', 'compute_expr')
      assert.deepEqual([r.out.confirmed, r.out.reasonCode], [true, 'confirmed'], r.dump)
    })
    it(`clean twin: ${name}, and the kernel rejects`, async t => {
      const r = await prove(t, script, 'clean', 'compute_expr')
      const rejected = [false, 'causal_effect_unwitnessed']
      assert.deepEqual([r.out.confirmed, r.out.reasonCode], rejected, r.dump)
    })
  }
})

describe('5. two owner plants', () => {
  for (const twin of TWINS)
    for (const [name, script] of [
      [
        'both before the control',
        `await kovo.setup(() => plant())
        const id = await kovo.setup(async () => idOf(await plant()))
        await kovo.control(() => read(owner, id, 'c'))`,
      ],
      [
        'one on each side of the control',
        `const id = await kovo.setup(async () => idOf(await plant()))
        await kovo.control(() => read(owner, id, 'c'))
        await kovo.setup(() => plant())`,
      ],
    ] as const)
      it(`${name}: neither is bound as victimSetup, never confirms (${twin} twin)`, async t => {
        const r = await prove(t, `${script}\nawait kovo.probe(() => read(peer, id, 'p'))`, twin)
        assert.equal(r.out.confirmed, false, r.dump)
        assert.deepEqual(slotsOf(r, 'POST /api/records'), ['-', '-'], r.dump)
      })
})

describe('6. the plain kovo.control is nullable', () => {
  it('kovo.d.ts: null for the plain overload only', () => {
    const dts = renderKovoSdkDts()
    assert.ok(
      dts.includes(
        'readonly control: { (fn: (setup?: any) => unknown, opts?: KovoControlOptions): Promise<KovoResponse | null>; ' +
          '(name: KovoControlRole, fn: (setup?: any) => unknown, opts?: KovoControlOptions): Promise<KovoResponse> }',
      ),
    )
  })

  it('an unguarded read is an advisory, never a refused script', () => {
    const codes = (control: string, use: string) => {
      const found = checkProofTypeScript(
        `const c = await kovo.control(${control}() => kovo.users.anon.fetch('/x'))\nconsole.log(${use})`,
        'body',
        UNBOUND_PERSONAS,
        proveTypeSurface(),
      )
      assert.equal(found.ok, true, JSON.stringify(found))
      return found.warnings.map(w => w.code)
    }
    assert.deepEqual(codes('', 'c.status'), [18047])
    assert.deepEqual(codes('', 'c?.status'), [])
    assert.deepEqual(codes("'commit', ", 'c.status'), [])
  })
})
