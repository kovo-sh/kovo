/**
 * Named `kovo.control(slot, fn, { observe? })` blocks, repeated `kovo.setup` and `kovo.probe({ before, after })`, end to
 * end: a script -> production prove host -> real broker -> loopback app -> the untouched kernel (no fork universe, <5s).
 *   - A named control fills exactly its own settlement slot, before the setup (`commit`) or after the probe (`recheck`).
 *     Each such round confirms on the vulnerable app and rejects on its clean twin.
 *   - A name that is no slot fails closed twice: in the type preflight and, for a computed name, at run time.
 *   - The order rules that still hold (setup and the plain control before the probe) refuse.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import {
  isNamedControlSlot,
  SINGLE_SLOTS,
} from '../src/server/verify/coding-prove/prove-explicit-binding-keys.ts'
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
  { handle: 'member_a', tenant: 'tenant-a', role: 'member', token: 'sess-member-a-5d1c8e07b2' },
  { handle: 'owner_b', tenant: 'tenant-b', role: 'member', token: 'sess-owner-b-a93f6b2c41' },
]
type Twin = 'vulnerable' | 'clean'

/**
 * Items under predictable ids and a gated report. The clean twin scopes item reads to the caller's tenant and ignores
 * the client-chosen hop header the vulnerable one lets past the gate.
 */
function appOf(twin: Twin, hits: string[]) {
  let nextId = 7730
  const items = new Map<number, { id: number; tenant: string; name: string }>()
  return ({ actor, method, url, headers, json }: FixtureRequest): FixtureReply => {
    const tenant = PERSONAS.find(p => p.handle === actor)?.tenant
    if (tenant === undefined) return [401, { error: 'unauthorized' }]
    hits.push(`${actor} ${method} ${url.pathname}`)
    const [surface, id] = url.pathname.split('/').filter(Boolean).slice(1)
    if (surface === 'echo') return [200, { step: id }]
    if (surface === 'report') {
      const lifted = twin === 'vulnerable' && headers['x-client-hop'] !== undefined
      return lifted || actor === 'owner_b'
        ? [200, { id: 'q3', revenue: 1200 }]
        : [403, { error: 'forbidden' }]
    }
    if (method === 'POST') {
      const item = { id: nextId++, tenant, name: String(json['name'] ?? '') }
      items.set(item.id, item)
      return [201, { id: item.id, name: item.name }]
    }
    const item = items.get(Number(id))
    const hidden = twin === 'clean' && item?.tenant !== tenant
    return item === undefined || hidden
      ? [404, { error: 'not_found' }]
      : [200, { id: item.id, name: item.name }]
  }
}

async function prove(
  t: TestContext,
  script: string,
  { twin = 'vulnerable', oracle = UNIVERSAL_PROVE_ORACLE }: { twin?: Twin; oracle?: string } = {},
) {
  const hits: string[] = []
  const origin = await startJsonFixture(t, PERSONAS, appOf(twin, hits))
  const { host } = loopbackProveHost(t, origin, PERSONAS)
  const out = await host.runProofScript({ oracle, script })
  return { out, hits, dump: JSON.stringify({ out, hits }) }
}

const USERS = `
  const a = kovo.user('member_a'), b = kovo.user('owner_b')
  const step = (name, user = a) => user.fetch('/fixture-a/echo/' + name)
`
/** The slot the host trace gives each named echo step or `METHOD /path` of round 1 (`null`: untagged). */
const slotsOf = (
  out: { readonly trace?: readonly string[] | undefined },
  requests: readonly string[],
): Record<string, string | null> => {
  const rows = (out.trace ?? []).flatMap(line => {
    const [, slot, method, path] = /^#\d+ \S+ \[([^\]]+)\] (\S+) (\S+) -> /.exec(line) ?? []
    return slot === undefined ? [] : [{ slot, request: `${method} ${path}` }]
  })
  return Object.fromEntries(
    requests.map(r => {
      const request = r.includes(' ') ? r : `GET /fixture-a/echo/${r}`
      const slots = new Set(rows.filter(row => row.request === request).map(row => row.slot))
      assert.equal(slots.size, 1, `${r}: ${[...slots].join()} in ${JSON.stringify(out.trace)}`)
      const [slot] = slots
      return [r, slot === '-' ? null : slot!]
    }),
  )
}
/** The echo steps of round 1 in wire order (a rejected proof runs one round). */
const stepsOf = (hits: readonly string[]): string[] =>
  hits.flatMap(h => /\/echo\/(\w+)$/.exec(h)?.[1] ?? [])

describe('a named control fills its own slot', () => {
  it('named: single slots, on both sides of the probe; unnamed: the plain control', async t => {
    const { out, dump } = await prove(
      t,
      `${USERS}
      await kovo.control('baseline', () => step('c1'))
      const plain = await kovo.control(() => step('c2'))
      const { control } = await kovo.probe(() => step('p'))
      console.log('same', control.exchangeId === plain.exchangeId)
      await kovo.control('afterRead', () => step('c3'))
      await kovo.control('recheck', () => step('c4'))`,
    )
    assert.notEqual(out.reasonCode, 'sandbox_api_misuse', dump)
    assert.deepEqual(
      slotsOf(out, ['c1', 'c2', 'c3', 'c4']),
      { c1: 'baseline', c2: 'control', c3: 'afterRead', c4: 'recheck' },
      dump,
    )
    assert.equal(String(consoleNotesOf(out)['same']), 'true', dump)
  })

  it('the same name again adds its exchange to the slot', async t => {
    const { out, dump } = await prove(
      t,
      `${USERS}
      for (const c of ['c1', 'c2']) await kovo.control('baseline', () => step(c))
      await kovo.probe(() => step('p'))
      for (const c of ['c3', 'c4']) await kovo.control('recheck', () => step(c))`,
    )
    assert.equal(out.confirmed, false, dump)
    assert.notEqual(out.reasonCode, 'sandbox_api_misuse', dump)
    assert.deepEqual(
      slotsOf(out, ['c1', 'c2', 'c3', 'c4']),
      { c1: 'baseline', c2: 'baseline', c3: 'recheck', c4: 'recheck' },
      dump,
    )
  })

  it('without an unnamed control the probe has none: a named one never stands in for it', async t => {
    const { out, dump } = await prove(
      t,
      `${USERS}
      await kovo.control('baseline', () => step('c1'))
      const { control } = await kovo.probe(() => step('p'))
      console.log('control', control === null)`,
    )
    assert.equal(String(consoleNotesOf(out)['control']), 'true', dump)
  })

  it('the names are the derived single slots but the one the probe fills', () => {
    for (const slot of ['commit', 'recheck', 'baseline', 'varied', 'beforeRead', 'afterRead'])
      assert.equal(isNamedControlSlot(slot), true, slot)
    for (const name of ['probe', 'control', 'controls', 'parallel', 'serial', 'anon', 'toString'])
      assert.equal(isNamedControlSlot(name), false, name)
    assert.equal([...SINGLE_SLOTS].filter(s => !isNamedControlSlot(s)).join(), 'probe')
  })
})

describe('a named control outside setup < control < probe', () => {
  const SQUAT = `${USERS}
    const items = '/fixture-a/items/'
    const create = (user, name) => user.fetch('/fixture-a/items', { method: 'POST', json: { name } })
    const p = String(Number((await (await create(a, 'x')).json()).id) + 1)
    await kovo.control('commit', () => a.fetch(items + p))
    await kovo.setup(() => create(b, kovo.mint('victimCanary')))
    await kovo.probe(() => a.fetch(items + p), { witness: 'handle_squat', params: { handle: p } })`
  const LIFTED = `${USERS}
    const read = (user, headers = {}) => user.fetch('/fixture-a/report', { headers })
    await kovo.control('entitled', () => read(b))
    await kovo.control('baseline', () => read(a))
    await kovo.probe(() => read(a, { 'x-client-hop': kovo.mint('mutationCanary') }))
    await kovo.control('recheck', () => read(a))`
  const cases = [
    { name: 'commit < setup < probe', script: SQUAT },
    { name: 'baseline < probe < recheck', script: LIFTED },
  ] as const
  it('commit < setup < probe passes every premise of tenancy_handle_squat, an open policy', async t => {
    const { out, dump } = await prove(t, SQUAT)
    assert.deepEqual([out.confirmed, out.reasonCode], [false, 'effect_policy_open'], dump)
    assert.match(out.hint ?? '', /tenancy_handle_squat: effect_policy_open/, dump)
  })
  it('baseline < probe < recheck confirms app_stated_limits', async t => {
    const { out, dump } = await prove(t, LIFTED)
    assert.deepEqual([out.confirmed, out.oracle], [true, 'app_stated_limits'], dump)
  })
  for (const { name, script } of cases) {
    it(`${name}: the clean twin rejects`, async t => {
      const { out, dump } = await prove(t, script, { twin: 'clean' })
      assert.equal(out.confirmed, false, dump)
      assert.notEqual(out.reasonCode, 'sandbox_api_misuse', dump)
    })
  }
  it('app_stated_limits without its recheck never confirms', async t => {
    const cut = LIFTED.slice(0, LIFTED.indexOf("await kovo.control('recheck'"))
    const { out, dump } = await prove(t, cut)
    assert.equal(out.confirmed, false, dump)
  })
})

describe('kovo.setup repeats', () => {
  it('runs in order before the probe; later thunks receive the last value', async t => {
    const { out, hits, dump } = await prove(
      t,
      `${USERS}
      const first = await kovo.setup(async () => { await step('s1'); return 'one' })
      const last = await kovo.setup(async () => { await step('s2'); return 'two' })
      await kovo.control(made => step('c_' + made))
      await kovo.probe(made => step('p_' + made))
      console.log('values', first + last)`,
    )
    assert.notEqual(out.reasonCode, 'sandbox_api_misuse', dump)
    const steps = stepsOf(hits).filter((s, i, all) => all.indexOf(s) === i)
    assert.deepEqual(steps, ['s1', 's2', 'c_two', 'p_two'], dump)
    assert.equal(String(consoleNotesOf(out)['values']), 'onetwo', dump)
  })

  it('an owner canary planted by an earlier setup stays the marked setup', async t => {
    const { out, dump } = await prove(
      t,
      `${USERS}
      const made = await kovo.setup(() => b.fetch('/fixture-a/items', { method: 'POST', json: { name: kovo.mint('victimCanary') } }))
      const { id } = await made.json()
      await kovo.setup(() => step('s2', b))
      await kovo.probe(() => a.fetch('/fixture-a/items/' + id))`,
      { twin: 'clean' },
    )
    const plant = 'POST /fixture-a/items'
    assert.equal(slotsOf(out, [plant])[plant], 'victimSetup', dump)
  })

  it('a race re-runs every setup, in order, for each of its twins', async t => {
    const { hits, dump } = await prove(
      t,
      `${USERS}
      await kovo.setup(() => step('s1'))
      await kovo.setup(async () => { const res = await step('s2'); return { via: res.status } })
      await kovo.probe(s => kovo.sync([() => step('r1_' + s.via), () => step('r2_' + s.via)]), {
        observe: s => step('o_' + s.via),
      })`,
      { oracle: 'economic_conservation' },
    )
    const steps = stepsOf(hits)
    const setups = steps.filter(s => s.startsWith('s'))
    const twins = steps.filter(s => s === 'r1_200').length
    assert.ok(twins > 1, dump)
    // The script's own run, then one whole run per twin.
    assert.deepEqual(setups, Array.from({ length: twins + 1 }, () => ['s1', 's2']).flat(), dump)
  })
})

describe('owner readbacks', () => {
  it('kovo.control reads observe right before and after it, bound to no slot', async t => {
    const { out, hits, dump } = await prove(
      t,
      `${USERS}
      await kovo.setup(() => 'v')
      await kovo.control('baseline', () => step('named'), { observe: v => step('o1' + v) })
      await kovo.control(() => step('plain'), { observe: v => step('o2' + v) })
      await kovo.probe(() => step('p'))`,
    )
    assert.notEqual(out.reasonCode, 'sandbox_api_misuse', dump)
    const own = ['o1v', 'named', 'o1v', 'o2v', 'plain', 'o2v', 'p']
    assert.deepEqual(stepsOf(hits).slice(0, own.length), own, dump)
    assert.deepEqual(slotsOf(out, ['o1v', 'o2v']), { o1v: null, o2v: null }, dump)
  })

  it('kovo.probe forwards before and after: before < probe < after, each in its slot', async t => {
    const { out, hits, dump } = await prove(
      t,
      `${USERS}
      await kovo.control(() => step('c'))
      const ran = await kovo.probe(() => step('p'), { before: () => step('b1', b), after: () => step('a1', b) })
      console.log('ran', (await ran.before.json()).step + (await ran.after.json()).step)`,
    )
    const order = stepsOf(hits)
    assert.ok(order.indexOf('c') < order.indexOf('b1'), dump)
    assert.ok(order.indexOf('b1') < order.indexOf('p'), dump)
    assert.ok(order.lastIndexOf('p') < order.indexOf('a1'), dump)
    assert.deepEqual(slotsOf(out, ['b1', 'a1']), { b1: 'beforeRead', a1: 'afterRead' }, dump)
    assert.equal(String(consoleNotesOf(out)['ran']), 'b1a1', dump)
  })
})

describe('a misused block fails closed', () => {
  const PROBE = "await kovo.probe(() => step('p'))"
  const cases = [
    {
      name: 'a computed control name that is no slot',
      script: `await kovo.control('com' + 'mitt', () => step('c'))\n${PROBE}`,
      says: /kovo\.control: "committ" is not a slot a control fills/,
    },
    ...['control', 'controls', 'parallel', 'anon', 'probe'].map(name => ({
      name: `the control name ${name}`,
      script: `await kovo.control(['${name}'].join(), () => step('c'))\n${PROBE}`,
      says: new RegExp(`kovo\\.control: "${name}" is not a slot`),
    })),
    {
      name: 'the plain control twice',
      script: `for (const c of ['c1', 'c2']) await kovo.control(() => step(c))\n${PROBE}`,
      says: /kovo\.control: the unnamed control already ran/,
    },
    {
      name: 'a control observe that is no function',
      script: `await kovo.control('baseline', () => step('c'), { observe: [step][1] ?? 1 })\n${PROBE}`,
      says: /kovo\.control: observe must be a function/,
    },
    {
      name: 'an unknown control option',
      script: `await kovo.control(() => step('c'), Object.fromEntries([['witness', 1]]))\n${PROBE}`,
      says: /kovo\.control: unknown option "witness" \(allowed: observe\)/,
    },
    {
      name: 'the plain control after the probe',
      script: `${PROBE}\nawait kovo.control(() => step('c'))`,
      says: /kovo\.control: ran after kovo\.probe/,
    },
    {
      name: 'setup after the probe, a named control between them',
      script: `${PROBE}\nawait kovo.control('recheck', () => step('c'))\nawait kovo.setup(() => step('s'))`,
      says: /kovo\.setup: ran after kovo\.probe/,
    },
    {
      name: 'a second probe behind a named control',
      script: `${PROBE}\nawait kovo.control('recheck', () => step('c'))\n${PROBE}`,
      says: /kovo\.probe: a script proves one probe/,
    },
    {
      name: 'a named control that was not awaited',
      script: `const c = kovo.control('baseline', () => step('c'))\ntry { ${PROBE} } finally { await c }`,
      says: /kovo\.probe: kovo\.control is still running: await it/,
    },
    ...['before', 'after'].map(side => ({
      name: `observe beside ${side}`,
      script: `await kovo.probe(() => step('p'), { observe: () => step('o'), ${side}: () => step('x') })`,
      says: /observe and before \/ after both mark the owner readbacks/,
    })),
  ]
  for (const { name, script, says } of cases)
    it(name, async t => {
      const { out, dump } = await prove(t, `${USERS}\n${script}`)
      assert.deepEqual([out.confirmed, out.reasonCode], [false, 'sandbox_api_misuse'], dump)
      assert.match(out.hint ?? '', says)
    })

  // Each live twin races the item its own setup created, so the race itself is admitted.
  const SETUP = `await kovo.setup(async () =>
    (await a.fetch('/fixture-a/items', { method: 'POST', json: { name: 'n' } })).json())`
  const RACE = `const read = made => () => a.fetch('/fixture-a/items/' + made.id)
    await kovo.probe(made => kovo.sync([read(made), read(made)]))`
  const RECHECK = "await kovo.control('recheck', () => step('c'))"
  for (const [side, script] of [
    ['before', `${SETUP}\n${RECHECK}\n${RACE}`],
    ['after', `${SETUP}\n${RACE}\n${RECHECK}`],
  ] as const)
    it(`a named control ${side} a kovo.sync probe`, async t => {
      const { out, hits, dump } = await prove(t, `${USERS}\n${script}`, {
        oracle: 'economic_conservation',
      })
      assert.deepEqual([out.confirmed, out.reasonCode], [false, 'sandbox_api_misuse'], dump)
      assert.match(out.hint ?? '', /omit `kovo\.control`/)
      const raced = hits.some(h => h.includes(' GET /fixture-a/items/'))
      assert.equal(raced, side === 'after', dump)
    })
})

describe('the type preflight', () => {
  const READ = "() => kovo.users.anon.fetch('/x')"
  const check = (script: string) =>
    checkProofTypeScript(script, 'body', UNBOUND_PERSONAS, proveTypeSurface())
  const refusalOf = (script: string): string => {
    const found = check(script)
    assert.equal(found.ok, false, script)
    const [first] = found.hardErrors
    assert.equal(first?.kind, 'sdk_misuse', script)
    return first.message
  }

  for (const name of ['committ', 'not_a_slot', 'control', 'controls', 'probe'])
    for (const opts of ['', `, { observe: ${READ} }`])
      it(`refuses kovo.control('${name}', fn${opts && ', opts'}) and lists the slots`, () => {
        const text = refusalOf(`await kovo.control('${name}', ${READ}${opts})`)
        assert.ok(text.includes(`got "${name}"; values: `), text)
        const values = text.slice(text.indexOf('values: '))
        for (const slot of ['commit', 'recheck', 'baseline', 'afterRead'])
          assert.ok(values.includes(`"${slot}"`), slot)
        assert.equal(values.includes('"probe"'), false)
      })

  it('a slot name without its function names the signature, not the slot list', () => {
    const text = refusalOf("await kovo.control('commit')")
    assert.match(text, /"commit" is taken here, .*\(name, fn, opts\?\)/)
  })

  it('accepts every declared form with no diagnostic', () => {
    const script = `await kovo.control('commit', ${READ})
      await kovo.setup(() => 1)
      await kovo.setup(() => 2)
      await kovo.control(${READ}, { observe: ${READ} })
      await kovo.control('baseline', ${READ}, { observe: ${READ} })
      await kovo.probe(${READ}, { before: ${READ}, after: ${READ}, raw429: true })
      await kovo.control('recheck', ${READ})`
    assert.deepEqual(check(script), { ok: true, hardErrors: [], warnings: [] })
  })

  it('refuses an unknown option of a named control and of the probe', () => {
    assert.match(
      refusalOf(`await kovo.control('commit', ${READ}, { observ: ${READ} })`),
      /keys: observe\)/,
    )
    const probe = refusalOf(`await kovo.probe(${READ}, { befor: ${READ} })`)
    assert.match(probe, /keys: observe, before, after, witness, params, raw429/)
  })
})
