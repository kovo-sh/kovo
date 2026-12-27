/**
 * Rung-1 (<5s, `$0`, loopback only) pins for the registry-derived settlement slot vocabulary (WRU-W0 DX):
 *   - every role tag an `ORACLE_SPEC_REGISTRY` mode reads is a single slot (minus the control / array / host-control
 *     tags), plus the host-read `switchDenied`, and `kovo.control('<slot>', fn)` tags its exchange with exactly it;
 *   - a name outside the vocabulary, and a recorded response handed over instead of a phase, fail closed: a script can
 *     never move an exchange that already exists (a Mode 2 CDP observation included) into a slot;
 *   - `restrictionAnchor` / `restriction` are known settlement params (non-empty strings, fail closed).
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { ORACLE_SPEC_REGISTRY } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { CONFIGURE_PARAM_KINDS } from '../src/server/verify/coding-prove/prove-bind-param-kinds.ts'
import {
  ARRAY_SLOTS,
  CROSS_SITE_CDP_TAG,
  HOST_CONTROL_TAGS,
  isNamedControlSlot,
  modeRoles,
  SINGLE_SLOTS,
} from '../src/server/verify/coding-prove/prove-explicit-binding-keys.ts'
import {
  effectiveProveArgs,
  newRoundParamStore,
  normalizeRoundParams,
  writeRoundParams,
} from '../src/server/verify/coding-prove/prove-round-params.ts'
import { ProveSandboxApiMisuseError } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'member_a', tenant: 'org_a', role: 'member', token: 'sess-member-a-4b1d7e90c2' },
]

/** One `self_role_grant` round of `script` over a loopback app that answers every signed-in read. */
async function round(t: TestContext, script: string) {
  const origin = await startJsonFixture(t, PERSONAS, ({ actor }) =>
    actor === null ? [401, { error: 'unauthorized' }] : [200, { id: 'm1' }],
  )
  const { host } = loopbackProveHost(t, origin, PERSONAS)
  return host.runProofScript({ oracle: 'intra_tenant_rbac', mode: 'self_role_grant', script })
}
const READ = `const read = path => () => kovo.user('member_a').fetch('/fixture-a/' + path)`

describe('registry-derived single slots', () => {
  it('every registry role (minus control / array / host-control tags) and switchDenied is a single slot', () => {
    const multi = new Set([...ARRAY_SLOTS.keys(), ...ARRAY_SLOTS.values(), ...HOST_CONTROL_TAGS])
    const registry = ORACLE_SPEC_REGISTRY.flatMap(s => s.modes.flatMap(m => modeRoles(m)))
    assert.ok(registry.length > 0)
    for (const role of registry) assert.equal(SINGLE_SLOTS.has(role), !multi.has(role), role)
    for (const role of [
      'superiorControl',
      'twinProbe',
      'switchDenied',
      'attackerBaseline',
      'probe',
    ])
      assert.ok(SINGLE_SLOTS.has(role), role)
    for (const tag of multi) assert.equal(SINGLE_SLOTS.has(tag), false, tag)
    // A slot name never shadows a settlement param key.
    assert.deepEqual(
      [...SINGLE_SLOTS].filter(s => CONFIGURE_PARAM_KINDS.has(s)),
      [],
    )
  })

  it('a named control tags its own exchange with exactly its slot', async t => {
    const out = await round(
      t,
      `${READ}
      await read('plain')()
      await kovo.control('superiorControl', read('superior'))
      await kovo.control('switchDenied', read('switch'))
      await kovo.probe(read('probe'))`,
    )
    const tags = (out.trace ?? []).flatMap(line => {
      const [, tag, path] = /member_a \[([^\]]+)\] GET \/fixture-a\/(\w+)/.exec(line) ?? []
      return tag === undefined ? [] : [[path, tag]]
    })
    assert.deepEqual(
      tags.slice(0, 4),
      [
        ['plain', '-'],
        ['superior', 'superiorControl'],
        ['switch', 'switchDenied'],
        ['probe', 'probe'],
      ],
      JSON.stringify(out),
    )
  })

  it('a name no registry role has is refused, a computed one included', async t => {
    assert.equal(isNamedControlSlot('notARole'), false)
    const out = await round(t, `${READ}\nawait kovo.control(['notA', 'Role'].join(''), read('x'))`)
    assert.equal(out.reasonCode, 'sandbox_api_misuse', JSON.stringify(out))
    assert.match(out.hint ?? '', /"notARole" is not a slot a control fills/)
  })
})

describe('restriction citation params', () => {
  it('restrictionAnchor / restriction overlay the settlement args; an empty one is refused', () => {
    assert.equal(CONFIGURE_PARAM_KINDS.get('restrictionAnchor'), 'string')
    assert.equal(CONFIGURE_PARAM_KINDS.get('restriction'), 'string')
    const params = (raw: unknown) => normalizeRoundParams(raw, 'params', 'usage')
    const store = newRoundParamStore()
    const cited = {
      restrictionAnchor: 'src/fixture-a/member.ts:42',
      restriction: 'role is read-only',
    }
    writeRoundParams(store, params(cited), 'params', 'usage')
    const args = effectiveProveArgs(store)
    assert.equal(args['restrictionAnchor'], 'src/fixture-a/member.ts:42')
    assert.equal(args['restriction'], 'role is read-only')
    assert.throws(
      () => params({ restriction: '' }),
      (e: unknown) =>
        e instanceof ProveSandboxApiMisuseError &&
        /restriction: expected a non-empty string/.test(e.message),
    )
  })
})

describe('an exchange that already exists never enters a slot', () => {
  it('the Mode 2 CDP tag is no slot, and every phase refuses a recorded response', async t => {
    assert.equal(SINGLE_SLOTS.has(CROSS_SITE_CDP_TAG), false)
    assert.equal(isNamedControlSlot(CROSS_SITE_CDP_TAG), false)
    for (const phase of ["control('baseline', [res][0])", 'control([res][0])', 'probe([res][0])']) {
      const out = await round(t, `${READ}\nconst res = await read('x')()\nawait kovo.${phase}`)
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'sandbox_api_misuse', `${phase}: ${JSON.stringify(out)}`)
      assert.match(out.hint ?? '', /expected a function|No overload matches|not assignable/, phase)
    }
  })
})
