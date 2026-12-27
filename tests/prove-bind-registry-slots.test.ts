/**
 * Rung-1 (<5s, `$0`, no network) pins for the registry-derived `kovo.bind` vocabulary (WRU-W0 DX):
 *   - every role tag an `ORACLE_SPEC_REGISTRY` mode reads is a single `kovo.bind` slot (minus the control / array /
 *     host-control tags), plus the host-read `switchDenied`, so `kovo.bind({ superiorControl })` tags exactly what
 *     `role: 'superiorControl'` tags and a registry role can never be an "unknown key";
 *   - a bound registry slot is exclusive (a second slot on the same exchange fails closed) and moves off any earlier
 *     holder;
 *   - `restrictionAnchor` / `restriction` are known top-level `kovo.bind` params (non-empty strings, fail closed).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { ORACLE_SPEC_REGISTRY } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { CONFIGURE_PARAM_KINDS } from '../src/server/verify/coding-prove/prove-bind-param-kinds.ts'
import {
  ARRAY_SLOTS,
  CROSS_SITE_CDP_TAG,
  HOST_CONTROL_TAGS,
  modeRoles,
  SINGLE_SLOTS,
} from '../src/server/verify/coding-prove/prove-explicit-binding-keys.ts'
import {
  applyProveBindCall,
  newProveRoundBindings,
} from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import { effectiveProveArgs } from '../src/server/verify/coding-prove/prove-round-params.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { ProveSandboxApiMisuseError } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'

const recorded = (exchangeId: string, seq: number, roleTag?: string): RecordedProveExchange => ({
  exchangeId,
  seq,
  origin: 'http://127.0.0.1:1',
  method: 'POST',
  path: '/fixture-a/members/1/role',
  pathAndQuery: '/fixture-a/members/1/role',
  query: {},
  rawRequestUrl: '/fixture-a/members/1/role',
  rawRequestHeaders: {},
  rawRequestBody: undefined,
  requestHeaders: {},
  requestBody: undefined,
  requestJson: undefined,
  status: 403,
  responseHeaders: {},
  responseBody: '',
  responseJson: undefined,
  actorPersona: 'member_a',
  actorTenant: 'org_a',
  actorRole: null,
  credentialFingerprint: 'fp-member-a',
  usedHandles: [],
  ...(roleTag === undefined ? {} : { roleTag }),
})

const misuse = (fn: () => void, message: RegExp): void =>
  assert.throws(
    fn,
    (e: unknown) => e instanceof ProveSandboxApiMisuseError && message.test(e.message),
  )

describe('registry-derived kovo.bind single slots', () => {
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
    // A slot name never shadows a settlement param key (both are top-level `kovo.bind` keys).
    assert.deepEqual(
      [...SINGLE_SLOTS].filter(s => CONFIGURE_PARAM_KINDS.has(s)),
      [],
    )
  })

  it('binds self_role_grant slots by key, moves a slot off its earlier holder, and keeps slots exclusive', () => {
    const exchanges = [recorded('g', 1, 'superiorControl'), recorded('sw', 2), recorded('g2', 3)]
    const bindings = newProveRoundBindings()
    applyProveBindCall(bindings, exchanges, { superiorControl: 'g2', switchDenied: 'sw' })
    assert.equal(bindings.explicit, true)
    assert.deepEqual(
      exchanges.map(e => [e.exchangeId, e.roleTag]),
      [
        ['g', undefined],
        ['sw', 'switchDenied'],
        ['g2', 'superiorControl'],
      ],
    )
    misuse(
      () => applyProveBindCall(bindings, exchanges, { twinProbe: 'sw' }),
      /sw already holds slot "switchDenied"/,
    )
    misuse(
      () => applyProveBindCall(bindings, exchanges, { notARole: 'g' }),
      /unknown key\(s\): notARole/,
    )
  })
})

describe('kovo.bind restriction citation params', () => {
  it('restrictionAnchor / restriction are top-level params that overlay the settlement args', () => {
    assert.equal(CONFIGURE_PARAM_KINDS.get('restrictionAnchor'), 'string')
    assert.equal(CONFIGURE_PARAM_KINDS.get('restriction'), 'string')
    const bindings = newProveRoundBindings()
    applyProveBindCall(bindings, [], {
      restrictionAnchor: 'src/fixture-a/member.ts:42',
      restriction: 'role is read-only',
    })
    const args = effectiveProveArgs(bindings)
    assert.equal(args['restrictionAnchor'], 'src/fixture-a/member.ts:42')
    assert.equal(args['restriction'], 'role is read-only')
    misuse(
      () => applyProveBindCall(newProveRoundBindings(), [], { restriction: '' }),
      /restriction: expected a non-empty string/,
    )
  })
})

describe('kovo.bind never takes a Mode 2 CDP-enrolled exchange', () => {
  it('refuses a crossSiteCdp exchange for a single slot and for the controls array (fail closed, untouched)', () => {
    const cdp = recorded('x2', 2, CROSS_SITE_CDP_TAG)
    const exchanges = [recorded('x1', 1), cdp]
    const bindings = newProveRoundBindings()
    misuse(
      () => applyProveBindCall(bindings, exchanges, { probe: 'x2' }),
      /kovo\.crossSite page request/,
    )
    misuse(
      () => applyProveBindCall(bindings, exchanges, { controls: ['x2'] }),
      /no broker-attested principal/,
    )
    assert.equal(exchanges[1], cdp)
    assert.equal(bindings.explicit, false)
  })
})
