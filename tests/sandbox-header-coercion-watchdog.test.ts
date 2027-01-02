import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { type Context, Script } from 'node:vm'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import {
  openProveRealm,
  ProveRoundClock,
} from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import {
  materializeRealmArgument,
  openVmRejectionScope,
  realmArgumentIdentity,
} from '../src/server/verify/coding-prove/vm-rejection-scope.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

// Async `kovo.*` capabilities run on the host queue, outside the round's V8 watchdog. A script function nested in a
// capability argument (an own `toString` / `valueOf` / `toJSON`, a callable property) must never leave the realm
// membrane raw: host coercion of the copy (`String(v)`, `JSON.stringify`) would run it unbounded there.

const SPIN = 'for (;;) {}'

function realmValue(realm: Context, source: string): unknown {
  return new Script(source, { filename: 'header-coercion-fixture.js' }).runInContext(realm)
}

function materialize(realm: Context, source: string): Record<string, unknown> {
  const identity = realmArgumentIdentity(v => v, new Set(), new WeakSet())
  return materializeRealmArgument(realmValue(realm, source), identity) as Record<string, unknown>
}

/** A host function (a realm function's prototype is the realm's own `Function.prototype`). */
const isHostFunction = (v: unknown): boolean =>
  typeof v === 'function' && Object.getPrototypeOf(v) === Function.prototype

describe('materializeRealmArgument never passes a raw realm function out of the membrane', () => {
  it('own toString / valueOf / toJSON become inert host stand-ins: host coercion throws, never spins', () => {
    const { realm } = openProveRealm(new ProveRoundClock(liveHostRuntime))
    const copy = materialize(
      realm,
      `({ a: { toString() { ${SPIN} } }, b: { valueOf() { ${SPIN} } }, c: { toJSON() { ${SPIN} } } })`,
    )
    const a = copy['a'] as { toString: unknown }
    const b = copy['b'] as { valueOf: unknown }
    const c = copy['c'] as { toJSON: unknown }
    // Checked before any coercion: a raw realm function here would spin the host below.
    for (const fn of [a.toString, b.valueOf, c.toJSON]) assert.ok(isHostFunction(fn))
    assert.throws(() => String(a), TypeError)
    assert.throws(() => Number(b), TypeError)
    assert.throws(() => JSON.stringify(c), TypeError)
  })

  it('a shared nested function maps to one stand-in; host methods and primitives cross as is', () => {
    const { realm } = openProveRealm(new ProveRoundClock(liveHostRuntime))
    const hostMethod = realmValue(realm, '() => 1') as object
    const identity = realmArgumentIdentity(v => v, new Set(), new WeakSet([hostMethod]))
    realm['hostMethod'] = hostMethod
    const copy = materializeRealmArgument(
      realmValue(
        realm,
        '{ const f = () => 2; ({ f, g: f, h: hostMethod, s: "x", n: 1, t: true }) }',
      ),
      identity,
    ) as Record<string, unknown>
    assert.ok(isHostFunction(copy['f']))
    assert.equal(copy['f'], copy['g'])
    assert.equal(copy['h'], hostMethod)
    assert.deepEqual([copy['s'], copy['n'], copy['t']], ['x', 1, true])
  })

  it('VmRejectionScope.call resolves a stand-in back to its script callback inside the realm', async () => {
    const { realm } = openProveRealm(new ProveRoundClock(liveHostRuntime))
    const scope = openVmRejectionScope(realm)
    const copy = materialize(realm, '({ read: n => n * 2 })')
    const outcome = await scope.call(copy['read'] as (...a: unknown[]) => unknown, [21])
    scope.close()
    assert.deepEqual(outcome, { ok: true, value: 42 })
  })
})

interface Sent {
  readonly headers: Record<string, string>
}

function hostWith(sent: Sent[]) {
  return createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'sandbox-header-coercion',
    targetOrigin: 'http://127.0.0.1:9',
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    send: async (_persona, req) => {
      sent.push({ headers: { ...req.headers } })
      return { status: 200, headers: { 'content-type': 'application/json' }, body: '{"ok":1}' }
    },
  })
}

describe('user.fetch header values: only host primitives are coerced', () => {
  const SPINNING_HEADERS = {
    toString: `await kovo.user('alice').fetch('/x', { headers: { 'x-a': { toString() { ${SPIN} } } } })`,
    valueOf: `await kovo.user('alice').fetch('/x', { headers: { 'x-a': { valueOf() { ${SPIN} } } } })`,
    toPrimitive: `await kovo.user('alice').fetch('/x', { headers: { 'x-a': { [Symbol.toPrimitive]() { ${SPIN} } } } })`,
    callable: `await kovo.user('alice').fetch('/x', { headers: { 'x-a': () => { ${SPIN} } } })`,
    jsonToJSON: `await kovo.user('alice').fetch('/x', { method: 'POST', json: { a: { toJSON() { ${SPIN} } } } })`,
  } as const

  for (const [name, script] of Object.entries(SPINNING_HEADERS)) {
    it(`a ${name} header / body value is refused inside the membrane, nothing is sent`, async () => {
      const sent: Sent[] = []
      const res = await hostWith(sent).runProofScript({
        oracle: 'tenancy_canary',
        timeoutMs: 1_000,
        script,
      })
      assert.equal(res.reasonCode, 'sandbox_api_misuse', `${name}: ${res.hint ?? ''}`)
      assert.equal(sent.length, 0)
    })
  }

  it('string / number / boolean header values still send exactly as before', async () => {
    const sent: Sent[] = []
    await hostWith(sent).runProofScript({
      oracle: 'tenancy_canary',
      timeoutMs: 5_000,
      script: `await kovo.user('alice').fetch('/x', { headers: { 'x-s': 'v', 'x-n': 7, 'x-b': false } })`,
    })
    assert.equal(sent.length, 1)
    const h = sent[0]!.headers
    assert.deepEqual([h['x-s'], h['x-n'], h['x-b']], ['v', '7', 'false'])
  })
})
