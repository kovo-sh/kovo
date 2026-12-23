/**
 * Realm callback results crossing into host promise resolution, and round attribution of floating script rejections:
 * each fails closed.
 *
 * - A script callback whose result carries a live `then` (getter, Proxy, thenable) never has that `then` read by host
 *   promise resolution, outside the round watchdog: the callback fails closed instead.
 * - A floating rejection on a script-built (Proxy) prototype chain fails its own round only, never a concurrent one.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { type Context, Script } from 'node:vm'
import {
  openProveRealm,
  ProveRoundClock,
} from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import {
  describeRejection,
  openVmRejectionScope,
  realmCallValue,
  unboxRealmValue,
  type VmRejectionScope,
} from '../src/server/verify/coding-prove/vm-rejection-scope.ts'

function realmValue(realm: Context, source: string): unknown {
  return new Script(source, { filename: 'qa-realm-fixture.js' }).runInContext(realm)
}

/** A round's realm + scope, opened the way a prove round opens it (its host code continues in the round's context). */
function openRound(): { readonly realm: Context; readonly scope: VmRejectionScope } {
  const { realm } = openProveRealm(new ProveRoundClock(liveHostRuntime))
  realm['hits'] = 0
  return { realm, scope: openVmRejectionScope(realm) }
}

/** `callScript` of a prove round: the callback's result settles a HOST promise through `realmCallValue`. */
const callScript = (scope: VmRejectionScope, fn: unknown): Promise<unknown> =>
  scope.call(fn as (...a: unknown[]) => unknown, []).then(realmCallValue)

/** Host code awaiting the bridge result again (as `runExchangeScope` / `storePhase` do), then one macrotask turn. */
async function settleOnHost(p: Promise<unknown>): Promise<unknown> {
  const v = await Promise.resolve(p).then(x => x)
  await new Promise(resolve => setImmediate(resolve))
  return v
}

describe('realm callback results: host promise resolution never reads a live realm `then`', () => {
  it('a result with a `then` getter crosses boxed: the getter never runs on the host queue', async () => {
    const { realm, scope } = openRound()
    // The realm-side `await` reads `then` once inside the bounded drain; every later read would be on the host queue.
    const fn = realmValue(
      realm,
      '() => (globalThis.result = { get then() { globalThis.hits++; return undefined } })',
    )
    const crossed = await settleOnHost(callScript(scope, fn))
    scope.close()
    assert.equal(
      realm['hits'],
      1,
      'host promise resolution read the realm `then` getter outside the watchdog',
    )
    assert.ok(
      unboxRealmValue(crossed) === realm['result'],
      'unboxing did not hand back the realm value itself',
    )
  })

  it('a Proxy result crosses boxed: no trap runs on the host after the realm call settles', async () => {
    const { realm, scope } = openRound()
    realm['traps'] = 0
    const fn = realmValue(realm, '() => new Proxy({}, { get(t, k) { globalThis.traps++ } })')
    const settled = scope.call(fn as (...a: unknown[]) => unknown, [])
    await settled
    const realmReads = realm['traps'] as number
    await settleOnHost(settled.then(realmCallValue))
    scope.close()
    assert.equal(realm['traps'], realmReads, 'a Proxy trap ran on the host queue')
  })

  it('primitives cross as themselves; a boxed value goes back to a later callback unboxed', async () => {
    const { realm, scope } = openRound()
    const [make, read] = realmValue(realm, '[() => ({ a: 1 }), v => v.a + 1]') as unknown[]
    const boxed = await callScript(scope, make)
    const next = await scope
      .call(read as (...a: unknown[]) => unknown, [unboxRealmValue(boxed)])
      .then(realmCallValue)
    scope.close()
    assert.equal(next, 2)
    assert.equal(unboxRealmValue(7), 7)
  })
})

const PROXY_CHAIN_FLOAT = `const p = Promise.reject(new Error(ROUND))
  Object.setPrototypeOf(p, new Proxy(Promise.prototype, { getPrototypeOf() { globalThis.hits++; return null } }))`

/** One prove round: open, yield (as a round awaits its quiet window), run its script, drain its scope. */
async function runRound(script: string, yieldMs: number) {
  const round = openRound()
  await new Promise(resolve => setTimeout(resolve, yieldMs))
  realmValue(round.realm, script)
  await round.scope.drain()
  return round
}

describe('rejection scope: a floating rejection fails its own round only', () => {
  it("round A's Proxy-chain floating rejection never reaches concurrent round B", async () => {
    const leaked: unknown[] = []
    const onLeak = (reason: unknown): void => void leaked.push(reason)
    process.on('unhandledRejection', onLeak)
    try {
      // A opens first, B opens later and drains while A is still open (and vice versa for A's rejection).
      const [a, b] = await Promise.all([
        runRound(PROXY_CHAIN_FLOAT.replace('ROUND', "'round A'"), 15),
        runRound('void Promise.reject(new Error("handled")).catch(() => {})', 1),
      ])
      const [floatA, floatB] = [a.scope.unhandled(), b.scope.unhandled()]
      a.scope.close()
      b.scope.close()
      assert.deepEqual(
        leaked,
        [],
        'the rejection escaped every round (unattributable host rejection)',
      )
      assert.equal(
        describeRejection(floatA?.reason),
        'round A',
        'round A lost its own floating rejection',
      )
      assert.equal(floatB, undefined, "round A's rejection contaminated concurrent round B")
      assert.equal(a.realm['hits'], 0, 'the attribution walk ran a Proxy trap on the host')
    } finally {
      process.off('unhandledRejection', onLeak)
    }
  })

  it('two concurrent rounds that both float a Proxy-chain rejection each keep only their own', async () => {
    const [a, b] = await Promise.all([
      runRound(PROXY_CHAIN_FLOAT.replace('ROUND', "'round A'"), 5),
      runRound(PROXY_CHAIN_FLOAT.replace('ROUND', "'round B'"), 10),
    ])
    const [floatA, floatB] = [a.scope.unhandled(), b.scope.unhandled()]
    a.scope.close()
    b.scope.close()
    assert.equal(describeRejection(floatA?.reason), 'round A')
    assert.equal(describeRejection(floatB?.reason), 'round B')
  })
})
