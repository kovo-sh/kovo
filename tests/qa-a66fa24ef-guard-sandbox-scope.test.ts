/**
 * Guard-body provenance through non-chain initializers, realm callback results crossing into host promise resolution,
 * and round attribution of floating script rejections: each fails closed.
 *
 * - A local bound from request data through `??` / `||` / `&&` / `?:` / a template keeps its principal / input provenance,
 *   so a guard returning a comparison on it is never certified `vacuous`.
 * - A script callback whose result carries a live `then` (getter, Proxy, thenable) never has that `then` read by host
 *   promise resolution, outside the round watchdog: the callback fails closed instead.
 * - A floating rejection on a script-built (Proxy) prototype chain fails its own round only, never a concurrent one.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { type Context, Script } from 'node:vm'
import { classifyGuardBody } from '../src/server/discovery/audit/guard-body-liveness.ts'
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
import { WIRED_PRINCIPALS } from './helpers/guard-principal-wiring.ts'

const REQUEST = 'const req = context.switchToHttp().getRequest()\n'
const verdictOf = (body: string): string => {
  const ev = classifyGuardBody(REQUEST + body, WIRED_PRINCIPALS)
  return `${ev.verdict}${ev.admin ? '+admin' : ''}`
}

describe('guard body: non-chain initializers keep principal / input provenance', () => {
  it('a principal read through `?.` / `??` stays principal: its comparison is an enforced identity check', () => {
    assert.equal(
      verdictOf("const role = req.user?.role ?? 'guest'\nreturn role === 'admin'"),
      'proven_enforced+admin',
    )
    assert.equal(
      verdictOf(
        "const role = req.user?.role ?? 'guest'\nif (role !== 'admin') throw new ForbiddenException()\nreturn true",
      ),
      'proven_enforced+admin',
    )
    assert.equal(
      verdictOf("const u = req.user ?? {}\nreturn u.role === 'admin'"),
      'proven_enforced+admin',
    )
  })

  it('request data bound through `??` / `||` / `&&` / `?:` / a template is an input: never vacuous', () => {
    const shapes = [
      "const r = req.headers ?? {}\nreturn r.x === 'admin'",
      "const r = req.headers['x-role'] || 'guest'\nreturn r === 'admin'",
      "const r = req.query.a && req.query.b\nreturn r === 'admin'",
      "const r = req.query.a ? req.query.a : req.body.b\nreturn r === 'admin'",
      "const r = `${req.headers.x}`\nreturn r === 'admin'",
      "const r = req.headers.x === 'admin'\nreturn r",
      "const { x } = req.headers ?? {}\nreturn x === 'admin'",
    ]
    for (const body of shapes) assert.equal(verdictOf(body), 'unknown', body)
  })

  it('a pure request read binding a local no provenance (array destructuring) is never vacuous', () => {
    assert.equal(verdictOf("const [r] = req.query.roles\nreturn r === 'admin'"), 'unknown')
  })

  it('bodies that read no request data stay vacuous', () => {
    assert.equal(verdictOf('return true'), 'vacuous')
    assert.equal(verdictOf('const flag = this.enabled ?? true\nreturn flag'), 'vacuous')
    assert.equal(verdictOf('const id = req.params.id\nreturn true'), 'vacuous')
  })
})

function realmValue(realm: Context, source: string): unknown {
  return new Script(source, { filename: 'qa-realm-fixture.js' }).runInContext(realm)
}

/** A round's realm + scope, opened the way a prove round opens it (its host code continues in the round's context). */
function openRound(): { readonly realm: Context; readonly scope: VmRejectionScope } {
  const { realm } = openProveRealm(new ProveRoundClock())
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
