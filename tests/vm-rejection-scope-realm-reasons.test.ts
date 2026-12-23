import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { type Context, Script } from 'node:vm'
import {
  openProveRealm,
  ProveRoundClock,
  type RoundClockExpiry,
  settleFromRealm,
} from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import { isProveTimeoutError } from '../src/server/verify/coding-prove/prove-round-lifecycle.ts'
import {
  describeRejection,
  openVmRejectionScope,
  realmCallValue,
  type VmRejectionScope,
} from '../src/server/verify/coding-prove/vm-rejection-scope.ts'

// A capability's settlement value may be script-controlled (a `kovo.diff` arm callback's throw comes back through
// `VmRejectionScope.call`): settling the realm promise must never run script code on the host stack outside a bounded
// drain, and a script fault there must never become an unattributable host rejection that leaves the scope undrainable.
// Rejection reasons are classified only inside the watchdog or by script-free reads: the floating-reason description,
// the realm attribution walk and the timeout classifier never run a getter, a Proxy trap or a `toString` on the host.

const HANG_GUARD_MS = 2_000

function realmValue(realm: Context, source: string): unknown {
  return new Script(source, { filename: 'realm-fixture.js' }).runInContext(realm)
}

/** Script awaits one capability call settled with `settlement`; the outcome lands on `globalThis.out`. */
function callOnce(realm: Context, scope: VmRejectionScope, settlement: () => Promise<unknown>) {
  realm['call'] = () => scope.run(settlement)
  new Script('globalThis.out = call().then(v => ["ok", v], e => ["err", e])', {
    filename: 'scope-caller.js',
  }).runInContext(realm)
}

/** The script's `[kind, value]` outcome (a realm promise: the host awaits it through the realm's own drain). */
function scriptOutcome(realm: Context): Promise<[string, unknown]> {
  return settleFromRealm(realm, realm['out'] as Promise<[string, unknown]>)
}

/** Identity only: deep equality would itself walk the exotic reason's prototype (its traps). */
function assertRejectedWith([kind, value]: [string, unknown], reason: unknown): void {
  assert.equal(kind, 'err')
  assert.ok(value === reason, 'the capability did not reject with its own reason')
}

async function drainWithinGuard(scope: VmRejectionScope): Promise<void> {
  let timer: ReturnType<typeof setTimeout> | undefined
  const guard = new Promise<'hung'>(resolve => {
    timer = setTimeout(() => resolve('hung'), HANG_GUARD_MS)
  })
  const drained = await Promise.race([scope.drain().then(() => 'drained' as const), guard])
  clearTimeout(timer)
  assert.equal(drained, 'drained', 'scope.drain() never resolved: the capability never settled')
}

async function withHostRejectionWatch(body: () => Promise<void>): Promise<unknown[]> {
  const leaked: unknown[] = []
  const onLeak = (reason: unknown): void => {
    leaked.push(reason)
  }
  process.on('unhandledRejection', onLeak)
  try {
    await body()
  } finally {
    process.off('unhandledRejection', onLeak)
  }
  return leaked
}

describe('vm rejection scope: script-controlled settlement values stay inside the realm drain', () => {
  it('a realm Proxy rejection reason reaches the script untouched (no trap runs, no host rejection)', async () => {
    const { realm } = openProveRealm(new ProveRoundClock(liveHostRuntime))
    const scope = openVmRejectionScope(realm)
    realm['traps'] = 0
    const proxy = realmValue(
      realm,
      'new Proxy({}, { getPrototypeOf() { globalThis.traps++; throw new Error("trap fault") } })',
    )
    const leaked = await withHostRejectionWatch(async () => {
      callOnce(realm, scope, () => Promise.reject(proxy))
      await drainWithinGuard(scope)
    })
    scope.close()
    assert.deepEqual(leaked, [], 'a host rejection escaped the scope')
    assert.equal(realm['traps'], 0, 'a proxy trap ran while settling the capability')
    assertRejectedWith(await scriptOutcome(realm), proxy)
    assert.equal(scope.unhandled(), undefined)
  })

  it('a script fault while reading a realm error stays an attributable script rejection', async () => {
    const { realm } = openProveRealm(new ProveRoundClock(liveHostRuntime))
    const scope = openVmRejectionScope(realm)
    const exotic = realmValue(
      realm,
      `const e = new Error('realm error')
       Object.setPrototypeOf(e, new Proxy({}, { getPrototypeOf() { throw new Error('trap fault') } }))
       e`,
    )
    const leaked = await withHostRejectionWatch(async () => {
      callOnce(realm, scope, () => Promise.reject(exotic))
      await drainWithinGuard(scope)
    })
    scope.close()
    assert.deepEqual(leaked, [], 'a host rejection escaped the scope')
    assertRejectedWith(await scriptOutcome(realm), exotic)
    const floating = scope.unhandled()?.reason as { message?: unknown } | undefined
    assert.equal(floating?.message, 'trap fault', 'the fault is reported as a script rejection')
  })

  it('a fulfilment value whose then-getter spins is cut by the realm watchdog, not run on the host', async () => {
    // The getter answers its first read (the op's own adoption) and spins on the next: the realm-side settlement.
    const clock = new ProveRoundClock(liveHostRuntime)
    const expiries: RoundClockExpiry[] = []
    const { realm } = openProveRealm(clock)
    const scope = openVmRejectionScope(realm)
    const spinner = realmValue(
      realm,
      `let reads = 0
       ;({ get then() {
         if (reads++ === 0) return undefined
         const t0 = Date.now()
         while (Date.now() - t0 < ${HANG_GUARD_MS}) {}
         return undefined
       } })`,
    )
    clock.arm(100, cause => expiries.push(cause))
    callOnce(realm, scope, () => Promise.resolve(spinner))
    await drainWithinGuard(scope)
    scope.close()
    await new Promise(resolve => setImmediate(resolve))
    clock.end()
    assert.deepEqual(expiries, ['realm_microtasks'], 'the getter ran outside the realm drain')
  })

  it('a host failure still names the calling script line', async () => {
    const { realm } = openProveRealm(new ProveRoundClock(liveHostRuntime))
    const scope = openVmRejectionScope(realm)
    callOnce(realm, scope, () => Promise.reject(new Error('host capability failed')))
    await drainWithinGuard(scope)
    scope.close()
    const [kind, reason] = await scriptOutcome(realm)
    assert.equal(kind, 'err')
    assert.ok(/scope-caller\.js:1:/.test((reason as Error).stack ?? ''), 'call site frames missing')
  })
})

/** A realm whose `globalThis.hits` counts every script hook the host might run (getter, trap, `toString`). */
function countingRealm(): { readonly realm: Context; readonly scope: VmRejectionScope } {
  const { realm } = openProveRealm(new ProveRoundClock(liveHostRuntime))
  realm['hits'] = 0
  return { realm, scope: openVmRejectionScope(realm) }
}

describe('vm rejection scope: rejection reasons are classified without running script code on the host', () => {
  it('describeRejection reads only data descriptors (getter / Proxy trap / toString never run)', () => {
    const { realm, scope } = countingRealm()
    const reasons = realmValue(
      realm,
      `[
        { get message() { globalThis.hits++; return 'getter' } },
        new Proxy(new Error('proxied'), { get() { globalThis.hits++ }, getPrototypeOf() { globalThis.hits++ } }),
        { toString() { globalThis.hits++; return 'coerced' } },
        Object.setPrototypeOf({}, new Proxy({}, { getOwnPropertyDescriptor() { globalThis.hits++ } })),
        new TypeError('plain realm error'),
      ]`,
    ) as unknown[]
    const described = Array.from(reasons, r => describeRejection(r))
    scope.close()
    assert.equal(realm['hits'], 0, 'a script hook ran while describing a rejection on the host')
    assert.deepEqual(described, [
      'a non-Error rejection reason',
      'a Proxy rejection reason',
      'a non-Error rejection reason',
      'a non-Error rejection reason',
      'plain realm error',
    ])
    assert.equal(describeRejection(42), '42')
  })

  it('a floating rejection on a Proxy-prototyped realm promise is contained without running the trap', async () => {
    const { realm, scope } = countingRealm()
    const leaked = await withHostRejectionWatch(async () => {
      new Script(
        `const p = Promise.reject(new Error('floating'))
         Object.setPrototypeOf(p, new Proxy(Promise.prototype, { getPrototypeOf() { globalThis.hits++; return null } }))`,
        { filename: 'proxy-promise.js' },
      ).runInContext(realm)
      await drainWithinGuard(scope)
    })
    const floating = scope.unhandled()
    scope.close()
    assert.deepEqual(leaked, [], 'the rejection escaped the round (unattributable host rejection)')
    assert.equal(
      realm['hits'],
      0,
      'the attribution walk ran a Proxy trap on the host rejection queue',
    )
    assert.equal(
      describeRejection(floating?.reason),
      'floating',
      'the round lost its floating rejection',
    )
  })

  it('isProveTimeoutError never runs a code getter or a prototype trap; a DATA code still classifies', () => {
    const { realm, scope } = countingRealm()
    const [getterCode, proxied, chained, typed] = realmValue(
      realm,
      `[
        { get code() { globalThis.hits++; return 'ERR_SCRIPT_EXECUTION_TIMEOUT' } },
        new Proxy({}, { get() { globalThis.hits++ }, getPrototypeOf() { globalThis.hits++; return null } }),
        Object.setPrototypeOf({ code: 'x' }, new Proxy({}, { getPrototypeOf() { globalThis.hits++; return null } })),
        Object.assign(new Error('vm timeout'), { code: 'ERR_SCRIPT_EXECUTION_TIMEOUT' }),
      ]`,
    ) as unknown[]
    const verdicts = [getterCode, proxied, chained, typed].map(isProveTimeoutError)
    scope.close()
    assert.equal(realm['hits'], 0, 'a script hook ran while classifying a round rejection')
    assert.deepEqual(verdicts, [false, false, false, true])
  })

  it("scope.call carries a failed callback's own reason; realmCallValue re-raises it by identity", async () => {
    const { realm, scope } = countingRealm()
    const [thrower, returner] = realmValue(
      realm,
      `globalThis.reason = new Proxy(new RangeError('own reason'), { getPrototypeOf() { globalThis.hits++; return null } })
       ;[() => { throw globalThis.reason }, async v => v + 1]`,
    ) as [(...a: unknown[]) => unknown, (...a: unknown[]) => unknown]
    const failed = await scope.call(thrower, [])
    const ok = await scope.call(returner, [41])
    scope.close()
    assert.equal(failed.ok, false)
    const raised = (() => {
      try {
        realmCallValue(failed)
        return undefined
      } catch (err) {
        return err
      }
    })()
    assert.ok(!failed.ok && failed.name === 'RangeError' && failed.message === 'own reason')
    assert.ok(raised === realm['reason'], 'realmCallValue re-raised a different value')
    assert.equal(realmCallValue(ok), 42)
    assert.equal(realm['hits'], 0, 'the host read the opaque reason (a Proxy trap ran)')
  })
})
