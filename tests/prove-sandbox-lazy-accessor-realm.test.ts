/**
 * Realm purity of a lazy host accessor crossing the proof-script membrane (`kovo.users.disposableUser` shape): the
 * realm copy keeps the accessor lazy, but the getter a script can lift with `Object.getOwnPropertyDescriptor` must be
 * a sandbox-realm function, and anything it returns or throws must be a realm value. Every vector resolves
 * `.constructor.constructor` to the realm `Function` (string code generation disabled), never the host `Function`.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { createContext, Script } from 'node:vm'
import { INERT_PROVE_SCRIPT_GLOBALS } from './helpers/inert-prove-script-globals.ts'
import {
  buildProveSandboxGlobals,
  ProveSandboxApiMisuseError,
} from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import {
  PROVE_SANDBOX_CONTEXT_OPTIONS,
  ProveRoundClock,
} from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'

const ESCAPE_FLAG = '__kovoLazyAccessorEscape'
/** Falsifier body: succeeds only in a realm that allows string code generation (i.e. the host). */
const ESCAPE_BODY = `return (globalThis.${ESCAPE_FLAG} = typeof process)`

function realm() {
  // Each vector is judged on its own: a previous escape's flag never fails (or masks) the next one.
  delete (globalThis as Record<string, unknown>)[ESCAPE_FLAG]
  const reads = { lazy: 0, throwing: 0 }
  const users = Object.freeze({
    owner: Object.freeze({ id: 'alice' }),
    get lazy(): { readonly id: string; readonly nested: readonly number[] } {
      reads.lazy++
      return Object.freeze({ id: 'pool-1', nested: Object.freeze([1]) })
    },
    get throwing(): never {
      reads.throwing++
      throw new ProveSandboxApiMisuseError('kovo.users.throwing: always', 'kovo.users.owner')
    },
    get hostTypeError(): never {
      throw new TypeError('host intrinsic TypeError')
    },
  })
  const sandbox = buildProveSandboxGlobals(
    Object.freeze({ round: 1, users }),
    Object.freeze({ log: () => undefined }),
    new ProveRoundClock(liveHostRuntime),
    INERT_PROVE_SCRIPT_GLOBALS,
  )
  return { ctx: createContext(sandbox, PROVE_SANDBOX_CONTEXT_OPTIONS), reads }
}

const VECTORS: Record<string, string> = {
  'descriptor get.constructor': `Object.getOwnPropertyDescriptor(kovo.users, 'lazy').get.constructor('${ESCAPE_BODY}')()`,
  'descriptor get.constructor.constructor': `Object.getOwnPropertyDescriptor(kovo.users, 'lazy').get.constructor.constructor('${ESCAPE_BODY}')()`,
  'descriptor get prototype chain': `Object.getPrototypeOf(Object.getOwnPropertyDescriptor(kovo.users, 'lazy').get).constructor('${ESCAPE_BODY}')()`,
  'lifted getter call result': `Object.getOwnPropertyDescriptor(kovo.users, 'lazy').get.call({}).constructor.constructor('${ESCAPE_BODY}')()`,
  'getter value nested': `kovo.users.lazy.nested.constructor.constructor('${ESCAPE_BODY}')()`,
  'getter thrown host error': `(() => { try { kovo.users.throwing } catch (e) { return e.constructor.constructor('${ESCAPE_BODY}')() } })()`,
  'lifted getter thrown host error': `(() => { const g = Object.getOwnPropertyDescriptor(kovo.users, 'throwing').get
    try { g() } catch (e) { return Object.getPrototypeOf(e).constructor.constructor('${ESCAPE_BODY}')() } })()`,
  'getter thrown host intrinsic': `(() => { try { kovo.users.hostTypeError } catch (e) { return e.constructor.constructor('${ESCAPE_BODY}')() } })()`,
}

describe('lazy host accessor across the proof-script membrane', () => {
  for (const [name, src] of Object.entries(VECTORS)) {
    it(`blocks ${name} -> host Function`, () => {
      const { ctx } = realm()
      assert.throws(
        () => new Script(src).runInContext(ctx),
        (err: unknown) => /Code generation from strings disallowed/.test(String(err)),
        name,
      )
      assert.equal((globalThis as Record<string, unknown>)[ESCAPE_FLAG], undefined)
    })
  }

  it('the lifted getter is a realm function and the accessor stays lazy, read once', () => {
    const { ctx, reads } = realm()
    const out = new Script(
      `const d = Object.getOwnPropertyDescriptor(kovo.users, 'lazy')
      const before = Object.keys(kovo.users).join(',')
      JSON.stringify({ realmFn: d.get instanceof Function, before, ids: [kovo.users.lazy.id, kovo.users.lazy.id],
        same: kovo.users.lazy === d.get() })`,
    ).runInContext(ctx) as string
    assert.deepEqual(JSON.parse(out), {
      realmFn: true,
      before: 'owner,lazy,throwing,hostTypeError',
      ids: ['pool-1', 'pool-1'],
      same: true,
    })
    assert.equal(reads.lazy, 1, 'the host accessor runs once, on the first script read')
    assert.equal(reads.throwing, 0, 'an unread accessor never runs')
  })

  it('a host error thrown by the accessor crosses as a realm mirror the host still classifies', () => {
    const { ctx } = realm()
    let caught: unknown
    try {
      new Script(`kovo.users.throwing`).runInContext(ctx)
    } catch (err) {
      caught = err
    }
    assert.ok(
      caught instanceof ProveSandboxApiMisuseError,
      'host classification sees through the mirror',
    )
    assert.notEqual(
      Object.getPrototypeOf(caught),
      ProveSandboxApiMisuseError.prototype,
      'a realm mirror',
    )
  })
})
