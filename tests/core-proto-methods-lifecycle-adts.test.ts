/**
 * Shared core leaves + lifecycle enforcement ADT:
 *   1. `RESERVED_PROTO_KEYS` is the one prototype-pollution key table, and the redaction object factory honors it;
 *   2. `isCrudMutationMethod` / `isStrictSafeMethod` normalize case, fail closed on empty / extension methods, and
 *      never treat `QUERY` as strict-safe;
 *   3. `TransitionEnforcement` enforce vs warn branches (throw vs required telemetry sink), plus env resolution.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import {
  CRUD_MUTATION_METHODS,
  isCrudMutationMethod,
  isStrictSafeMethod,
} from '../src/server/core/http/crud-methods.ts'
import { RESERVED_PROTO_KEYS } from '../src/server/core/js/proto-keys.ts'
import {
  enforceLifecycleTransition,
  IllegalLifecycleTransitionError,
  type LifecycleTransitionWarning,
  resolveTransitionEnforcement,
  validateLifecycleTransition,
} from '../src/server/core/ports/lifecycle.ts'
import { createSafeRedactedObject } from '../src/server/core/redact/redact-heuristic.ts'

describe('RESERVED_PROTO_KEYS', () => {
  it('is exactly the three prototype-pollution keys', () => {
    assert.deepEqual([...RESERVED_PROTO_KEYS].sort(), ['__proto__', 'constructor', 'prototype'])
  })

  it('drives the null-prototype redaction object for every reserved key', () => {
    for (const key of RESERVED_PROTO_KEYS) {
      const source: Record<string, unknown> = Object.create(null)
      source[key] = 1
      assert.equal(Object.getPrototypeOf(createSafeRedactedObject(source)), null, key)
    }
    assert.equal(Object.getPrototypeOf(createSafeRedactedObject({ ok: 1 })), Object.prototype)
  })
})

describe('crud-methods leaf', () => {
  it('matches CRUD writes case-insensitively and fails closed on empty / extension methods', () => {
    assert.deepEqual([...CRUD_MUTATION_METHODS], ['POST', 'PUT', 'PATCH', 'DELETE'])
    assert.equal(isCrudMutationMethod('post'), true)
    assert.equal(isCrudMutationMethod(' Delete '), true)
    assert.equal(isCrudMutationMethod(''), false)
    assert.equal(isCrudMutationMethod('GET'), false)
    assert.equal(isCrudMutationMethod('PROPFIND'), false)
    assert.equal(isCrudMutationMethod(undefined), false)
  })

  it('strict-safe is GET / HEAD / OPTIONS only (never QUERY or TRACE)', () => {
    assert.equal(isStrictSafeMethod('get'), true)
    assert.equal(isStrictSafeMethod('HEAD'), true)
    assert.equal(isStrictSafeMethod('OPTIONS'), true)
    assert.equal(isStrictSafeMethod('QUERY'), false)
    assert.equal(isStrictSafeMethod('TRACE'), false)
    assert.equal(isStrictSafeMethod('POST'), false)
    assert.equal(isStrictSafeMethod(''), false)
  })
})

describe('TransitionEnforcement', () => {
  const scope = { context: 'test', runId: 'run-1', entityId: 'step-1' } as const

  it('enforce mode throws on an illegal transition and passes legal / same-state ones', () => {
    assert.throws(
      () => enforceLifecycleTransition('lease', 'revoked', 'active', scope, { mode: 'enforce' }),
      IllegalLifecycleTransitionError,
    )
    assert.deepEqual(
      enforceLifecycleTransition('lease', 'active', 'revoked', scope, { mode: 'enforce' }),
      {
        allowed: true,
        sameState: false,
      },
    )
    assert.deepEqual(
      enforceLifecycleTransition('lease', 'revoked', 'revoked', scope, { mode: 'enforce' }),
      {
        allowed: true,
        sameState: true,
      },
    )
  })

  it('treats a status named after an Object.prototype member as an unknown state', () => {
    for (const from of ['constructor', '__proto__', 'toString'])
      assert.throws(
        () => enforceLifecycleTransition('run', from, 'running', scope, { mode: 'enforce' }),
        IllegalLifecycleTransitionError,
        from,
      )
  })

  it('warn mode reports the full structured warning to its sink and returns it', () => {
    const seen: LifecycleTransitionWarning[] = []
    const result = enforceLifecycleTransition('lease', 'revoked', 'active', scope, {
      mode: 'warn',
      onWarning: w => seen.push(w),
    })
    assert.equal(seen.length, 1)
    assert.equal(result.allowed, false)
    assert.ok(!result.allowed)
    assert.equal(result.warning, seen[0])
    const { at, ...rest } = seen[0]!
    assert.equal(typeof at, 'number')
    assert.deepEqual(rest, {
      entity: 'lease',
      from: 'revoked',
      to: 'active',
      context: 'test',
      runId: 'run-1',
      entityId: 'step-1',
    })
  })

  it('resolves enforce only from KOVO_LIFECYCLE_ENFORCE=1, otherwise warn with the given sink', () => {
    const sink = (_w: LifecycleTransitionWarning): void => {}
    assert.deepEqual(resolveTransitionEnforcement({ KOVO_LIFECYCLE_ENFORCE: '1' }, sink), {
      mode: 'enforce',
    })
    assert.deepEqual(resolveTransitionEnforcement({}, sink), { mode: 'warn', onWarning: sink })
    assert.deepEqual(resolveTransitionEnforcement({ KOVO_LIFECYCLE_ENFORCE: '0' }, sink), {
      mode: 'warn',
      onWarning: sink,
    })
  })

  it('validateLifecycleTransition keeps the explicit null scope on the warning', () => {
    if (process.env.KOVO_LIFECYCLE_ENFORCE === '1') return
    const seen: LifecycleTransitionWarning[] = []
    validateLifecycleTransition('boardMember', 'retired', 'working', {
      context: 'test',
      runId: null,
      entityId: null,
      onWarning: w => seen.push(w),
    })
    assert.equal(seen.length, 1)
    assert.equal(seen[0]!.runId, null)
    assert.equal(seen[0]!.entityId, null)
  })
})
