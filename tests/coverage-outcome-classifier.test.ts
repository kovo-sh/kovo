import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  classifyProveOutcome,
  coverageObligationKey,
  type ProveOutcomeEvidence,
} from '../src/server/core/coverage/prove-outcome-classifier.ts'
import type {
  CoverageObligationSignature,
  ProofScriptOutcome,
  RuntimeProveResult,
} from '../src/server/core/ports/kovo-scan-runtime.ts'

const rejected = (
  reasonCode: string,
  extra: Partial<ProveOutcomeEvidence> = {},
): ProveOutcomeEvidence => ({
  confirmed: false,
  reasonCode,
  ...extra,
})

describe('classifyProveOutcome — the five settled classes', () => {
  test('confirmed requires a host-minted receipt id', () => {
    const result: RuntimeProveResult = {
      confirmed: true,
      oracle: 'o',
      reasonCode: 'ok',
      receiptId: 'run:a+b',
    }
    assert.equal(classifyProveOutcome(result), 'confirmed')
    const script: ProofScriptOutcome = {
      confirmed: true,
      oracle: 'o',
      round: 2,
      receiptId: 'run:x',
    }
    assert.equal(classifyProveOutcome(script), 'confirmed')
  })

  test('enforced_control comes only from the host negative-edge settle reasons', () => {
    for (const code of [
      'invariant_enforced_hardened',
      'control_blocked_cleanly',
      'decoy_guard_verified',
    ]) {
      assert.equal(classifyProveOutcome(rejected(code)), 'enforced_control', code)
    }
  })

  test('not_applicable for unroutable oracles, unsupported counterfactuals, and out-of-scope attempts', () => {
    for (const code of [
      'oracle_not_routable',
      'counterfactual_unsupported',
      'protocol_not_allowed',
      'origin_out_of_scope',
    ]) {
      assert.equal(classifyProveOutcome(rejected(code)), 'not_applicable', code)
    }
  })

  test('blocked_missing_prereq for absent host-side prerequisites', () => {
    for (const code of [
      'no_attacker_tenant',
      'entity_factory_unavailable',
      'binding_unavailable',
      'tier_insufficient',
    ]) {
      assert.equal(classifyProveOutcome(rejected(code)), 'blocked_missing_prereq', code)
    }
  })

  test('transient_error from typed errorClass and transport/backend codes', () => {
    const timeout: ProofScriptOutcome = {
      confirmed: false,
      oracle: 'o',
      round: 1,
      failedStage: 'sandbox_timeout',
      reasonCode: 'sandbox_timeout',
      errorClass: 'sandbox_timeout',
    }
    assert.equal(classifyProveOutcome(timeout), 'transient_error')
    const http: ProofScriptOutcome = {
      ...timeout,
      failedStage: 'http_error',
      reasonCode: 'http_error',
      errorClass: 'http_error',
    }
    assert.equal(classifyProveOutcome(http), 'transient_error')
    assert.equal(
      classifyProveOutcome({ confirmed: false, errorClass: 'http_error' }),
      'transient_error',
    )
    for (const code of ['rate_limited', 'transport_timeout', 'verify_backend_unavailable']) {
      assert.equal(classifyProveOutcome(rejected(code)), 'transient_error', code)
    }
  })
})

describe('classifyProveOutcome — fail-closed', () => {
  test('confirmed without a receipt id stays open', () => {
    assert.equal(classifyProveOutcome({ confirmed: true }), 'open')
    assert.equal(classifyProveOutcome({ confirmed: true, receiptId: '' }), 'open')
    assert.equal(
      classifyProveOutcome({ confirmed: true, reasonCode: 'control_blocked_cleanly' }),
      'open',
    )
  })

  test('unknown reason codes stay open (never retire an obligation)', () => {
    for (const code of [
      '',
      'kernel_rejected',
      'some_future_code',
      'ENFORCED',
      'control_blocked_cleanly_v2',
      'missing_host_victim_canary',
    ]) {
      assert.equal(classifyProveOutcome(rejected(code)), 'open', code)
    }
    assert.equal(classifyProveOutcome({ confirmed: false }), 'open')
  })

  test('no substring / prefix matching and no prototype keys', () => {
    assert.equal(classifyProveOutcome(rejected('xcontrol_blocked_cleanly')), 'open')
    assert.equal(classifyProveOutcome(rejected('toString')), 'open')
    assert.equal(classifyProveOutcome(rejected('__proto__')), 'open')
    assert.equal(classifyProveOutcome(rejected('hasOwnProperty')), 'open')
  })

  test('script_error is the worker script defect: open, even beside a settled code', () => {
    assert.equal(
      classifyProveOutcome({
        confirmed: false,
        errorClass: 'script_error',
        reasonCode: 'script_error',
      }),
      'open',
    )
    assert.equal(
      classifyProveOutcome({
        confirmed: false,
        errorClass: 'script_error',
        reasonCode: 'http_error',
      }),
      'open',
    )
  })

  test('conflicting reasonCode / failedStage classes stay open', () => {
    assert.equal(
      classifyProveOutcome(
        rejected('control_blocked_cleanly', { failedStage: 'oracle_not_routable' }),
      ),
      'open',
    )
    assert.equal(
      classifyProveOutcome(rejected('unknown_code', { failedStage: 'control_blocked_cleanly' })),
      'enforced_control',
    )
  })

  test('malformed runtime input (untyped engine JSON) stays open', () => {
    const untyped = (v: unknown): ProveOutcomeEvidence => v as ProveOutcomeEvidence
    assert.equal(classifyProveOutcome(untyped(null)), 'open')
    assert.equal(classifyProveOutcome(untyped({ confirmed: 'true', receiptId: 'r' })), 'open')
    assert.equal(
      classifyProveOutcome(untyped({ confirmed: 1, reasonCode: 'control_blocked_cleanly' })),
      'open',
    )
    assert.equal(
      classifyProveOutcome(
        untyped({ confirmed: false, errorClass: 'other', reasonCode: 'http_error' }),
      ),
      'open',
    )
    assert.equal(classifyProveOutcome(untyped({ confirmed: false, reasonCode: 42 })), 'open')
  })
})

describe('coverageObligationKey — exact-signature separation', () => {
  const base: CoverageObligationSignature = {
    origin: 'https://app.example.test',
    method: 'GET',
    pathTemplate: '/api/items/{id}',
    actorRole: 'persona-a',
    oracleFamily: 'tenancy_canary',
    paramOrBodyShapeHash: 'shape-empty',
  }
  const key = (over: Partial<CoverageObligationSignature>): string | null =>
    coverageObligationKey({ ...base, ...over })

  test('an enforced GET never shares a key with a PUT body-field attempt on the same route', () => {
    const getKey = key({})
    const putKey = key({ method: 'PUT', paramOrBodyShapeHash: 'shape-body-owner-field' })
    assert.ok(getKey !== null && putKey !== null)
    assert.notEqual(getKey, putKey)
    assert.notEqual(key({ method: 'PUT' }), getKey)
    assert.notEqual(key({ paramOrBodyShapeHash: 'shape-body-owner-field' }), getKey)
  })

  test('a different actor role or oracle family is a different obligation', () => {
    assert.notEqual(key({ actorRole: 'persona-b' }), key({}))
    assert.notEqual(key({ oracleFamily: 'intra_tenant_rbac' }), key({}))
    assert.notEqual(key({ pathTemplate: '/api/items' }), key({}))
    assert.notEqual(key({ origin: 'https://other.example.test' }), key({}))
  })

  test('only origin and method are canonicalised; identical signatures collide', () => {
    assert.equal(key({}), coverageObligationKey({ ...base }))
    assert.equal(key({ method: 'get' }), key({}))
    assert.equal(key({ origin: 'HTTPS://APP.EXAMPLE.TEST:443/' }), key({}))
    assert.notEqual(key({ pathTemplate: '/API/items/{id}' }), key({}))
    assert.notEqual(key({ actorRole: 'Persona-A' }), key({}))
  })

  test('component boundaries cannot be forged by embedded separators', () => {
    const a = key({ pathTemplate: '/a","persona-a', actorRole: 'x' })
    const b = key({ pathTemplate: '/a', actorRole: 'persona-a","x' })
    assert.ok(a !== null && b !== null)
    assert.notEqual(a, b)
  })

  test('fails closed (no key) on empty components or an unparseable origin', () => {
    for (const field of [
      'origin',
      'method',
      'pathTemplate',
      'actorRole',
      'oracleFamily',
      'paramOrBodyShapeHash',
    ] as const) {
      assert.equal(key({ [field]: '' }), null, field)
      assert.equal(key({ [field]: '   ' }), null, field)
    }
    assert.equal(key({ origin: 'not a url' }), null)
    assert.equal(key({ origin: 'data:text/plain,x' }), null)
    assert.equal(
      coverageObligationKey({
        ...base,
        method: undefined,
      } as unknown as CoverageObligationSignature),
      null,
    )
  })
})
