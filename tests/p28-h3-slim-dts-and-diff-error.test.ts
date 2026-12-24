/**
 * P28-H3 (Rung 1, <1s, `$0`): the slim `/kovo-shared/kovo.d.ts` index names every canonical oracle, and `kovo.diff`
 * keeps its option keys strict while pointing a `before` / `after` caller at `kovo.prove`.
 *
 *   1. `renderSlimKovoSdkDts()` carries one `KovoCanonicalOracle` index line listing every `describeOracles()`
 *      canonical name (`exported_artifact_download` included) and stays within the 6144-byte slim-index envelope.
 *   2. `kovo.diff({ before | after, ... })` still rejects as `sandbox_api_misuse` (no alias, `DIFF_KEYS` unchanged)
 *      and the refusal names `kovo.prove({ before, after, ... })`; any other unknown key keeps the generic refusal.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { renderSlimKovoSdkDts } from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import { kovoDiffApi, type KovoDiffDeps } from '../src/server/verify/coding-prove/prove-diff.ts'
import { describeOracles } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { ProveSandboxApiMisuseError } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'

describe('P28-H3 slim kovo.d.ts canonical oracle index', () => {
  const slim = renderSlimKovoSdkDts()

  it('lists every canonical oracle on one KovoCanonicalOracle line within 6144 bytes', () => {
    assert.ok(Buffer.byteLength(slim) <= 6144, `slim kovo.d.ts is ${Buffer.byteLength(slim)} bytes`)
    const line = slim.split('\n').find(l => l.includes('`KovoCanonicalOracle`'))
    assert.ok(line !== undefined, 'slim kovo.d.ts has no KovoCanonicalOracle index line')
    const canonical = describeOracles().map(r => r.canonical)
    assert.ok(canonical.includes('exported_artifact_download'))
    for (const name of canonical)
      assert.ok(line.includes(name), `${name} missing from the index line`)
  })
})

describe('P28-H3 kovo.diff before/after refusal', () => {
  const calls: string[] = []
  const deps: KovoDiffDeps = {
    gate: op => (calls.push('gate'), op()),
    callScript: async (fn, args) => (calls.push('callScript'), fn(...args)),
    onCounter: undefined,
    bind: () => void calls.push('bind'),
    view: recorded => recorded.exchangeId,
    isOwnerCanary: () => false,
    afterControl: async () => void calls.push('afterControl'),
    observesBeforeProbe: () => true,
    afterProbe: async () => {},
    record: () => void calls.push('record'),
    crossSite: { kind: 'none' },
  }
  const diff = kovoDiffApi(deps)

  for (const key of ['before', 'after'] as const) {
    it(`rejects \`${key}\` and points to kovo.prove({ before, after, ... })`, () => {
      assert.throws(
        () => diff({ probe: () => 1, [key]: () => 1 }),
        (e: unknown) => {
          assert.ok(e instanceof ProveSandboxApiMisuseError)
          assert.equal(e.reasonCode, 'sandbox_api_misuse')
          assert.ok(e.message.includes(`unknown option "${key}"`), e.message)
          assert.ok(e.message.includes('allowed: control, observe, probe, setup'), e.message)
          assert.ok(e.message.includes('kovo.prove({ before, after, ... })'), e.message)
          return true
        },
      )
    })
  }

  it('keeps the generic unknown-key refusal for other keys and runs no arm on refusal', () => {
    assert.throws(
      () => diff({ probe: () => 1, role: 'x' }),
      (e: unknown) => {
        assert.ok(e instanceof ProveSandboxApiMisuseError)
        assert.ok(e.message.includes('unknown option "role"'), e.message)
        assert.ok(!e.message.includes('kovo.prove('), e.message)
        return true
      },
    )
    assert.deepEqual(calls, [])
  })
})
