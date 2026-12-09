/**
 * High-impact `ctx.prove.*` prompt <-> SDK sync (hermetic, <1s):
 *   - `ctx.prove.fileBoundary` / `ctx.prove.authTakeover` keep the host's structured rejection code (refused preflight
 *     or kernel rejection) via `recordPreflightFailure`, never erasing it into a generic `claims_missing`, and never
 *     record a claim-free success (the run `FindingSink` tap persists confirmations);
 *   - `file_boundary` routes to the `ctx.prove.fileBoundary` recovery hint (<= 320 chars);
 *   - `normalizeQueryDiffAlias` is the one canonical query-differential alias normalizer.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { createVerifyProveApi, type ProofHost } from '../worker/kovo_verify/kovo_verify.ts'
import {
  nonAuthzOracleOverrideHint,
  normalizeQueryDiffAlias,
} from '../src/server/verify/compiler/non-authz-script-hints.ts'

type Recorded = {
  readonly claims: Array<{ ok: boolean; count: number }>
  readonly preflight: Array<{
    rejectedBy: string
    reason: string
    evidence?: Record<string, unknown>
  }>
  readonly ops: string[]
}

function fakeHost(reply: Record<string, unknown>): { host: ProofHost; rec: Recorded } {
  const rec: Recorded = { claims: [], preflight: [], ops: [] }
  const host: ProofHost = {
    callRpc: async op => {
      rec.ops.push(op)
      return reply
    },
    recordProofClaims: (ok, claims) => void rec.claims.push({ ok, count: claims.length }),
    recordPreflightFailure: err => void rec.preflight.push(err),
  }
  return { host, rec }
}

const HIGH_IMPACT = ['fileBoundary', 'authTakeover'] as const

describe('ctx.prove.fileBoundary / authTakeover settle host rejections', () => {
  for (const method of HIGH_IMPACT) {
    test(`${method}: refused preflight keeps its code and missing evidence`, async () => {
      const code =
        method === 'fileBoundary'
          ? 'file_boundary_sentinel_unavailable'
          : 'auth_takeover_spec_incomplete'
      const reply = {
        ok: false,
        confirmed: false,
        rejectedBy: code,
        reason: `${method} preflight refused`,
        missingEvidence: [code],
        rounds: [],
      }
      const { host, rec } = fakeHost(reply)
      const res = await createVerifyProveApi(host)[method]({ persona: 'member' })
      assert.equal(res, reply, 'the host result is returned verbatim')
      assert.deepEqual(rec.ops, [`prove.${method}`])
      assert.deepEqual(rec.preflight, [
        {
          rejectedBy: code,
          reason: `${method} preflight refused`,
          evidence: { missingEvidence: [code] },
        },
      ])
      assert.deepEqual(
        rec.claims,
        [],
        'no empty claim record that would erase the code into claims_missing',
      )
    })

    test(`${method}: kernel rejection without a reason falls back to the rejection code`, async () => {
      const { host, rec } = fakeHost({
        ok: false,
        confirmed: false,
        rejectedBy: 'control_not_paired',
        rounds: [{}],
      })
      await createVerifyProveApi(host)[method]({ persona: 'member' })
      assert.deepEqual(rec.preflight, [
        { rejectedBy: 'control_not_paired', reason: 'control_not_paired' },
      ])
      assert.deepEqual(rec.claims, [])
    })

    test(`${method}: confirmed success records nothing (the sink tap persists it)`, async () => {
      const { host, rec } = fakeHost({
        ok: true,
        confirmed: true,
        rejectedBy: null,
        findingId: 'f-1',
      })
      const res = await createVerifyProveApi(host)[method]({ persona: 'member' })
      assert.equal(res.confirmed, true)
      assert.deepEqual(rec.preflight, [])
      assert.deepEqual(rec.claims, [])
    })

    test(`${method}: a non-object argument still fails fast before any RPC`, async () => {
      const { host, rec } = fakeHost({ ok: true })
      await assert.rejects(
        createVerifyProveApi(host)[method](null as unknown as Record<string, unknown>),
        /requires an argument object/,
      )
      assert.deepEqual(rec.ops, [])
    })
  }
})

describe('file-boundary override hint', () => {
  test('file_boundary teaches ctx.prove.fileBoundary within 320 chars', () => {
    const hint = nonAuthzOracleOverrideHint('file_boundary')
    assert.ok(hint)
    assert.ok(hint.includes('ctx.prove.fileBoundary('), 'names the SDK method')
    assert.ok(hint.includes('{{sentinelPath}}'), 'names the host sentinel placeholder')
    assert.ok(hint.includes("'archive_slip'"), 'names the write / archive mode')
    assert.equal(hint.includes('booleanDiff'), false, 'never the query-differential helper')
    assert.ok(hint.length <= 320, `${hint.length} chars`)
  })

  test('non-file labels keep their existing routing', () => {
    assert.equal(nonAuthzOracleOverrideHint('sqli_boolean'), null)
    assert.equal(nonAuthzOracleOverrideHint('tenancy_canary'), null)
  })
})

describe('normalizeQueryDiffAlias', () => {
  test('maps every query-differential alias to its canonical oracle id', () => {
    const cases: ReadonlyArray<readonly [string, 'sqli_boolean' | 'nosqli']> = [
      ['sql_injection', 'sqli_boolean'],
      ['SQLi', 'sqli_boolean'],
      ['orm-injection', 'sqli_boolean'],
      ['orm field injection', 'sqli_boolean'],
      ['query_diff', 'sqli_boolean'],
      ['query_differential', 'sqli_boolean'],
      ['NoSQL-Injection', 'nosqli'],
    ]
    for (const [raw, want] of cases) assert.equal(normalizeQueryDiffAlias(raw), want, raw)
  })

  test('canonical ids and unrelated labels are not aliases', () => {
    for (const raw of ['sqli_boolean', 'nosqli', 'ssti', 'path_traversal', '', null, undefined])
      assert.equal(normalizeQueryDiffAlias(raw), null, String(raw))
  })
})
