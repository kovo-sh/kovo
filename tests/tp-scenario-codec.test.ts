import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  bodyHash16,
  decodeTpScenarioBytes,
  formatTpScenarioDecodeError,
  PROOF_GT_REJECT_BUCKETS,
  serializeCanonical,
  TP_SCENARIO_ERROR_CODES,
  type TpScenario,
  type TpScenarioDecodeResult,
  type TpScenarioErrorCode,
} from '../scripts/lib/tp-scenario.ts'

const MARK = 'ZZCANARYMUTANT'

const ACTIVE: TpScenario = {
  v: 2,
  family: 'tenancy_canary',
  defect: 'strict-read',
  substrate: 'json-rest',
  wire: { idLocation: 'query', createStyle: 'multipart' },
  pk: 'uuid-v4',
  roles: 'two-tenant-peers',
  twins: ['tenant-scoped-query', 'deny-404'],
  status: { kind: 'active' },
}
const TDD: TpScenario = { ...ACTIVE, status: { kind: 'tdd_target', bucket: 'wire_ambiguous' } }

const enc = (s: string): Uint8Array => new TextEncoder().encode(s)
const canonicalObject = (s: TpScenario): Record<string, unknown> =>
  JSON.parse(serializeCanonical(s)) as Record<string, unknown>
/** Canonical-shaped text (sorted keys, 2-space) for an arbitrary mutated object. */
const render = (o: unknown): string => `${JSON.stringify(o, null, 2)}\n`

function expectFail(
  res: TpScenarioDecodeResult,
  code: TpScenarioErrorCode,
  path: string,
  ...secrets: string[]
): void {
  assert.equal(res.ok, false)
  if (res.ok) return
  assert.deepEqual(res.error, { code, path })
  assert.ok(TP_SCENARIO_ERROR_CODES.includes(res.error.code))
  const diag = `${JSON.stringify(res)}\n${formatTpScenarioDecodeError(res.error)}`
  for (const s of [MARK, ...secrets])
    assert.ok(!diag.includes(s), `diagnostic echoed untrusted input ${s}`)
}

function decodeMutant(o: Record<string, unknown>): TpScenarioDecodeResult {
  return decodeTpScenarioBytes(bodyHash16(ACTIVE), enc(render(o)))
}

describe('tp-scenario codec: round-trips', () => {
  for (const [name, scenario] of [
    ['active', ACTIVE],
    ['tdd_target', TDD],
  ] as const) {
    it(`${name} round-trips through canonical bytes under its body-hash stem`, () => {
      const text = serializeCanonical(scenario)
      const stem = bodyHash16(scenario)
      assert.match(stem, /^[0-9a-f]{16}$/)
      const res = decodeTpScenarioBytes(stem, enc(text))
      assert.equal(res.ok, true)
      if (!res.ok) return
      assert.equal(res.bodyHash16, stem)
      assert.equal(serializeCanonical(res.scenario), text)
      assert.deepEqual(res.scenario.status, scenario.status)
    })
  }

  it('promotion tdd_target -> active keeps the exact stem (status excluded from the hash)', () => {
    assert.equal(bodyHash16(TDD), bodyHash16(ACTIVE))
    assert.notEqual(serializeCanonical(TDD), serializeCanonical(ACTIVE))
  })

  it('semantic duplicates collide: reordered twins / wire keys hash and serialize identically', () => {
    const reordered: TpScenario = {
      ...ACTIVE,
      twins: ['deny-404', 'tenant-scoped-query'],
      wire: { createStyle: 'multipart', idLocation: 'query' },
    }
    assert.equal(bodyHash16(reordered), bodyHash16(ACTIVE))
    assert.equal(serializeCanonical(reordered), serializeCanonical(ACTIVE))
  })

  it('a semantic change moves the stem', () => {
    assert.notEqual(bodyHash16({ ...ACTIVE, pk: 'int-seq' }), bodyHash16(ACTIVE))
  })

  it('every Proof-GT reject bucket is an admitted tdd_target bucket under the same stem', () => {
    for (const bucket of PROOF_GT_REJECT_BUCKETS) {
      const target: TpScenario = { ...ACTIVE, status: { kind: 'tdd_target', bucket } }
      const res = decodeTpScenarioBytes(bodyHash16(ACTIVE), enc(serializeCanonical(target)))
      assert.ok(res.ok, bucket)
      if (res.ok) assert.deepEqual(res.scenario.status, target.status)
    }
  })
})

describe('tp-scenario codec: fail-closed mutants never echo input', () => {
  it('non-vocabulary string leaf', () => {
    expectFail(
      decodeMutant({ ...canonicalObject(ACTIVE), family: MARK }),
      'not_in_vocabulary',
      '$.family',
    )
  })

  it('wire level from another axis is out of vocabulary for this axis', () => {
    const o = canonicalObject(ACTIVE)
    expectFail(
      decodeMutant({ ...o, wire: { createStyle: 'multipart', idLocation: 'json' } }),
      'not_in_vocabulary',
      '$.wire.idLocation',
    )
  })

  it('unknown wire axis reports the parent path only', () => {
    const o = canonicalObject(ACTIVE)
    expectFail(decodeMutant({ ...o, wire: { [MARK]: 'query' } }), 'unknown_key', '$.wire')
  })

  it('unconstrained number leaf', () => {
    expectFail(
      decodeMutant({ ...canonicalObject(ACTIVE), pk: 987654321 }),
      'expected_string',
      '$.pk',
      '987654321',
    )
    expectFail(
      decodeMutant({ ...canonicalObject(ACTIVE), v: 987654321 }),
      'unsupported_version',
      '$.v',
      '987654321',
    )
    expectFail(decodeMutant({ ...canonicalObject(ACTIVE), v: '2' }), 'unsupported_version', '$.v')
  })

  it('extra key', () => {
    expectFail(decodeMutant({ ...canonicalObject(ACTIVE), [MARK]: 'x' }), 'unknown_key', '$')
    const o = canonicalObject(ACTIVE)
    expectFail(
      decodeMutant({ ...o, status: { kind: 'active', bucket: 'wire_ambiguous' } }),
      'unknown_key',
      '$.status',
    )
  })

  it('missing key', () => {
    const { roles: _drop, ...o } = canonicalObject(ACTIVE)
    expectFail(decodeMutant(o), 'missing_key', '$.roles')
  })

  it('duplicate JSON key', () => {
    const text = serializeCanonical(ACTIVE).replace(
      '"family": "tenancy_canary",',
      `"family": "${MARK}",\n  "family": "tenancy_canary",`,
    )
    assert.notEqual(text, serializeCanonical(ACTIVE))
    expectFail(decodeTpScenarioBytes(bodyHash16(ACTIVE), enc(text)), 'duplicate_key', '$')
  })

  it('__proto__ key is an unknown key, not a prototype write', () => {
    const text = serializeCanonical(ACTIVE).replace('{\n', '{\n  "__proto__": {},\n')
    expectFail(decodeTpScenarioBytes(bodyHash16(ACTIVE), enc(text)), 'unknown_key', '$')
  })

  it('invalid UTF-8 and BOM', () => {
    const good = enc(serializeCanonical(ACTIVE))
    const bad = new Uint8Array([...good.slice(0, 10), 0xc3, 0x28, ...good.slice(10)])
    expectFail(decodeTpScenarioBytes(bodyHash16(ACTIVE), bad), 'invalid_utf8', '$')
    const bom = new Uint8Array([0xef, 0xbb, 0xbf, ...good])
    expectFail(decodeTpScenarioBytes(bodyHash16(ACTIVE), bom), 'json_syntax', '$')
  })

  it('non-canonical whitespace and key order', () => {
    const stem = bodyHash16(ACTIVE)
    const compact = JSON.stringify(canonicalObject(ACTIVE))
    expectFail(decodeTpScenarioBytes(stem, enc(compact)), 'non_canonical', '$')
    const { defect, family, ...rest } = canonicalObject(ACTIVE)
    expectFail(
      decodeTpScenarioBytes(stem, enc(render({ family, defect, ...rest }))),
      'non_canonical',
      '$',
    )
    const unsortedTwins = { ...canonicalObject(ACTIVE), twins: ['tenant-scoped-query', 'deny-404'] }
    expectFail(decodeTpScenarioBytes(stem, enc(render(unsortedTwins))), 'non_canonical', '$')
  })

  it('mismatched or malformed stem', () => {
    const text = enc(serializeCanonical(ACTIVE))
    expectFail(
      decodeTpScenarioBytes(bodyHash16({ ...ACTIVE, pk: 'slug' }), text),
      'stem_mismatch',
      '$',
    )
    expectFail(decodeTpScenarioBytes(MARK, text), 'invalid_stem', '$')
  })

  it('empty, duplicate, and over-nested twins', () => {
    const o = canonicalObject(ACTIVE)
    expectFail(decodeMutant({ ...o, twins: [] }), 'empty_twins', '$.twins')
    expectFail(
      decodeMutant({ ...o, twins: ['deny-404', 'deny-404'] }),
      'duplicate_twin',
      '$.twins[1]',
    )
    expectFail(decodeMutant({ ...o, twins: [[MARK]] }), 'json_nesting', '$')
  })

  it('tdd_target bucket outside the reject-code vocabulary', () => {
    const o = canonicalObject(TDD)
    expectFail(
      decodeTpScenarioBytes(
        bodyHash16(TDD),
        enc(render({ ...o, status: { bucket: MARK, kind: 'tdd_target' } })),
      ),
      'not_in_vocabulary',
      '$.status.bucket',
    )
  })

  it('JSON syntax errors', () => {
    const stem = bodyHash16(ACTIVE)
    for (const text of [
      '',
      `{"v": 2,}`,
      `{"v": 02}`,
      `{"v": "\u0001${MARK}"}`,
      `${serializeCanonical(ACTIVE)}x`,
    ]) {
      expectFail(decodeTpScenarioBytes(stem, enc(text)), 'json_syntax', '$')
    }
  })
})
