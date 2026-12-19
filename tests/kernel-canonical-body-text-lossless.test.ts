/**
 * QA d0fc1d6d8 (@kernel, R3-05 rejecting 2^53 FP pin): `canonicalBodyText` keys request bodies through the lossless
 * wire-first identity (`support/wire-body-identity.ts`), never `JSON.parse` -> serialize. Wire-distinct bodies
 * (`2^53 + 1` vs `2^53`, a repeated key vs its last-wins fold, `1.0` vs `1`) never share a key, so the RBAC soft-denial
 * owner exact-input replay (`inputKey`) and every other caller never read them as one input; the corpus case
 * `r305-lossy-canonical-body-text-2p53-fp` rejects while its byte-identical clean twins confirm.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { canonicalBodyText } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { type IntraTenantRbacInput } from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import { inputWithWireText } from './helpers/wire-text-fixtures.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CORPUS = 'r305-lossy-canonical-body-text-2p53-fp'

const WIRE_DISTINCT: readonly (readonly [string, string])[] = [
  ['{"id":9007199254740992}', '{"id":9007199254740993}'],
  ['{"role":"member","role":"admin"}', '{"role":"admin"}'],
  ['{"n":1.0}', '{"n":1}'],
  ['{"n":-0}', '{"n":0}'],
  ['{"n":1e400}', '{"n":null}'],
  ['null', ''],
  ['"abc"', 'abc'],
  ['\u0000x', '\u0000text:"x"'],
]

describe('@kernel canonicalBodyText: lossless wire-first body identity', () => {
  for (const [a, b] of WIRE_DISTINCT)
    it(`never folds ${JSON.stringify(a)} and ${JSON.stringify(b)} into one key`, () => {
      assert.notEqual(canonicalBodyText(a), canonicalBodyText(b))
    })

  it('never folds the pre-parsed value into an unbound wire text', () => {
    // The parsed view of each lossy text is the fold; it must not equal the wire text's identity.
    assert.notEqual(
      canonicalBodyText({ id: 2 ** 53 }),
      canonicalBodyText('{"id":9007199254740993}'),
    )
    assert.notEqual(
      canonicalBodyText({ role: 'admin' }),
      canonicalBodyText('{"role":"member","role":"admin"}'),
    )
    assert.notEqual(canonicalBodyText({ n: 1 }), canonicalBodyText('{"n":1.0}'))
  })

  it('keeps one key for one wire value (clean twins stay equal)', () => {
    assert.equal(
      canonicalBodyText('{"id":9007199254740992}'),
      canonicalBodyText('{"id":9007199254740992}'),
    )
    assert.equal(canonicalBodyText('{"a":1,"b":2}'), canonicalBodyText(' {"b":2,"a":1} '))
    assert.equal(canonicalBodyText({ b: 2, a: 1 }), canonicalBodyText('{"a":1,"b":2}'))
    assert.equal(canonicalBodyText(undefined), canonicalBodyText(''))
  })

  it('keeps a non-JSON wire text verbatim (form bodies stay readable to their callers)', () => {
    assert.equal(canonicalBodyText('a=1&b=2'), 'a=1&b=2')
  })
})

describe(`@kernel parity corpus c32Pins: ${CORPUS}`, () => {
  const doc = JSON.parse(
    readFileSync(join(REPO_ROOT, 'tests/parity/corpus', `${CORPUS}.json`), 'utf8'),
  ) as {
    readonly side: string
    readonly expected: { readonly confirmed: boolean }
    readonly c32Pins: readonly {
      readonly id: string
      readonly side: 'fp' | 'tp'
      readonly expectedRejectedBy?: string
      readonly input: IntraTenantRbacInput
    }[]
  }
  it('is a rejecting FP case with FP pins and clean twins', () => {
    assert.equal(doc.side, 'fp')
    assert.equal(doc.expected.confirmed, false)
    assert.ok(doc.c32Pins.some(p => p.side === 'fp') && doc.c32Pins.some(p => p.side === 'tp'))
  })
  for (const pin of doc.c32Pins)
    it(`${pin.side.toUpperCase()} ${pin.id}`, () => {
      const res = evaluateIntraTenantRbac(inputWithWireText(pin.input))
      if (pin.side === 'fp') {
        assert.equal(res.confirmed, false, `${pin.id}: FP pin confirmed`)
        assert.equal(res.rejectedBy, pin.expectedRejectedBy, `${pin.id}: ${res.reason}`)
      } else
        assert.equal(
          res.confirmed,
          true,
          `${pin.id}: clean twin rejected (${res.rejectedBy}: ${res.reason})`,
        )
    })
})
