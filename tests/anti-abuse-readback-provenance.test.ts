// @kernel
/**
 * `anti_abuse_parity` body-token readbacks beside their host negative control (the readback replayed with the token swapped
 * for an unissued shape-alike one, `kernel/support/anti-abuse-readback-control.ts`). No Tier-1 evaluator credits them any
 * more: every `provenancePins` entry of `tests/parity/corpus/r305-anti-abuse-provenance-*.json` is left open for Tier 2.
 * The shape alphabet the host swaps tokens in stays pinned.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  attestPrincipalValue,
  freezeObservedAuthCustodyFacts,
} from '../src/server/core/http/auth-custody-facts.ts'
import type { AntiAbuseParityInput } from '../src/server/verify/coding-prove/oracles/anti-abuse-parity.variant.ts'
import { tokenShapeAlphabet } from '../src/server/kernel/support/anti-abuse-readback-control.ts'
import {
  assertAntiAbuseUnconfirmable,
  foreignTokenOf,
  withLivenessReplay,
} from './helpers/anti-abuse-negative-control.ts'

const CORPUS_DIR = join(
  resolve(dirname(fileURLToPath(import.meta.url)), '..'),
  'tests',
  'parity',
  'corpus',
)
const ORIGIN = 'https://auth.example.test'
const authCustody = freezeObservedAuthCustodyFacts({
  verifiedLoginTargets: [{ origin: ORIGIN, method: 'POST', path: '/api/v1/auth/login' }],
  attestedPrincipalValues: [attestPrincipalValue('alice@example.test')],
  authLifecycleNamespaces: ['cookie:sid', 'header:authorization'],
  idpOrigins: [],
  publicRoutes: [],
})

interface ProvenancePin {
  id: string
  side: 'fp' | 'tp'
  input: Omit<AntiAbuseParityInput, 'authCustody'>
  expected: { confirmed: boolean; rejectedBy: string | null }
}
const cases = readdirSync(CORPUS_DIR)
  .filter(f => f.startsWith('r305-anti-abuse-provenance-') && f.endsWith('.json'))
  .sort()
  .map(
    f =>
      JSON.parse(readFileSync(join(CORPUS_DIR, f), 'utf8')) as {
        id: string
        side: string
        provenancePins: ProvenancePin[]
      },
  )

/** Every R3-05 P0 the provenance redesign closes has >= 1 rejecting pin. */
const CLOSED_P0S = [
  'c637ec1ae64e-p0-3',
  'c637ec1ae64e-p0-4',
  'fee0316568d3-p0-3',
  'efc3b441bba8-p0-3',
  'efc3b441bba8-p0-4',
  'd863997faa4e-p0-1',
  'd863997faa4e-p0-2',
  '92cfb01585',
  'add97d91a9',
]

describe('anti_abuse_parity body-token readbacks are unconfirmable (@kernel)', () => {
  it('ships pins for every closed P0, each corpus file with both sides', () => {
    assert.ok(cases.length >= 3)
    for (const c of cases) {
      assert.equal(c.side, 'fp', c.id)
      assert.deepEqual([...new Set(c.provenancePins.map(p => p.side))].sort(), ['fp', 'tp'], c.id)
    }
    const fpIds = cases.flatMap(c => c.provenancePins.filter(p => p.side === 'fp').map(p => p.id))
    for (const p0 of CLOSED_P0S)
      assert.ok(
        fpIds.some(id => id.includes(p0)),
        `no pin for ${p0}`,
      )
  })

  for (const c of cases)
    for (const p of c.provenancePins)
      it(`${c.id} :: ${p.side.toUpperCase()} ${p.id}`, () => {
        assert.equal(p.expected.confirmed, false)
        assertAntiAbuseUnconfirmable({ ...withLivenessReplay(p.input), authCustody }, p.id)
      })

  it('the shape alphabets keep hex hex and every other char verbatim', () => {
    assert.equal(tokenShapeAlphabet('7'), '0123456789')
    assert.equal(tokenShapeAlphabet('c'), 'abcdef')
    assert.equal(tokenShapeAlphabet('q'), 'ghijklmnopqrstuvwxyz')
    for (const c of ['-', '.', '_', '=', '', 'ab', 'é'])
      assert.equal(tokenShapeAlphabet(c), null, c)
    assert.equal(foreignTokenOf('a9-Zf.'), 'b0-Ga.')
  })
})
