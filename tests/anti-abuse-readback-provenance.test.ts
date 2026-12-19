// @kernel
/**
 * R3-05 `anti_abuse_parity` body-token readback provenance (`kernel/support/anti-abuse-readback-control.ts`): a readback
 * credits liveness only beside a host negative control (the readback replayed with the token swapped for an unissued
 * shape-alike one) that answers a typed auth denial. Replays the `provenancePins` of
 * `tests/parity/corpus/r305-anti-abuse-provenance-*.json`: every spelling bypass of the deleted echo vetoes on a
 * token-ignoring route, every tampered / missing negative control, and `__proto__` churn masking, each beside a
 * confirming token-bound twin.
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
import { evaluateAntiAbuseParity, type AntiAbuseParityInput } from '../src/server/kernel/index.ts'
import { tokenShapeAlphabet } from '../src/server/kernel/support/anti-abuse-readback-control.ts'
import { foreignTokenOf, withLivenessReplay } from './helpers/anti-abuse-negative-control.ts'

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

/**
 * Fix-forward `0ae9c6af33cb` (P0 `add97d91a9`): a bare status-only `403` negative control is no typed credential
 * denial (a per-client block answers it alike), so this legacy confirming twin now rejects.
 */
const FLIPPED: Readonly<Record<string, ProvenancePin['expected']>> = {
  'provenance-me-readback-benign-headers-negative-control-403': {
    confirmed: false,
    rejectedBy: 'anti_abuse_valid_control_failed',
  },
}

describe('anti_abuse_parity body-token readback provenance (@kernel)', () => {
  it('ships rejecting FP pins for every closed P0, each corpus file beside a confirming twin', () => {
    assert.ok(cases.length >= 3)
    for (const c of cases) {
      assert.equal(c.side, 'fp', c.id)
      assert.ok(
        c.provenancePins.some(p => p.side === 'fp' && !p.expected.confirmed),
        c.id,
      )
      assert.ok(
        c.provenancePins.some(p => p.side === 'tp' && p.expected.confirmed),
        c.id,
      )
    }
    const fpIds = cases.flatMap(c => c.provenancePins.filter(p => p.side === 'fp').map(p => p.id))
    for (const p0 of CLOSED_P0S)
      assert.ok(
        fpIds.some(id => id.includes(p0)),
        `no rejecting pin for ${p0}`,
      )
  })

  for (const c of cases)
    for (const p of c.provenancePins)
      it(`${c.id} :: ${p.side.toUpperCase()} ${p.id}`, () => {
        const v = evaluateAntiAbuseParity({ ...withLivenessReplay(p.input), authCustody })
        const expected = FLIPPED[p.id] ?? p.expected
        assert.equal(v.confirmed, expected.confirmed, `${p.id}: ${v.rejectedBy} (${v.reason})`)
        assert.equal(v.rejectedBy, expected.rejectedBy, `${p.id}: ${v.reason}`)
      })

  it('the shape alphabets keep hex hex and every other char verbatim', () => {
    assert.equal(tokenShapeAlphabet('7'), '0123456789')
    assert.equal(tokenShapeAlphabet('c'), 'abcdef')
    assert.equal(tokenShapeAlphabet('q'), 'ghijklmnopqrstuvwxyz')
    for (const c of ['-', '.', '_', '=', '', 'ab', 'é'])
      assert.equal(tokenShapeAlphabet(c), null, c)
    assert.equal(foreignTokenOf('a9-Zf.'), 'b0-Ga.')
  })

  it('a token-bound twin flips to a rejection when its negative control answers like the readback', () => {
    const twin = cases
      .flatMap(c => c.provenancePins)
      .find(p => p.id === 'provenance-me-readback-negative-control-refused')
    assert.ok(twin?.input.tokenReadback?.negativeControl)
    const input = withLivenessReplay(twin.input)
    const { readback, negativeControl, livenessReplay } = input.tokenReadback!
    const alike = {
      ...negativeControl!,
      status: readback.status,
      responseBody: readback.responseBody,
    }
    const v = evaluateAntiAbuseParity({
      ...input,
      authCustody,
      tokenReadback: { readback, negativeControl: alike, livenessReplay },
    })
    assert.equal(v.rejectedBy, 'anti_abuse_valid_control_failed', v.reason)
  })
})
