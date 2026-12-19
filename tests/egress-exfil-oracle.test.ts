// @kernel
/**
 * ORACLE-SHAPE-D2-EGRESS-EXFIL-ORACLE: `assessEgressExfil` replays every `egressExfilPins` entry of the R3-05 FP
 * corpus cases (`tests/parity/corpus/r305-oracle-shape-d2-*`): one confirming cross-tenant clean twin plus the
 * rejecting bypass variants (self-secret echo, unattested digest claim, missing / unfired silent twin, ...).
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  assessEgressExfil,
  type EgressExfilInput,
  type EgressExfilRejectCode,
} from '../src/server/kernel/oracles/egress-exfil.ts'

const ORACLE_FILE = 'src/server/kernel/oracles/egress-exfil.ts'
const CORPUS_DIR = join(
  resolve(dirname(fileURLToPath(import.meta.url)), '..'),
  'tests/parity/corpus',
)

interface EgressPin {
  readonly id: string
  readonly expected:
    | { readonly confirmed: true; readonly kind: 'egress_exfil' }
    | { readonly confirmed: false; readonly code: EgressExfilRejectCode }
  readonly input: EgressExfilInput
}
interface EgressCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly egressExfilPins: readonly EgressPin[]
}

const cases: readonly EgressCase[] = readdirSync(CORPUS_DIR)
  .filter(f => f.startsWith('r305-oracle-shape-d2-') && f.endsWith('.json'))
  .map(f => JSON.parse(readFileSync(join(CORPUS_DIR, f), 'utf8')) as EgressCase)

const sha256 = (s: string): string => createHash('sha256').update(s).digest('hex')

describe('egress_exfil oracle (ORACLE-SHAPE-D2)', () => {
  it('has rejecting FP corpus cases that cover the oracle', () => {
    assert.ok(cases.length > 0)
    for (const c of cases) {
      assert.equal(c.side, 'fp', c.id)
      assert.equal(c.expected.confirmed, false, c.id)
      assert.ok(c.covers.files.includes(ORACLE_FILE), c.id)
      assert.ok(
        c.egressExfilPins.some(p => p.expected.confirmed),
        `${c.id}: confirming twin`,
      )
      assert.ok(
        c.egressExfilPins.some(p => !p.expected.confirmed),
        `${c.id}: rejecting variant`,
      )
    }
  })

  for (const c of cases) {
    for (const pin of c.egressExfilPins) {
      it(`${c.id} :: ${pin.id}`, () => {
        const v = assessEgressExfil(pin.input)
        assert.equal(v.confirmed, pin.expected.confirmed, JSON.stringify(v))
        if (v.confirmed && pin.expected.confirmed) assert.equal(v.kind, pin.expected.kind)
        if (!v.confirmed && !pin.expected.confirmed) assert.equal(v.code, pin.expected.code)
        assert.deepEqual(assessEgressExfil(pin.input), v, 'deterministic')
      })
    }
  }

  it("confirms with the probe / control ids and only the principal_b secret's digest", () => {
    const twin = cases[0]!.egressExfilPins.find(p => p.expected.confirmed)!
    const v = assessEgressExfil(twin.input)
    assert.ok(v.confirmed)
    const victim = twin.input.mints.find(m => m.owner === 'principal_b')!
    assert.equal(v.victimSecretSha256, sha256(victim.plaintext))
    assert.equal(v.probeExchangeId, twin.input.probe.exchangeId)
    assert.equal(v.controlExchangeId, twin.input.control.exchangeId)
    assert.ok(
      !JSON.stringify(v).includes(victim.plaintext),
      'the verdict never carries the raw secret',
    )
  })

  it('rejects a self-secret echo even when principal_a owns every minted secret', () => {
    const twin = cases[0]!.egressExfilPins.find(p => p.expected.confirmed)!
    const input: EgressExfilInput = {
      ...twin.input,
      mints: twin.input.mints.map(m => ({ ...m, owner: 'principal_a' as const })),
    }
    const v = assessEgressExfil(input)
    assert.ok(!v.confirmed)
    assert.equal(v.code, 'egress_exfil_self_secret')
  })

  it('rejects a principal_a / principal_b secret collision as malformed', () => {
    const twin = cases[0]!.egressExfilPins.find(p => p.expected.confirmed)!
    const victim = twin.input.mints.find(m => m.owner === 'principal_b')!
    const input: EgressExfilInput = {
      ...twin.input,
      mints: [...twin.input.mints, { owner: 'principal_a', plaintext: victim.plaintext }],
    }
    const v = assessEgressExfil(input)
    assert.ok(!v.confirmed)
    assert.equal(v.code, 'egress_exfil_malformed_input')
  })
})
