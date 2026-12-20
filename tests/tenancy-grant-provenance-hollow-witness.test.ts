// @kernel
/**
 * Post-merge P0 pmr-c21d24904d35 (R1 hollow wiring, Rung-1, < 1s): DJ-RG S3 exported a link witness
 * (`causalGrantProvenanceVetoWitness` + `UnattestedLinkWitness`) that only a test read; both production callers went
 * through `causalGrantProvenanceVeto`, which dropped the `link` field. The grant provenance primitive has one verdict
 * surface: `causalGrantProvenanceVeto` computes and returns the veto itself, and no sibling export computes a richer
 * result that a production wrapper then discards.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import * as provenance from '../src/server/kernel/support/tenancy-grant-provenance.ts'

const SOURCE = readFileSync(
  new URL('../src/server/kernel/support/tenancy-grant-provenance.ts', import.meta.url),
  'utf8',
)

describe('pmr-c21d24904d35: grant provenance exposes one verdict surface, no hollow link witness', () => {
  it('the module exports no test-only witness entry point', () => {
    assert.equal('causalGrantProvenanceVetoWitness' in provenance, false)
    assert.equal(typeof provenance.causalGrantProvenanceVeto, 'function')
  })

  it('no exported link witness type or delegating wrapper remains in the source', () => {
    assert.equal(SOURCE.includes('UnattestedLinkWitness'), false)
    assert.equal(SOURCE.includes('causalGrantProvenanceVetoWitness'), false)
    assert.ok(
      SOURCE.includes(
        'export function causalGrantProvenanceVeto(input: GrantProvenanceInput): GrantProvenanceVeto | null {\n' +
          '  const xs = input.exchanges,',
      ),
      'causalGrantProvenanceVeto computes the veto itself (no delegation to a richer sibling)',
    )
  })
})
