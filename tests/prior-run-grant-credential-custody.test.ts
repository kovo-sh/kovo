/**
 * EP-PROBE-ISO P0-2 (rung 1, < 1s): a prior-run grant's `credentialFingerprint` is the immutable custody snapshot
 * recorded on its fact when the exchange ran, never the persona's latest mutable credential state.
 *
 *   - a persona re-login between two of its hops keeps each hop's own exchange-time fingerprint;
 *   - a later re-record of the same fact can never overwrite its first snapshot (write-once);
 *   - a fact no production writer recorded custody for fails closed to `null` (counted), never a fallback;
 *   - the prove host's counter sink sees one bump per seam edge per projection (E7 / E8 / E11).
 * Defensive QA verification only: in-memory fact log, no network.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { CredentialCustodySnapshot } from '../src/server/evidence-provenance.ts'
import {
  recordFactCredentialCustody,
  factCredentialCustodyOf,
} from '../src/server/verify/fact-credential-custody.ts'
import {
  PRIOR_RUN_GRANTS_CUSTODY_READ,
  PRIOR_RUN_GRANTS_CUSTODY_UNRECORDED,
  PRIOR_RUN_GRANTS_PROJECTED,
  PRIOR_RUN_GRANTS_RUN_AXIS_STAMPED,
  provePriorRunGrants,
} from '../src/server/verify/coding-prove/prove-prior-run-grants.ts'

const ORIGIN = 'http://127.0.0.1:1'
const FP_A0 = 'a0'.repeat(32)
const FP_A1 = 'a1'.repeat(32)

const attested = (fingerprint: string): CredentialCustodySnapshot => ({
  kind: 'attested',
  fingerprint,
  vaultHeaderNames: ['authorization'],
})

function runLog() {
  const factLog = new HostFactLog({})
  const rec = (exchangeId: string, actor: string | null, path: string) =>
    factLog.recordExchange({
      exchangeId,
      method: 'GET',
      origin: ORIGIN,
      pathAndQuery: path,
      status: 200,
      actor,
      actorTenant: actor ? 'tenant-a' : null,
    })
  return { factLog, rec }
}

function grantsOf(factLog: HostFactLog, round: readonly string[]) {
  const counts = new Map<string, number>()
  const { priorRunGrants } = provePriorRunGrants(
    { kind: 'recorded', factLog, recordedIds: new Set() },
    round.map(exchangeId => ({ exchangeId })),
    {
      personaInfoOf: () => ({ tenant: 'tenant-a', role: 'owner' }),
      onCounter: (name, delta = 1) => counts.set(name, (counts.get(name) ?? 0) + delta),
    },
  )
  const fp = Object.fromEntries(priorRunGrants.map(g => [g.exchangeId, g.credentialFingerprint]))
  return { fp, counts }
}

describe('prior-run grants read the exchange-time credential custody snapshot', () => {
  it('a persona re-login between hops keeps each hop on its own exchange-time fingerprint', () => {
    const { factLog, rec } = runLog()
    recordFactCredentialCustody(rec('before', 'owner_a', '/a'), attested(FP_A0))
    // The persona re-authenticates: its later hop rides a rotated credential.
    recordFactCredentialCustody(rec('after', 'owner_a', '/b'), attested(FP_A1))
    rec('round', 'owner_a', '/c')
    const { fp } = grantsOf(factLog, ['round'])
    assert.deepEqual(fp, { before: FP_A0, after: FP_A1 })
  })

  it('a re-record of the same fact never overwrites its first snapshot (write-once)', () => {
    const { rec } = runLog()
    const fact = rec('x', 'owner_a', '/a')
    assert.equal(recordFactCredentialCustody(fact, attested(FP_A0)), true)
    assert.equal(recordFactCredentialCustody(fact, attested(FP_A1)), false)
    assert.deepEqual(factCredentialCustodyOf(fact), { kind: 'recorded', snapshot: attested(FP_A0) })
  })

  it('an unrecorded persona fact fails closed to a null fingerprint and is counted (never the latest)', () => {
    const { factLog, rec } = runLog()
    recordFactCredentialCustody(rec('seen', 'owner_a', '/a'), attested(FP_A0))
    rec('unseen', 'owner_a', '/b')
    recordFactCredentialCustody(rec('anon', null, '/c'), { kind: 'anonymous' })
    const { fp, counts } = grantsOf(factLog, [])
    assert.deepEqual(fp, { seen: FP_A0, unseen: null, anon: null })
    assert.equal(counts.get(PRIOR_RUN_GRANTS_CUSTODY_READ), 1)
    assert.equal(counts.get(PRIOR_RUN_GRANTS_CUSTODY_UNRECORDED), 1)
    assert.equal(counts.get(PRIOR_RUN_GRANTS_PROJECTED), 3)
    assert.equal(counts.get(PRIOR_RUN_GRANTS_RUN_AXIS_STAMPED), 3)
  })

  it('an anonymous custody snapshot of a persona hop carries no fingerprint', () => {
    const { factLog, rec } = runLog()
    recordFactCredentialCustody(rec('unauth', 'owner_a', '/a'), { kind: 'anonymous' })
    assert.deepEqual(grantsOf(factLog, []).fp, { unauth: null })
  })
})
