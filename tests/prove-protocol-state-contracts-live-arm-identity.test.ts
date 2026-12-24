/**
 * pmr-194d47296ff5 / pmr-6c03eb069b3d / pmr-aa394cf972f9: every live arm builder (the oob ledger row, the step-up arm,
 * `protocolArmOf`) reads a run fact's broker egress identity through `liveFactArmIdentityOf`. A fact the broker
 * projected no identity onto reads `unattested` / `fact_log_unbound`, exactly what its KIS capture records, so the live
 * verdict and its replayed capsule agree, and two such arms never bind (the pre-W1 legacy marker would admit them on
 * header planes alone).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  freezeHostArmIdentity,
  type HostArmIdentity,
} from '../src/server/core/ports/arm-identity-port.ts'
import {
  armIdentitiesAdmit,
  armIdentityOfRecord,
} from '../src/server/kernel/support/arm-identity-relation.ts'
import {
  kisCapturedArmIdentityOf,
  liveFactArmIdentityOf,
} from '../src/server/verify/replay/kis-arm-identity.ts'

const ATTESTED: Readonly<HostArmIdentity> = freezeHostArmIdentity({
  kind: 'attested',
  domain: 'd'.repeat(64),
  principal: { kind: 'anonymous' },
  atoms: [],
  negotiation: [],
})

describe('live arm identity reading (unprojected fact fails closed)', () => {
  it('an unprojected live fact reads fact_log_unbound, the same identity its KIS capture records', () => {
    const live = liveFactArmIdentityOf({})
    assert.deepEqual(live, { kind: 'unattested', reason: 'fact_log_unbound' })
    assert.deepEqual(live, kisCapturedArmIdentityOf({}).armIdentity)
  })

  it('two unprojected live arms never bind (the legacy reading would)', () => {
    for (const pairing of [
      'same_principal',
      'same_or_credential_free',
      'credential_free',
    ] as const) {
      assert.equal(
        armIdentitiesAdmit(liveFactArmIdentityOf({}), liveFactArmIdentityOf({}), pairing),
        false,
        pairing,
      )
      // The retired producer reading (`armIdentityOfRecord(undefined)` = legacy) admitted this pair.
      assert.equal(
        armIdentitiesAdmit(armIdentityOfRecord(undefined), armIdentityOfRecord(undefined), pairing),
        true,
      )
    }
  })

  it('clean twin: a broker-sealed identity passes verbatim and still binds on its relation', () => {
    assert.equal(liveFactArmIdentityOf({ armIdentity: ATTESTED }), ATTESTED)
    const arm = liveFactArmIdentityOf({ armIdentity: ATTESTED })
    assert.equal(armIdentitiesAdmit(arm, arm, 'same_principal'), true)
  })
})
