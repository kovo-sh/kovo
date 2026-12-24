/**
 * qa-host-fact-log-default-arm-identity (rung 1, < 1s, $0): `HostFactLog.recordBrokerExchange` seals the broker
 * exchange's own egress `armIdentity` by default (as it already does `jarLineage` / `wireCredentialProvenance`), so a
 * caller that forwards only `wireAuthCustody` no longer drops the attested identity and reads `fact_log_unbound`.
 * An explicit `meta.armIdentity` still wins, and a hop with neither stays absent (the fail-closed unbound reading).
 *
 * The R3-05 FP pin `tests/parity/corpus/r305-host-fact-log-missing-arm-identity-fp.json` is replayed end to end: each
 * pin's arm identities ride the BROKER exchange (no meta identity), and the sealed live readings decide the pairing.
 * Defensive QA verification only: synthetic personas and HMAC-shaped placeholders.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import type { HostArmIdentity } from '../src/server/core/ports/arm-identity-port.ts'
import type { KernelBrokerRequestPort } from '../src/server/core/ports/kernel-host-ports.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  armIdentitiesAdmit,
  type ArmIdentityPairing,
} from '../src/server/kernel/support/arm-identity-relation.ts'
import { recordedArmIdentityOf } from '../src/server/verify/coding-prove/prove-fact-exchange-views.ts'

const ORIGIN = 'http://app-a.test'
const hex = (c: string): string => c.repeat(64)

const ownerIdentity = (atomHmac: string): HostArmIdentity =>
  JSON.parse(
    JSON.stringify({
      kind: 'attested',
      domain: hex('d'),
      principal: {
        kind: 'persona',
        handle: 'owner_a',
        tenant: 'tenant-a',
        vaultAtomHmacs: [atomHmac],
      },
      atoms: [
        {
          carrier: 'header',
          name: 'authorization',
          valueHmac: atomHmac,
          source: { kind: 'persona_vault', persona: 'owner_a' },
        },
      ],
      negotiation: [],
    }),
  ) as HostArmIdentity

const request: KernelBrokerRequestPort = {
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: '/api/notes/1',
  persona: 'owner_a',
}

const exchange = (armIdentity: HostArmIdentity | undefined) => ({
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: '/api/notes/1',
  personaHandle: 'owner_a',
  status: 200,
  reqHeaders: {},
  respHeaders: { 'content-type': 'application/json' },
  body: '{"id":"1"}',
  durationMs: 3,
  bodyTruncated: false,
  ...(armIdentity === undefined ? {} : { armIdentity }),
})

describe('HostFactLog.recordBrokerExchange: the broker exchange arm identity is the default', () => {
  it('seals exchange.armIdentity when meta carries none (attested, never fact_log_unbound)', () => {
    const id = ownerIdentity(hex('1'))
    const fact = new HostFactLog().recordBrokerExchange('x1', request, exchange(id), {
      actorTenant: 'tenant-a',
    })
    assert.deepEqual(fact.armIdentity, id)
    assert.ok(Object.isFrozen(fact.armIdentity))
    assert.notEqual(fact.armIdentity, id, 'the fact keeps a sealed copy, never the caller object')
    assert.equal(recordedArmIdentityOf(fact).kind, 'attested')
  })

  it('an explicit meta.armIdentity overrides exchange.armIdentity', () => {
    const brokerId = ownerIdentity(hex('1'))
    const metaId = ownerIdentity(hex('2'))
    const fact = new HostFactLog().recordBrokerExchange('x1', request, exchange(brokerId), {
      armIdentity: metaId,
    })
    assert.deepEqual(fact.armIdentity, metaId)
  })

  it('stays absent when neither meta nor exchange carries one (fail-closed fact_log_unbound)', () => {
    for (const meta of [undefined, {}, { armIdentity: undefined }]) {
      const fact = new HostFactLog().recordBrokerExchange('x1', request, exchange(undefined), meta)
      assert.equal(fact.armIdentity, undefined)
      assert.deepEqual(recordedArmIdentityOf(fact), {
        kind: 'unattested',
        reason: 'fact_log_unbound',
      })
    }
  })

  it('a malformed broker identity seals unattested, never attested', () => {
    const bad = { ...ownerIdentity(hex('1')), domain: 'not-hex' } as unknown as HostArmIdentity
    const fact = new HostFactLog().recordBrokerExchange('x1', request, exchange(bad))
    assert.equal(fact.armIdentity?.kind, 'unattested')
  })
})

type Pin = {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly primitive: 'armIdentitiesAdmit'
  readonly probe?: HostArmIdentity
  readonly arm?: HostArmIdentity
  readonly pairing: ArmIdentityPairing
  readonly expected: boolean
}

describe('R3-05 pin r305-host-fact-log-missing-arm-identity-fp: sealed broker identities decide pairing', () => {
  const pin = JSON.parse(
    readFileSync(
      new URL('./parity/corpus/r305-host-fact-log-missing-arm-identity-fp.json', import.meta.url),
      'utf8',
    ),
  ) as {
    readonly side: string
    readonly expected: { readonly confirmed: boolean }
    readonly armRelationPins: readonly Pin[]
  }

  it('is a rejecting FP case with both fp and tp pairings', () => {
    assert.equal(pin.side, 'fp')
    assert.equal(pin.expected.confirmed, false)
    const sides = new Set(pin.armRelationPins.map(p => p.side))
    assert.ok(sides.has('fp') && sides.has('tp'))
  })

  for (const p of pin.armRelationPins) {
    it(`${p.id}: ${p.side === 'fp' ? 'rejects' : 'binds'}`, () => {
      assert.equal(p.primitive, 'armIdentitiesAdmit')
      const log = new HostFactLog()
      const seal = (exchangeId: string, id: HostArmIdentity | undefined) =>
        recordedArmIdentityOf(log.recordBrokerExchange(exchangeId, request, exchange(id)))
      const verdict = armIdentitiesAdmit(seal('probe', p.probe), seal('arm', p.arm), p.pairing)
      assert.equal(verdict, p.expected)
      if (p.side === 'fp') assert.equal(verdict, false)
    })
  }
})
