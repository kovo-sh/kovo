/**
 * pmr-bcb9fe902952 (@kernel): a JSON number of the leaking write that the leaked redemption names is the actor's own
 * object, also when the own-credential twin names it too. Two labelled keys of one own client serve the same values as
 * two clients of one tenant, so the kernel fails closed on both. Replays the pins (rejecting and confirming) of
 * `tests/parity/corpus/r305-credential-redemption-own-number-bcb9fe902952-fp.json` and patches its confirming base.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import type { ProtocolReadArm } from '../src/server/kernel/oracles/protocol-state.ts'
import {
  evaluateCredentialRedemption,
  type CredentialRedemptionInput,
} from '../src/server/kernel/oracles/protocol-state-reauth.ts'
import type { REDEMPTION_REJECTS } from '../src/server/kernel/support/credential-redemption-own-value.ts'

const OWN_VALUE: `credential_redemption_${keyof typeof REDEMPTION_REJECTS}` =
  'credential_redemption_redeemed_own_value'

type Fields = Record<string, unknown>
type Patch = Readonly<Record<string, Partial<ProtocolReadArm>>>
interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly patch: Patch
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string | null }
}
const { confirming, pins } = (
  JSON.parse(
    readFileSync(
      new URL(
        './parity/corpus/r305-credential-redemption-own-number-bcb9fe902952-fp.json',
        import.meta.url,
      ),
      'utf8',
    ),
  ) as {
    readonly credentialRedemptionPins: {
      readonly confirming: Fields
      readonly pins: readonly Pin[]
    }
  }
).credentialRedemptionPins

const LEAKED = 'S-owner-5f0c2a9e41d7b3'
const OWN = 'S-own-8b1e7d3c92fa40'
const OWN_ID = 'kovo-own-client-77'

interface Case {
  readonly id: string
  /** Members the leaking write sends beside its own client id (raw JSON). */
  readonly sent: string
  /** Raw JSON of the leaking write's response. */
  readonly served: string
  readonly redeemPath?: string
  /** Form fields every leg sends. */
  readonly common?: string
  readonly leakedClient: string
  readonly ownClient?: string
}

const isArm = (v: unknown): v is ProtocolReadArm =>
  typeof v === 'object' && v !== null && 'exchangeId' in v

function evaluate(patch: Patch) {
  const input: Fields = { ...confirming }
  for (const [arm, p] of Object.entries(patch))
    input[arm] = { ...(confirming[arm] as ProtocolReadArm), ...p }
  input.transcript = Object.values(input)
    .filter(isArm)
    .sort((a, b) => a.seq - b.seq)
  return evaluateCredentialRedemption(input as unknown as CredentialRedemptionInput)
}

function patchOf(c: Case): Patch {
  const leg = (client: string, secret: string) => ({
    ...(c.redeemPath === undefined ? {} : { pathAndQuery: c.redeemPath }),
    requestBody:
      `grant_type=client_credentials&client_id=${client}${c.common ?? ''}` +
      `&client_secret=${secret}&scope=api`,
  })
  return {
    leakWrite: { requestBody: `{"id":"${OWN_ID}",${c.sent}}`, responseBody: c.served },
    wrongSecretControl: leg(c.leakedClient, 'wrong-secret-0000000'),
    redeem: leg(c.leakedClient, LEAKED),
    ownRedeem: leg(c.ownClient ?? OWN_ID, OWN),
  }
}

const rows = (leaked: string, own: string): string =>
  `{"items":[{${leaked},"secret":"${LEAKED}"},{${own},"secret":"${OWN}"}]}`
const plain = rows('"id":"owner"', `"id":"${OWN_ID}"`)

/** Same served values as an own client's number, so these foreign redemptions stay unconfirmed. */
const AMBIGUOUS: readonly Case[] = [
  {
    id: 'a tenant number both legs send',
    sent: '"app_id":4711',
    served: plain,
    common: '&tenant=4711',
    leakedClient: 'owner',
  },
  {
    id: 'a tenant number every served row repeats',
    sent: '"app_id":4711',
    served: rows('"id":"owner","app_id":4711', `"id":"${OWN_ID}","app_id":4711`),
    common: '&tenant=4711',
    leakedClient: 'owner',
  },
  {
    id: 'a tenant number on the served envelope and in composite client ids',
    sent: '"app_id":4711',
    served: `{"app_id":4711,"clients":${plain}}`,
    leakedClient: '4711%3Aowner',
    ownClient: `4711%3A${OWN_ID}`,
  },
  {
    id: 'a tenant number beside a numeric foreign client id',
    sent: '"app_id":4711',
    served: rows('"id":9120,"app_id":4711', `"id":"${OWN_ID}","app_id":4711`),
    common: '&tenant=4711',
    leakedClient: '9120',
  },
  {
    id: 'a quota equal to the version segment of the token route',
    sent: '"quota":2',
    served: plain,
    redeemPath: '/oauth/2/token',
    leakedClient: 'owner',
  },
]

const REJECTS: readonly Case[] = [
  {
    id: 'the own client number only the leaked leg names',
    sent: '"client":4711',
    served: rows('"id":4711', `"id":"${OWN_ID}"`),
    leakedClient: '4711',
  },
  {
    id: 'both legs at the path of the own client the leaked record is numbered with',
    sent: '"client":4711',
    served: rows('"id":4711,"name":"primary"', `"id":"${OWN_ID}"`),
    redeemPath: '/clients/4711/token',
    leakedClient: 'primary',
  },
  {
    id: 'the own client number as the member name of the leaked record',
    sent: '"client":4711',
    served: `{"4711":{"name":"primary","secret":"${LEAKED}"},"x":{"id":"${OWN_ID}","secret":"${OWN}"}}`,
    redeemPath: '/clients/4711/token',
    leakedClient: 'primary',
  },
  {
    id: 'the own client number one object above the leaked secret',
    sent: '"client":4711',
    served:
      `{"items":[{"id":4711,"key":{"name":"primary","secret":"${LEAKED}"}},` +
      `{"id":"${OWN_ID}","key":{"secret":"${OWN}"}}]}`,
    redeemPath: '/clients/4711/token',
    leakedClient: 'primary',
  },
  {
    id: 'the own client number on a leaked record that encloses the own one',
    sent: '"client":4711',
    served:
      `{"id":4711,"name":"primary","secret":"${LEAKED}",` +
      `"children":[{"id":"${OWN_ID}","secret":"${OWN}"}]}`,
    redeemPath: '/clients/4711/token',
    leakedClient: 'primary',
  },
  {
    id: 'one own record with two secrets',
    sent: '"client":4711',
    served: `{"id":4711,"name":"primary","a":"${LEAKED}","b":"${OWN}"}`,
    redeemPath: '/clients/4711/token',
    leakedClient: 'primary',
  },
  {
    id: 'two secret rows of the own client, no foreign object named',
    sent: '"client":4711',
    served: rows('"client":4711,"label":"primary"', `"client":4711,"label":"${OWN_ID}"`),
    common: '&client=4711',
    leakedClient: '4711',
  },
  {
    id: 'an own client number past 2^53 the decoded response cannot spell',
    sent: '"client":9007199254740993',
    served: rows('"id":9007199254740993,"name":"primary"', `"id":"${OWN_ID}"`),
    redeemPath: '/clients/9007199254740993/token',
    leakedClient: 'primary',
  },
  {
    id: 'a blank member of the leaked record names nothing',
    sent: '"client":4711',
    served: rows('"client":4711,"note":""', `"client":4711,"label":"${OWN_ID}"`),
    common: '&client=4711',
    leakedClient: '4711',
  },
]

describe('credential_redemption own number both legs name (@kernel)', () => {
  it('pins both sides of the boundary', () => {
    assert.deepEqual(new Set(pins.map(p => p.side)), new Set(['fp', 'tp']))
  })
  for (const pin of pins.filter(p => p.side === 'fp'))
    it(`FP pin: rejects ${pin.id}`, () => {
      const verdict = evaluate(pin.patch)
      assert.equal(verdict.confirmed, false)
      assert.equal(verdict.rejectedBy, pin.expected.rejectedBy)
    })
  for (const pin of pins.filter(p => p.side === 'tp'))
    it(`TP twin: confirms ${pin.id}`, () => {
      const verdict = evaluate(pin.patch)
      assert.equal(verdict.confirmed, true, JSON.stringify(verdict))
    })
  for (const c of [...AMBIGUOUS, ...REJECTS])
    it(`rejects ${c.id}`, () => {
      const verdict = evaluate(patchOf(c))
      assert.equal(verdict.confirmed, false)
      assert.equal(verdict.rejectedBy, OWN_VALUE)
    })
})
