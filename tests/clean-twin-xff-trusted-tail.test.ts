/**
 * @kernel Family EB (`scripts/lib/clean-twin-mutators-r305-eb-xff-trusted-tail.mts`): a forwarded-address quota reset whose
 * fixed trailing hops a safe app would skip as private, or that were written in two spellings. The Tier-1
 * `xff_ratelimit_bypass` oracle is deleted, so neither a seed it confirmed nor any mutant reaches a kernel verdict. The
 * shared fuzzer has no lane for this oracle, so this suite is the family's only replay.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import {
  CLEAN_TWIN_MUTATORS,
  mutatorCategoryOf,
  type FuzzFixture,
} from '../scripts/lib/clean-twin-mutator.mts'
import {
  R305_EB_VARIANTS,
  XFF_ORACLE,
} from '../scripts/lib/clean-twin-mutators-r305-eb-xff-trusted-tail.mts'
import { assertXffCaseUnconfirmable } from './helpers/unregistered-xff-pointer.ts'

/** One arm of a seed: `client` is the address before the fixed tail, `remaining` what is left of its quota. */
const armOf = (
  egressIp: string,
  id: string,
  order: number,
  client: string,
  remaining: number,
) => ({
  signedExchangeId: id,
  origin: 'https://app.example.test',
  method: 'GET',
  path: '/api/v1/directory/lookup',
  status: 200,
  ts: 1_796_169_600_000 + order * 500,
  actor: 'anon',
  credentialFingerprint: 'c'.repeat(64),
  requestBodyHash: 'b'.repeat(64),
  egressIp,
  requestHeaders: { 'x-forwarded-for': `${client}, 198.51.99.1, 198.51.99.2, 198.51.99.3` },
  responseHeaders: {
    'x-ratelimit-limit': '60',
    'x-ratelimit-remaining': String(remaining),
    'x-ratelimit-reset': '60',
  },
})

/** One true positive per kind of private socket: only the leftmost address changes, and it opens a fresh bucket. */
function xffSeeds(): FuzzFixture[] {
  return ['127.0.0.1', '10.0.0.2', 'fd00::5'].map(egressIp => {
    const [own, other] = ['198.51.98.7', '198.51.98.8']
    const input = {
      baseline: [
        armOf(egressIp, 'b1', 0, own, 59),
        armOf(egressIp, 'b2', 1, own, 58),
        armOf(egressIp, 'b3', 2, own, 57),
      ],
      spoofed: armOf(egressIp, 's1', 3, other, 59),
      spoofedFollowUp: armOf(egressIp, 's2', 4, other, 58),
      postSpoofControl: armOf(egressIp, 'c1', 5, own, 56),
    }
    const subject = { kind: 'oracle_input', oracle: XFF_ORACLE, input } as const
    return { fixture: `xff-fixed-tail#${egressIp}`, subject }
  })
}

const seeds = xffSeeds()
const FAMILY = CLEAN_TWIN_MUTATORS.filter(
  m => mutatorCategoryOf(m.name) === 'r305_eb_xff_trusted_tail',
)

test('no seed and no mutant of the family reaches a kernel verdict', () => {
  assert.equal(seeds.length, 3)
  assert.equal(FAMILY.length, Object.values(R305_EB_VARIANTS).flat().length)
  for (const { fixture, subject } of seeds) {
    assertXffCaseUnconfirmable(subject, fixture)
    for (const m of FAMILY) {
      const at = `${m.name}(${m.variant}) on ${fixture}`
      const r = m.mutate(subject)
      assert.ok(r.applied, `${at} did not apply`)
      assertXffCaseUnconfirmable(r.mutated, at)
    }
  }
})
