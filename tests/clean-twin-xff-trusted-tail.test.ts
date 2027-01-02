/**
 * @kernel Family EB (`scripts/lib/clean-twin-mutators-r305-eb-xff-trusted-tail.mts`): a forwarded-address quota reset whose
 * fixed trailing hops a safe app would skip as private, or that were written in two spellings. Every mutant of a
 * confirming round must reject. The shared fuzzer has no lane for this oracle, so this suite is the family's only replay.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import {
  CLEAN_TWIN_MUTATORS,
  mutatorCategoryOf,
  type FuzzFixture,
  type FuzzVerdict,
} from '../scripts/lib/clean-twin-mutator.mts'
import {
  R305_EB_VARIANTS,
  XFF_ORACLE,
} from '../scripts/lib/clean-twin-mutators-r305-eb-xff-trusted-tail.mts'
import type { FuzzSubject } from '../scripts/lib/clean-twin-subject.mts'
import {
  createHostVerifiedExchangeWitness,
  evaluateXffRateLimitBypass,
  type XffRateLimitBypassInput,
  type XffRateLimitExchange,
} from '../src/server/kernel/oracles/xff-ratelimit-bypass.ts'

/** An `XffRateLimitExchange` without its host witness, whose brand no JSON-plain subject can carry. */
type PlainArm = Omit<XffRateLimitExchange, 'hostWitness'>
interface PlainRound {
  readonly baseline: readonly PlainArm[]
  readonly spoofed: PlainArm
  readonly spoofedFollowUp: PlainArm
  readonly postSpoofControl: PlainArm
}

/** The kernel's verdict on a plain round, each arm under a fresh host witness of its own exchange id. */
function judgeXffRound(round: PlainRound): FuzzVerdict {
  const arm = (ex: PlainArm): XffRateLimitExchange => ({
    ...ex,
    hostWitness: createHostVerifiedExchangeWitness(
      String(ex.signedExchangeId),
      'broker_transcript',
      'a'.repeat(64),
    ),
  })
  const input: XffRateLimitBypassInput = {
    baseline: round.baseline.map(arm),
    spoofed: arm(round.spoofed),
    spoofedFollowUp: arm(round.spoofedFollowUp),
    postSpoofControl: arm(round.postSpoofControl),
  }
  const v = evaluateXffRateLimitBypass(input)
  return { confirmed: v.confirmed, rejectedBy: v.rejectedBy }
}

/** One arm of a seed: `client` is the address before the fixed tail, `remaining` what is left of its quota. */
const armOf = (
  egressIp: string,
  id: string,
  order: number,
  client: string,
  remaining: number,
): PlainArm => ({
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
    const input: PlainRound = {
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
const judge = (s: FuzzSubject): FuzzVerdict => {
  assert.ok(s.kind === 'oracle_input' && s.oracle === XFF_ORACLE)
  return judgeXffRound(s.input as PlainRound)
}

test('every seed confirms unmutated', () => {
  assert.equal(seeds.length, 3)
  for (const { fixture, subject } of seeds) assert.equal(judge(subject).confirmed, true, fixture)
})

test('every variant applies and is rejected by the private-socket guard', () => {
  assert.equal(FAMILY.length, Object.values(R305_EB_VARIANTS).flat().length)
  for (const { fixture, subject } of seeds)
    for (const m of FAMILY) {
      const at = `${m.name}(${m.variant}) on ${fixture}`
      const r = m.mutate(subject)
      assert.ok(r.applied, `${at} did not apply`)
      const verdict = judge(r.mutated)
      assert.deepEqual(
        [verdict.confirmed, verdict.rejectedBy],
        [false, 'xff_private_egress_untrusted_proxy_chain'],
        at,
      )
    }
})
