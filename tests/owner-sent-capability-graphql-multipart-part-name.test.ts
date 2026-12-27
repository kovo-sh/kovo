/**
 * R3-05 P0 3eecb7ba2b (QA-7D42-B follow-up) @kernel: a multipart part's `Content-Disposition` field `name` is an argument
 * NAME only when the decoded args read it as one (a REST form field). A GraphQL multipart upload decodes to its operation
 * variables only, so a file part `name` (and its `map` key) is a plane principal_b chose that no decoded key carries: an
 * owner-chosen clone key sent there must keep feeding the owner-sent capability veto. Recall: the keyless clone and a
 * conventional part name still confirm. Rule 8: `presentOwnerGraphqlUploadPartNameKey` reproduces the class.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'

import { CLEAN_TWIN_MUTATORS, mutatorCategoryOf } from '../scripts/lib/clean-twin-mutator.mts'
import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import type { TenancyCanaryInput } from '../src/server/kernel/support/tenancy-types.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const PIN = 'tests/parity/corpus/r305-p0-owner-sent-graphql-upload-part-name-cd57cffa75e4-fp.json'
const FILE_BODY_PIN =
  'tests/parity/corpus/r305-p0-owner-sent-graphql-upload-file-body-3eecb7ba2b-fp.json'
const REST_PIN = 'tests/parity/corpus/r305-p0-owner-sent-multipart-filename-6d8a517d38b4-fp.json'
const load = (p: string): PinnedCorpusCase =>
  JSON.parse(readFileSync(p, 'utf8')) as PinnedCorpusCase
const KEY = 'ck_9Zp3Wq7Lm2Xv'
const CANARY = 'kovo_tc_5e8a1c3f9b7d4206a1e3c5b7d9f02468'
const pinBodies = (c: PinnedCorpusCase): Record<string, string> =>
  (c.tenancyPin as { rawRequestBodies: Record<string, string> }).rawRequestBodies
const withSetupBody = (c: PinnedCorpusCase, setup: string): PinnedCorpusCase => ({
  ...c,
  tenancyPin: { ...(c.tenancyPin as object), rawRequestBodies: { ...pinBodies(c), setup } },
})
/** The same round where neither clone presents the owner key: the vulnerable twin. */
const keyless = (c: PinnedCorpusCase): PinnedCorpusCase => ({
  ...c,
  exchanges: c.exchanges.map(e =>
    e.id === 'probe' || e.id === 'anonDerive' ? { ...e, requestJson: {} } : e,
  ),
})

describe('owner-sent capability veto: a GraphQL multipart part name is a principal_b-chosen plane @kernel', () => {
  it('rejects: owner key sent only as a GraphQL upload file part name, presented in the prober clone body', () => {
    const v = judgeRecordedTenancy(corpusTenancyInput(load(PIN)))
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })

  it('recall: the keyless clone and a conventional part name (`0`) both still confirm (now an open policy, Tier 2)', () => {
    const c = load(PIN)
    assert.equal(judgeRecordedTenancy(corpusTenancyInput(keyless(c))).rejectedBy, 'effect_policy_open')
    const numbered = withSetupBody(c, pinBodies(c).setup!.replaceAll(KEY, '0'))
    const v = judgeRecordedTenancy(corpusTenancyInput(numbered))
    assert.equal(v.rejectedBy, 'effect_policy_open', `${v.rejectedBy}: ${v.reason}`)
  })

  it('rejects: owner key sent only as GraphQL upload file CONTENT (part named `0`); the keyless clone still confirms (now an open policy, Tier 2)', () => {
    const c = load(FILE_BODY_PIN)
    const v = judgeRecordedTenancy(corpusTenancyInput(c))
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
    assert.equal(judgeRecordedTenancy(corpusTenancyInput(keyless(c))).rejectedBy, 'effect_policy_open')
  })

  it('rejects: a run-wide principal_b GraphQL upload naming its file part with the key (anchor carries no key)', () => {
    const c = load(PIN)
    const rest = load(REST_PIN)
    const setup = c.exchanges.find(e => e.id === 'setup')!
    const round: PinnedCorpusCase = {
      ...rest,
      exchanges: [...rest.exchanges, { ...setup, id: 'upload', pathAndQuery: '/graphql' }],
      tenancyPin: {
        ...(rest.tenancyPin as object),
        priorRunGrants: ['upload'],
        rawRequestBodies: {
          setup: pinBodies(rest).setup!.replace(`filename="${KEY}"`, 'filename="report.bin"'),
          upload: pinBodies(c).setup!,
        },
      },
    }
    const v = judgeRecordedTenancy(corpusTenancyInput(round))
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })

  it('clean-twin mutator presentOwnerGraphqlUploadPartNameKey: the confirmed twin becomes a rejected clean twin (now an open policy, Tier 2)', () => {
    const m = CLEAN_TWIN_MUTATORS.find(x => x.name === 'presentOwnerGraphqlUploadPartNameKey')
    assert.ok(m !== undefined)
    assert.equal(mutatorCategoryOf(m.name), 'owner_sent')
    const seed = load(REST_PIN)
    const jsonSeed = keyless({
      ...seed,
      exchanges: seed.exchanges.map(e =>
        e.id === 'setup'
          ? {
              ...e,
              requestHeaders: { 'content-type': 'application/json' },
              requestJson: { name: 'quarterly', body: CANARY },
            }
          : e,
      ),
      tenancyPin: { ...(seed.tenancyPin as object), rawRequestBodies: {} },
    })
    const input = corpusTenancyInput(jsonSeed) as TenancyCanaryInput
    const subject = { kind: 'oracle_input', oracle: 'tenancy_canary', input } as const
    assert.equal(evaluateFuzzSubject(subject).rejectedBy, 'effect_policy_open')
    const r = m.mutate(subject)
    assert.ok(r.applied, r.applied ? '' : r.reason)
    const v = evaluateFuzzSubject(r.mutated)
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'invalid_mode')
    const read = { ...subject, input: { ...input, mode: 'read' } } as const
    assert.equal(m.mutate(read).applied, false)
  })
})
