/**
 * R3-05 post-merge P0 be7201957292 (QA-7D42-B) @kernel: `MultipartPart.headerValues` feeds the owner-sent capability veto,
 * whose planes are verbatim wire text (`requestContainsLiteral` matches the prober's token exactly as sent). The envelope
 * decoder rebuilt each Content-Disposition parameter as `key=value` from `headerParams` (keys lower-cased, quoted values
 * unescaped), so an owner-chosen mixed-case key carried as a disposition parameter NAME was case-folded and a clean-twin
 * derived_copy confirmed. `headerValues` now keeps each parameter's verbatim wire segment. Rule 8: the
 * `presentOwnerMultipartParamNameKey` clean-twin mutator reproduces the class from a confirmed derived_copy subject.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'

import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import { CLEAN_TWIN_MUTATORS, mutatorCategoryOf } from '../scripts/lib/clean-twin-mutator.mts'
import type { TenancyCanaryInput } from '../src/server/kernel/support/tenancy-types.ts'
import { decodeMultipartEnvelope } from '../src/server/protocol/multipart-envelope.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const PIN =
  'tests/parity/corpus/r305-qa-7d42-b-owner-sent-multipart-param-name-case-be7201957292-fp.json'
const pinned = (): PinnedCorpusCase => JSON.parse(readFileSync(PIN, 'utf8')) as PinnedCorpusCase
const B = 'kovoVerbatimBoundary'

describe('P0 be7201957292: multipart part headerValues are verbatim wire segments @kernel', () => {
  it('keeps each disposition parameter verbatim (key case, quotes, escapes) plus its decoded value; drops only the field `name`', () => {
    const body =
      `--${B}\r\nContent-Disposition: form-data; NAME="f"; FileName="a\\"Bq9"; capKey7Qx=1\r\n` +
      `Content-Type: text/plain; Charset=UTF-8\r\n\r\nx\r\n--${B}--\r\n`
    const env = decodeMultipartEnvelope(`multipart/form-data; boundary=${B}`, body)
    assert.ok(env)
    const [part] = env.parts
    assert.equal(part?.name, 'f')
    assert.equal(part?.filename, 'a"Bq9')
    assert.deepEqual(part?.headerValues, [
      'form-data',
      'FileName="a\\"Bq9"',
      'a"Bq9',
      'capKey7Qx=1',
      '1',
      'Content-Type: text/plain; Charset=UTF-8',
    ])
  })

  it('the clone presenting an owner key sent as a mixed-case disposition parameter name rejects (0 FP)', () => {
    const v = judgeRecordedTenancy(corpusTenancyInput(pinned()))
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })

  it('the keyless cross-tenant clone of the same multipart-created template still confirms (recall kept) (now an open policy, Tier 2)', () => {
    const c = pinned()
    const twin = {
      ...c,
      exchanges: c.exchanges.map(e =>
        e.id === 'probe' || e.id === 'anonDerive' ? { ...e, requestJson: {} } : e,
      ),
    }
    const v = judgeRecordedTenancy(corpusTenancyInput(twin))
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })

  it('clean-twin mutator presentOwnerMultipartParamNameKey: the confirmed twin becomes a rejected clean twin (now an open policy, Tier 2)', () => {
    const m = CLEAN_TWIN_MUTATORS.find(x => x.name === 'presentOwnerMultipartParamNameKey')
    assert.ok(m !== undefined)
    assert.equal(mutatorCategoryOf(m.name), 'owner_sent')
    const seed = pinned()
    const jsonSeed: PinnedCorpusCase = {
      ...seed,
      exchanges: seed.exchanges.map(e =>
        e.id === 'setup'
          ? {
              ...e,
              requestHeaders: { 'content-type': 'application/json' },
              requestJson: { name: 'quarterly', body: 'kovo_tc_5e8a1c3f9b7d4206a1e3c5b7d9f02468' },
            }
          : e.id === 'probe' || e.id === 'anonDerive'
            ? { ...e, requestJson: {} }
            : e,
      ),
      tenancyPin: { ...(seed.tenancyPin as object), rawRequestBodies: {} },
    }
    const input = corpusTenancyInput(jsonSeed) as TenancyCanaryInput
    const subject = { kind: 'oracle_input', oracle: 'tenancy_canary', input } as const
    assert.equal(evaluateFuzzSubject(subject).rejectedBy, 'effect_policy_open')
    const r = m.mutate(subject)
    assert.ok(r.applied, r.applied ? '' : r.reason)
    const v = evaluateFuzzSubject(r.mutated)
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'invalid_mode')
  })
})
