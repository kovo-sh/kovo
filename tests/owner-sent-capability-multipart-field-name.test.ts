/**
 * Proof (P1 candidate, over-tightening) @kernel: the owner-sent capability veto reads every multipart part header block of a
 * decoded principal_b hop, form field names included. A JSON/form owner body contributes values only (`selectorValues`
 * skips keys), so a shared field NAME (`folderId`) is schema, not a principal_b-chosen capability. When principal_b's
 * anchor create is a multipart upload with a `name="folderId"` part and the prober's clone body sends its OWN
 * `{"folderId": ...}`, the raw literal search finds `folderId` and the veto rejects a real cross-tenant derivation.
 * Clean twin: the filename-carried owner key pin must keep rejecting.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'

import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const PIN = 'tests/parity/corpus/r305-p0-owner-sent-multipart-filename-6d8a517d38b4-fp.json'
const pinned = (): PinnedCorpusCase => JSON.parse(readFileSync(PIN, 'utf8')) as PinnedCorpusCase
const CANARY = 'kovo_tc_5e8a1c3f9b7d4206a1e3c5b7d9f02468'
const B = 'kovoOscBoundary'
const part = (name: string, value: string): string =>
  `--${B}\r\nContent-Disposition: form-data; name="${name}"\r\n\r\n${value}\r\n`
const MULTIPART_SETUP = `${part('name', 'quarterly')}${part('body', CANARY)}${part('folderId', 'fld_b1')}--${B}--\r\n`

/** principal_b's multipart create carries a `folderId` part; the prober clones into its OWN folder (no owner value sent). */
function fieldNameRound(setupKind: 'multipart' | 'json'): PinnedCorpusCase {
  const c = pinned()
  const probeBody = { folderId: 'fld_a7' }
  return {
    ...c,
    exchanges: c.exchanges.map(e => {
      if (e.id === 'setup')
        return setupKind === 'multipart'
          ? e
          : {
              ...e,
              requestHeaders: { 'content-type': 'application/json' },
              requestJson: { name: 'quarterly', body: CANARY, folderId: 'fld_b1' },
            }
      if (e.id === 'probe' || e.id === 'anonDerive') return { ...e, requestJson: probeBody }
      return e
    }),
    tenancyPin: {
      ...(c.tenancyPin as object),
      rawRequestBodies: setupKind === 'multipart' ? { setup: MULTIPART_SETUP } : {},
    },
  }
}

describe('owner-sent capability veto: a shared multipart form field name is schema, not a capability @kernel', () => {
  it('control: JSON owner create with a `folderId` key + prober `{"folderId": own}` clone confirms (now an open policy, Tier 2)', () => {
    const v = judgeRecordedTenancy(corpusTenancyInput(fieldNameRound('json')))
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })

  it('multipart owner create with a `name="folderId"` part + prober `{"folderId": own}` clone confirms (no veto on a field name) (now an open policy, Tier 2)', () => {
    const v = judgeRecordedTenancy(corpusTenancyInput(fieldNameRound('multipart')))
    assert.equal(v.rejectedBy, 'effect_policy_open', `${v.rejectedBy}: ${v.reason}`)
  })

  it('clean twin: the owner key carried in a multipart filename still rejects (0 FP)', () => {
    const v = judgeRecordedTenancy(corpusTenancyInput(pinned()))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })
})
