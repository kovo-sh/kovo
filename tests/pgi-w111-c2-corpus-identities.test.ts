/**
 * PGI W1.11-C2: explicit per-persona `identities` on tenancy corpus pins. Rung-1 (<5s, zero LLM), read-only over
 * `tests/parity/corpus/*.json`:
 *   1. every inline tenancy pin with an authenticated probe declares the probe persona's identities, and its replay input
 *      carries them as an attested `runGrantCustody.identity` for exactly that persona;
 *   2. every `identities` key names a persona the case declares (never a stray or body-derived principal);
 *   3. a pin without an entry (or an anonymous probe) stays `unattested`, and the vault is always `unattested`;
 *   4. the pin validator refuses an empty or blank identity list (fail closed).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  corpusTenancyInput,
  loadInlineTenancyCorpus,
  type PinnedCorpusCase,
} from './helpers/ep-corpus-tenancy-input.ts'
import { pinRunGrantCustody, resolveTenancyPin } from './helpers/parity-tenancy-pin.ts'

const corpus = loadInlineTenancyCorpus()
const probePersona = (c: PinnedCorpusCase): string | null =>
  c.exchanges.find(e => e.arm === 'probe')?.persona ?? null

describe('PGI W1.11-C2: corpus pins declare explicit per-persona identities', () => {
  it('every authenticated-probe pin replays an attested identity for its probe persona', () => {
    const authenticated = corpus.filter(c => probePersona(c) !== null)
    assert.ok(authenticated.length > 0, 'no authenticated tenancy pins')
    for (const c of authenticated) {
      const persona = probePersona(c)!
      const declared = resolveTenancyPin(c).identities?.[persona]
      assert.ok(
        declared && declared.length > 0,
        `${c.id}: no identities for probe persona ${persona}`,
      )
      const { identity, vault } = corpusTenancyInput(c).runGrantCustody
      assert.equal(vault.kind, 'unattested', `${c.id}: corpus vault must stay unattested`)
      assert.ok(identity.kind === 'attested', `${c.id}: identity must be attested`)
      assert.equal(identity.persona, persona)
      assert.deepEqual([...identity.identities], [...declared])
    }
  })

  it('every identities key names a declared persona', () => {
    for (const c of corpus) {
      const handles = new Set(c.personas.map(p => p.handle))
      for (const k of Object.keys(resolveTenancyPin(c).identities ?? {}))
        assert.ok(handles.has(k), `${c.id}: identities names undeclared persona ${k}`)
    }
  })

  it('a missing entry or an anonymous probe stays unattested (fail closed)', () => {
    assert.deepEqual(pinRunGrantCustody({}, 'member_b').identity, {
      kind: 'unattested',
      persona: 'member_b',
    })
    assert.deepEqual(
      pinRunGrantCustody({ identities: { owner_a: ['owner_a'] } }, 'member_b').identity,
      {
        kind: 'unattested',
        persona: 'member_b',
      },
    )
    assert.equal(
      pinRunGrantCustody({ identities: { owner_a: ['owner_a'] } }, null).identity.kind,
      'unattested',
    )
    for (const c of corpus.filter(x => probePersona(x) === null))
      assert.equal(corpusTenancyInput(c).runGrantCustody.identity.kind, 'unattested', c.id)
  })

  it('the pin validator refuses an empty or blank identity list', () => {
    for (const bad of [
      { member_b: [] },
      { member_b: [' '] },
      { member_b: 'member_b' },
      ['member_b'],
    ])
      assert.throws(
        () => resolveTenancyPin({ id: 'c2-bad', tenancyPin: { mode: 'read', identities: bad } }),
        /tenancyPin\.identities/,
      )
  })
})
