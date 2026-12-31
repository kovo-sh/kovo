/**
 * R3-05 restricted-field premise gate for `authority_twin_mass_assign` (defensive QA confirmation kernel).
 *
 * The authority twin proves a field is writable and persisted; the premise gate proves it is RESTRICTED. Runs every
 * `tests/parity/corpus/r3-05-mass-assign-*.json` `r305Pins` entry (rejecting FP variant + confirming clean twin)
 * against the real oracle and pins the premise path-template matcher.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  evaluateAuthorityTwinMassAssign,
  evaluateProtocolStateOracle,
  type AuthorityTwinMassAssignInput,
} from '../src/server/kernel/oracles/protocol-state.ts'
import { templateMatches } from '../src/server/kernel/oracles/protocol-state-mass-premise.ts'

const CORPUS_DIR = resolve(dirname(fileURLToPath(import.meta.url)), 'parity/corpus')

interface Pin {
  id: string
  side: 'fp' | 'tp'
  oracle: string
  expectedRejectedBy?: string
  input: AuthorityTwinMassAssignInput
}
interface R305Case {
  id: string
  side: string
  expected: { confirmed: boolean }
  covers: { files: string[] }
  r305Pins: Pin[]
}

const REQUIRED_SLUGS = [
  'elevated-editable-boolean',
  'lowpriv-editable-enum',
  'premise-field-mismatch',
  'premise-target-mismatch',
  'unverified-premise',
  'elevated-role-dependent',
  'same-tenant-ref',
  'unlock-before-benign',
  'writer-authority-mismatch',
  // Independent R3-05 Opus review bypass pins (multiplexed-op / param-alias, foreign-ref coercion, unlock decoys).
  'opus-multiplexed-op-alias',
  'opus-foreign-ref-coercion',
  'opus-unlock-decoy',
  'opus-benign-read-path',
  // BH69: uncited mutation inside the custody window (after readback / capability bracket) vetoes.
  'intervening-mutation',
  'window-straddle',
]

describe('r3-05 mass-assign premise corpus pins (@kernel)', () => {
  const cases: R305Case[] = readdirSync(CORPUS_DIR)
    .filter(f => f.startsWith('r3-05-mass-assign-') && f.endsWith('.json'))
    .sort()
    .map(f => JSON.parse(readFileSync(join(CORPUS_DIR, f), 'utf8')) as R305Case)

  it('ships every core rejecting FP pin with a confirming clean twin', () => {
    for (const slug of REQUIRED_SLUGS)
      assert.ok(
        cases.some(c => c.id === `r3-05-mass-assign-${slug}-fp`),
        `missing r3-05-mass-assign-${slug}-fp`,
      )
    for (const c of cases) {
      assert.equal(c.side, 'fp')
      assert.equal(c.expected.confirmed, false)
      assert.ok(c.covers.files.includes('src/server/kernel/oracles/protocol-state-mass-premise.ts'))
      assert.ok(
        c.r305Pins.some(p => p.side === 'fp') && c.r305Pins.some(p => p.side === 'tp'),
        c.id,
      )
    }
  })

  it('every FP pin rejects with its pinned rejectedBy and every clean twin confirms', () => {
    for (const c of cases) {
      for (const p of c.r305Pins) {
        const v = evaluateProtocolStateOracle(p as never)
        if (p.side === 'tp') {
          assert.equal(v.confirmed, true, `${c.id}/${p.id}: ${v.rejectedBy} ${v.reason}`)
          assert.equal(v.evidence.premiseKind, p.input.restrictedFieldPremise!.kind)
          assert.equal(v.evidence.writerPrivilege, p.input.writerAuthority!.privilege)
        } else assert.equal(v.rejectedBy, p.expectedRejectedBy, `${c.id}/${p.id}: ${v.reason}`)
      }
    }
  })

  it('a clean twin stripped of its premise or writer authority rejects (premise is mandatory)', () => {
    for (const c of cases) {
      const tp = c.r305Pins.find(p => p.side === 'tp')!.input
      const { restrictedFieldPremise: _p, ...noPremise } = tp
      const { writerAuthority: _w, ...noAuthority } = tp
      assert.equal(
        evaluateAuthorityTwinMassAssign(noPremise).rejectedBy,
        'authority_twin_mass_assign_restricted_premise_missing',
        c.id,
      )
      assert.equal(
        evaluateAuthorityTwinMassAssign(noAuthority).rejectedBy,
        'authority_twin_mass_assign_writer_authority_missing',
        c.id,
      )
    }
  })
})

describe('own primary id corpus pins (@kernel)', () => {
  const load = (id: string): R305Case =>
    JSON.parse(readFileSync(join(CORPUS_DIR, `${id}.json`), 'utf8')) as R305Case

  it('every own-id variant rejects and every foreign-id or non-identity twin confirms', () => {
    const fp = load('r305-mass-assign-own-id-fp')
    const tp = load('r305-mass-assign-own-id-cross-tenant-tp')
    assert.ok(fp.r305Pins.some(p => p.side === 'fp') && tp.r305Pins.length > 0)
    assert.ok(tp.r305Pins.every(p => p.side === 'tp'))
    for (const p of [...fp.r305Pins, ...tp.r305Pins]) {
      const v = evaluateProtocolStateOracle(p as never)
      assert.equal(v.confirmed, p.side === 'tp', `${p.id}: ${v.rejectedBy} ${v.reason}`)
      if (p.side === 'fp') assert.equal(v.rejectedBy, p.expectedRejectedBy, p.id)
    }
  })
})

describe('templateMatches (@kernel)', () => {
  it('matches one non-empty segment per template parameter, nothing else', () => {
    assert.equal(templateMatches('/api/pages/{id}', '/api/pages/7'), true)
    assert.equal(templateMatches('/api/pages/:id', '/api/pages/7/'), true)
    assert.equal(templateMatches('/api/pages/{id}', '/api/pages/7/history'), false)
    assert.equal(templateMatches('/api/pages/{id}', '/api/posts/7'), false)
    assert.equal(templateMatches('/api/pages/{id}', '/api/pages'), false)
    assert.equal(templateMatches('api/pages/{id}', '/api/pages/7'), false)
  })

  it('never binds a parameter segment a proxy / router could normalize onto another operation', () => {
    for (const seg of ['%2e%2e', '%2E.', '.%2e', '%2e', '..;', 'me;x', 'a%2Fb', 'a%5cb', 'a%00'])
      assert.equal(templateMatches('/api/pages/{id}/{tab}', `/api/pages/7/${seg}`), false, seg)
    assert.equal(templateMatches('/api/pages/{id}/{tab}', '/api/pages/7/history'), true)
  })
})
