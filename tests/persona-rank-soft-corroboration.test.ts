/**
 * Rung-1 (<5s) pins: unproven `softCorroboration` ledger pairs (both sides 2xx, emitted in BOTH orientations) never
 * enter the persona order (`core/auth/persona-rank.ts`), so they cannot cancel a real asymmetric 403 denial pair via
 * the direct-pair veto; a genuinely mutual pair of REAL denials still vetoes dominance (0 FP preserved).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  createPersonaRankPort,
  type PersonaDenialWitness,
} from '../src/server/core/auth/persona-rank.ts'

const TENANT = 'tenant-a'
const roles: Record<string, string> = { owner: 'owner', guest: 'guest', rev: 'clinical_reviewer' }
const roleOf = (p: string): string | null => roles[p] ?? null

const real = (owner: string, member: string, path: string): PersonaDenialWitness => ({
  tenant: TENANT,
  origin: 'http://127.0.0.1:9',
  method: 'PATCH',
  pathAndQuery: path,
  ownerExchange: { persona: owner },
  memberExchange: { persona: member },
})
const soft = (owner: string, member: string, path: string): PersonaDenialWitness => ({
  ...real(owner, member, path),
  softCorroboration: [{ persona: owner }, { persona: member }],
})
/** The ledger's shape: every soft candidate in both orientations. */
const bidirectionalSoft = (a: string, b: string, path: string): PersonaDenialWitness[] => [
  soft(a, b, path),
  soft(b, a, path),
]

describe('persona order: soft corroboration never cancels real denial dominance', () => {
  it('bidirectional soft pairs leave a real asymmetric 403 pair ordering owner over guest', () => {
    const port = createPersonaRankPort({
      rawRoleOf: () => null,
      verifiedSoftWitnesses: [],
      roleOf,
      witnesses: [
        real('owner', 'guest', '/api/settings'),
        ...bidirectionalSoft('owner', 'guest', '/api/docs/1'),
      ],
    })
    assert.equal(port.outranks('owner', 'guest', TENANT), true)
    assert.equal(port.outranks('guest', 'owner', TENANT), false)
  })

  it('soft pairs alone never promote, nor feed the opaque-side coverage check', () => {
    const softOnly = createPersonaRankPort({
      rawRoleOf: () => null,
      verifiedSoftWitnesses: [],
      roleOf,
      witnesses: bidirectionalSoft('owner', 'guest', '/api/docs/1'),
    })
    assert.equal(softOnly.outranks('owner', 'guest', TENANT), false)
    assert.equal(softOnly.outranks('guest', 'owner', TENANT), false)
    // Opaque `rev`: a soft guest-side allow must not count as guest coverage rev lacks, nor as rev coverage.
    const opaque = createPersonaRankPort({
      rawRoleOf: () => null,
      verifiedSoftWitnesses: [],
      roleOf,
      witnesses: [real('rev', 'guest', '/api/a'), ...bidirectionalSoft('guest', 'rev', '/api/b')],
    })
    assert.equal(opaque.outranks('rev', 'guest', TENANT), true)
    assert.equal(opaque.outranks('guest', 'rev', TENANT), false)
  })

  it('genuinely mutual REAL denials still veto dominance in both directions', () => {
    const port = createPersonaRankPort({
      rawRoleOf: () => null,
      verifiedSoftWitnesses: [],
      roleOf,
      witnesses: [
        real('owner', 'guest', '/api/settings'),
        real('guest', 'owner', '/api/inbox'),
        ...bidirectionalSoft('owner', 'guest', '/api/docs/1'),
      ],
    })
    assert.equal(port.outranks('owner', 'guest', TENANT), false)
    assert.equal(port.outranks('guest', 'owner', TENANT), false)
  })
})
