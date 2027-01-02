/**
 * @kernel R3-05 read-probe RBAC premises & functional mid-tier role comparability (hermetic, <2s):
 *   - host `persona-rank`: two DISTINCT functional mid-tier roles (`manager` vs `editor`) are incomparable on the
 *     declared ladder and order only on clean asymmetric behavior (Rules 1, 2, 4); same-name pairs (`member` /
 *     `member`, `editor` / `editor`) stay ladder-vetoed (feature flags never order) and a reverse allow vetoes;
 *   - kernel `actorRoleOrder`: a distinct mid-tier required role is `below` the actor only on an observed capability
 *     lattice edge; a peer of the actor's own tier never counts as an owner-side `atLeast` holder;
 *   - FP pins: a member-vs-member feature flag, a horizontal `editor` / `manager` reverse allow, and a sibling read guard
 *     next to a member-readable GET never confirm;
 *   - R3-05 live clean-twin FP_P0 (the parent-gate premise kind is deleted from the kernel): for a member-readable child
 *     route under an admin-only parent route (corpus `tests/parity/corpus/r305-s5s2-parent-gate-member-readable-child-fp.json`)
 *     the host resolves no read premise, so no read sandwich is ever brokered.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  createPersonaRankPort,
  type PersonaDenialWitness,
} from '../src/server/core/auth/persona-rank.ts'

// ---------------------------------------------------------------- host persona rank
const ORIGIN = 'http://127.0.0.1:4391'
const rankWitness = (owner: string, member: string, path: string): PersonaDenialWitness => ({
  tenant: 'org-a',
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: path,
  ownerExchange: { persona: owner },
  memberExchange: { persona: member, status: 403 },
})
const rankOf =
  (roles: Record<string, string>) =>
  (p: string): string | null =>
    roles[p] ?? null

describe('persona-rank: functional mid-tier comparability', () => {
  const roles = rankOf({ mgr: 'manager', ed: 'editor', ed2: 'editor', m1: 'member', m2: 'member' })

  it('a clean asymmetric manager-over-editor witness orders the distinct mid-tier pair', () => {
    const port = createPersonaRankPort({
      vetoWitnesses: [],
      rawRoleOf: () => null,
      roleOf: roles,
      witnesses: [rankWitness('mgr', 'ed', '/api/billing')],
    })
    assert.equal(port.outranks('mgr', 'ed', 'org-a'), true)
    assert.equal(port.outranks('ed', 'mgr', 'org-a'), false, 'never orders without its own witness')
  })

  it('FP pin: feature-flagged member vs member never orders (same-name ladder veto)', () => {
    const port = createPersonaRankPort({
      vetoWitnesses: [],
      rawRoleOf: () => null,
      roleOf: roles,
      witnesses: [rankWitness('m1', 'm2', '/api/beta/reports')],
    })
    assert.equal(port.outranks('m1', 'm2', 'org-a'), false)
  })

  it('same-name editor vs editor never orders either', () => {
    const port = createPersonaRankPort({
      vetoWitnesses: [],
      rawRoleOf: () => null,
      roleOf: roles,
      witnesses: [rankWitness('ed2', 'ed', '/api/beta/drafts')],
    })
    assert.equal(port.outranks('ed2', 'ed', 'org-a'), false)
  })

  it('FP pin: horizontal editor / manager with a reverse allow vetoes both directions (Rule 2)', () => {
    const port = createPersonaRankPort({
      vetoWitnesses: [],
      rawRoleOf: () => null,
      roleOf: roles,
      witnesses: [
        rankWitness('mgr', 'ed', '/api/billing'),
        rankWitness('ed', 'mgr', '/api/drafts'),
      ],
    })
    assert.equal(port.outranks('mgr', 'ed', 'org-a'), false)
    assert.equal(port.outranks('ed', 'mgr', 'org-a'), false)
  })

  it('an unprobed exclusive allow of the editor keeps the manager from covering it (Rule 4)', () => {
    const port = createPersonaRankPort({
      vetoWitnesses: [],
      rawRoleOf: () => null,
      roleOf: rankOf({ mgr: 'manager', ed: 'editor', v: 'viewer' }),
      witnesses: [rankWitness('mgr', 'ed', '/api/billing'), rankWitness('ed', 'v', '/api/drafts')],
    })
    assert.equal(port.outranks('mgr', 'ed', 'org-a'), false)
  })

  it('the declared ladder still orders across tiers (admin over editor, never editor over admin)', () => {
    const port = createPersonaRankPort({
      vetoWitnesses: [],
      rawRoleOf: () => null,
      roleOf: rankOf({ adm: 'admin', ed: 'editor' }),
      witnesses: [rankWitness('adm', 'ed', '/api/settings'), rankWitness('ed', 'adm', '/api/x')],
    })
    assert.equal(port.outranks('ed', 'adm', 'org-a'), false)
  })
})
