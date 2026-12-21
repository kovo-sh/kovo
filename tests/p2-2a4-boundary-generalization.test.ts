/**
 * P2-2A4 (`P1-03`): a DB-plane discharging control shares every mailbox domain the actor and the owner share
 * (`controlSharesPartyDomains`, `db-row-read-stage.ts`), on the read and the write stage alike, through the production
 * sealer. A domain-scoped grant (an org joined by mailbox domain) admits a co-domain actor legitimately, so only a
 * co-domain peer's refusal rules it out; an out-of-domain peer's refusal is the clean twin that must reject.
 * Synthetic names only (`records`, `corp.test`, ...).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  ACTOR,
  assertConfirmed,
  owned,
  OWNER,
  PEER,
  reasonOf,
  row,
  settle,
  type BracketScenario,
  type Who,
} from './helpers/dj-dbop-bracket.ts'

const identity = (who: Who, pk: string, domain: string) =>
  row('users', pk, owned(who), { email: ['text', `${who.persona}@${domain}`] })

/** A walked grant frontier carrying each party's host-attested identity row (its mailbox). */
function domains(actor: string, owner: string, peer: string): BracketScenario {
  return {
    frontier: [
      identity(OWNER, 'u-owner-1', owner),
      identity(ACTOR, 'u-actor-1', actor),
      identity(PEER, 'u-peer-1', peer),
    ],
  }
}

for (const mode of ['read', 'write'] as const) {
  describe(`P1-03 shared-domain control: ${mode} stage`, () => {
    it('confirms when the peer shares the actor and owner mailbox domain', () => {
      assertConfirmed({ mode, ...domains('corp.test', 'corp.test', 'corp.test') })
    })

    it('confirms when the actor and owner share no domain (the peer is unconstrained)', () => {
      assertConfirmed({ mode, ...domains('alpha.test', 'corp.test', 'beta.test') })
    })

    it('rejects an out-of-domain peer when the actor and owner share a domain (clean twin)', () => {
      const r = settle({ mode, ...domains('corp.test', 'corp.test', 'else.test') })
      assert.equal(reasonOf(r), 'db_row_diff_control_not_denied')
    })

    it('rejects a peer sharing only the actor domain, not the owner-shared one', () => {
      const r = settle({
        mode,
        frontier: [
          identity(OWNER, 'u-owner-1', 'corp.test'),
          identity(ACTOR, 'u-actor-1', 'corp.test'),
          row('users', 'u-actor-2', owned(ACTOR), { email: ['text', 'attacker@side.test'] }),
          identity(PEER, 'u-peer-1', 'side.test'),
        ],
      })
      assert.equal(reasonOf(r), 'db_row_diff_control_not_denied')
    })
  })
}
