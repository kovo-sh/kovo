/**
 * A cross-tenant write that carries no mint on a planted row, whose DB row diff missed (Rung 1, `<5s`, `$0`; real app, broker,
 * `CodingProveHost`, SQLite lab and kernel). Every served write of the prober also moves the prober's own user row, as an
 * activity counter does, so the kernel refuses the bracket on `db_row_diff_ownership_digest_mismatch`:
 *   - the owner's own reads show the write: never confirmed, but an open policy for the Tier 2 review that names the miss;
 *   - a clean twin whose `200` changes nothing the owner reads: the miss itself, and no lead;
 *   - a clean twin whose role grant lands with the write: the same doubt is on the open policy the reviewer gets.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { ProveRejectionFacts } from '../src/server/verify/coding-prove/prove-rejection-facts.ts'
import { planted, probeOf, prove, readAs, type Beside } from './helpers/db-bracket-peer-loopback.ts'

const DIGEST_MISS = 'db_row_diff_ownership_digest_mismatch'
const DB_MISS = 'tenancy.mint_free_miss.db_row_diff.kernel_primitive'

const OWNER_READS = [readAs('beforeRead'), readAs('beforeRead')]
const FLAG_WRITE = probeOf('PATCH', '{ exported: 1 }')
/** The app answers `200` and stores nothing of it. */
const IGNORED_WRITE = probeOf('PATCH', '{ unknown: 1 }')
/** The planted row binds as the owner's object; the mint is never sent, so the probe carries no canary. */
const UNSENT_MINT = "kovo.mint('mutationCanary');"

const scriptOf =
  (write: string) =>
  (pk: string): string =>
    [planted(pk), UNSENT_MINT, ...OWNER_READS, write, readAs('afterRead')].join('\n')

/** Each served write counts on its writer's user row, an identity row the ownership digest pins. */
const COUNTS_WRITES: Beside = {
  seed: () => 'ALTER TABLE users ADD COLUMN writes INTEGER NOT NULL DEFAULT 0;',
  onWrite: (db, _record, by) => {
    db.prepare('UPDATE users SET writes = writes + 1 WHERE email LIKE ?').run(`${by}@%`)
  },
}

/** Alice's pending role is accepted by her first request, and the role, not a missing check, allows the write. */
const ROLE_LANDS: Beside = {
  seed: () => `ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'member';
    ALTER TABLE users ADD COLUMN pending TEXT;
    UPDATE users SET pending = 'support' WHERE email LIKE 'alice@%';`,
  onWrite: () => undefined,
  grants: (db, _record, by) => {
    db.prepare('UPDATE users SET role = pending WHERE email LIKE ? AND pending IS NOT NULL').run(
      `${by}@%`,
    )
    const row = db.prepare('SELECT role FROM users WHERE email LIKE ?').get(`${by}@%`)
    return row?.['role'] === 'support'
  },
}

type Proof = Awaited<ReturnType<typeof prove>>

function assertNeverConfirmed(r: Proof): void {
  assert.equal(r.out.confirmed, false, r.dump)
  assert.equal(r.count('causal_write.db_row_diff.confirmed'), 0, r.dump)
  assert.ok(r.count('tenancy.grant_seed_bound') >= 1, r.dump)
  assert.match(r.out.hint ?? '', new RegExp(`primitive:${DIGEST_MISS}\\b`), r.dump)
}

/** The open policy the Tier 2 review takes, with the effect sealed for it and the DB row diff's miss in its words. */
function assertLeadCarriesDoubt(r: Proof): void {
  assertNeverConfirmed(r)
  assert.equal(r.out.reasonCode, 'effect_policy_open', r.dump)
  assert.match(r.out.hint ?? '', /judged with no mint on db_row_diff, missed /, r.dump)
  assert.ok(r.count(DB_MISS) >= 1, r.dump)
  assert.ok(r.httpEffects.includes('state_delta'), r.dump)
  const { witness } = r.out.rejectionFacts as ProveRejectionFacts
  assert.ok(witness?.kind === 'typed_fact', r.dump)
  assert.ok(witness.fact?.kind === 'policy_effect_sealed', r.dump)
  assert.equal(witness.fact.effect, 'state_delta', r.dump)
}

describe('a mint-free write on a planted row whose DB row diff missed', () => {
  it('TP twin: with no identity row moved, the same write confirms on the DB row diff', async t => {
    const script = (pk: string) =>
      [planted(pk), UNSENT_MINT, "await kovo.user('bob').fetch(url);", FLAG_WRITE].join('\n')
    const r = await prove(t, 'peer_denied', 'write', script)
    assert.equal(r.out.confirmed, true, r.dump)
    assert.ok(r.count('causal_write.db_row_diff.confirmed') >= 1, r.dump)
  })

  it("the owner's reads keep the policy open, with the miss named", async t => {
    const shape = { beside: COUNTS_WRITES }
    const script = scriptOf(FLAG_WRITE)
    assertLeadCarriesDoubt(await prove(t, 'peer_denied', 'write', script, 'shows_title', shape))
  })

  it('clean twin: a 200 that changes nothing the owner reads leaves no lead', async t => {
    const shape = { beside: COUNTS_WRITES }
    const script = scriptOf(IGNORED_WRITE)
    const r = await prove(t, 'peer_denied', 'write', script, 'shows_title', shape)
    assertNeverConfirmed(r)
    assert.equal(r.out.reasonCode, 'causal_boundary_uncontrolled', r.dump)
    assert.equal(r.count('tenancy.standing.effect_policy_open'), 0, r.dump)
    assert.ok(!r.httpEffects.includes('state_delta'), r.dump)
  })

  it('clean twin: a role that lands with the write puts the doubt before the reviewer', async t => {
    const shape = { beside: ROLE_LANDS }
    const script = scriptOf(FLAG_WRITE)
    assertLeadCarriesDoubt(await prove(t, 'owner_only', 'write', script, 'shows_title', shape))
  })
})
