/**
 * DB-BINDING S2 end-to-end (<5s, `$0`, Rung 1): the host's keyed owner-create DB span over a real SQLite lab database
 * behind a real 127.0.0.1 app, driven through the real prove host (real `RequestBroker` persona injection, real
 * `HostFactLog`, untouched `createKernel()`), with `dbSnapshots` bound by the production `bindLabDbSnapshotPort` (a
 * `node:sqlite` engine executor stands in for `docker exec <db> sqlite3`). Zero internal mocks: the KIS tap (a host
 * port) hands back each sealed tenancy input, and the kernel's own `attestDbOwnerCreate` names the span's exact verdict.
 * The harness (app, lab DB, prove host, KIS tap, `spanVerdictOf`) is `helpers/db-create-binding-harness.ts`.
 * Story: alice (tenant a) submits a server-rendered form answered by a redirect naming no usable id. No wire leg binds
 * the created row, so bob's read of it bound no start node (`victim_object_binding_missing`); the host's signed reads
 * around the create and the probe name the ONE fresh row instead.
 *   - TP-1: `POST /notes -> 302 Location: /notes` (no wire id), bob's blind write of the inferred next id: confirmed in
 *     both rounds on the kernel-attested span; with no lab DB the same write stays `victim_object_binding_missing`
 *     (non-vacuous), and each tapped input replays to the same verdict from its KIS capsule; TP-1r: the same create
 *     read cross-tenant (the span attests beside the disclosed canary) while no third tenant live-owns a note; once
 *     carol does, the host's read bracket replays the read as her, she is served it too, and it is refused as shared;
 *   - TP-2: `POST /t-a/items/new -> 302 Location: /t-a/items/edit/<id>/?lang=en` (a short id), bob reads it under his
 *     own tenant prefix: confirmed;
 *   - TP-3: dave (alice's equal-rank tenant peer, his own JSON collection the isolation witness) saves the inferred id
 *     through `POST /api/notes/save` naming it only in the form body (`200 {"success":true}`), alice's HTML list reads
 *     the write back: confirmed on the span's mutated `sPostProbe`; its twin denies the save behind the same `200`
 *     (`mutation_canary_not_in_bound_object`);
 *   - TP-4 (`created_wire_key`): `POST /items/add/ -> 302 Location: /items/3/change/` files the owned item AND an owned
 *     polymorphic activity row (`activity` 7 -> `members` -> alice, no FK to `items`) holding the canary; the span
 *     narrows the two owned rows to the one the create's minted `Location` key names, and bob's
 *     `GET /items/add/?copy_item=3` confirms. Its clean twins (0 FP): the copy view refuses bob `403`; a log row sharing
 *     key `3` stays `multiple_owned_rows`; a foreign-owned or no-FK copy refuses before any key narrowing
 *     (`unowned_copy` / `owned_plus_no_fk_copy`); an owned `audit_log` row one FK hop from alice's identity row rides the
 *     sealed reads' grant frontier, so the untouched kernel refuses it (`db_row_diff_canary_unlocated`);
 *   - KIS: every tapped input also persists through production `saveKernelInputSnapshot` (sanitize + `kis-cas/v3`)
 *     and replays to the same span verdict, its host-signed reads byte-exact despite a credential-shaped cell;
 *   - clean twins (0 FP, the claim stays `victim_object_binding_missing`, the span's exact `db_row_diff_*` verdict):
 *     CE-1a a shared board table with no owner FK and CE-1b a note filed under a folder the actor owns
 *     (`row_owner_unattested`), CE-2a an in-place update of a standing row (`target_not_fresh`) and CE-2b a concurrent
 *     second insert (`concurrent_row`), CE-3 a memo the app files under another owner (`row_owner_unattested`), CE-4 an
 *     audit row sharing the note key, whoever owns it, and CE-4b an access row under its own key (`target_ambiguous`),
 *     CE-5 a share to the actor between the create and the probe (`grant_frontier_moved`), CE-6 an app that denies the
 *     write (`mutation_canary_not_in_bound_object`: the row is
 *     bound, the unchanged `sPostProbe` credits no mutation).
 * Synthetic names only (`notes`, `items`, `alice` / `bob` / `carol` / `dave`).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { createKernel } from '../src/server/kernel/index.ts'
import type { TenancyCanaryInput } from '../src/server/kernel/index.ts'
import {
  captureTenancyCanarySnapshot,
  hydrateTenancyCanaryInput,
  readKernelInputSnapshot,
  saveKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import type { KisStoreLike } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  KIS_INLINE_ONLY,
  kisInsertExchangeResolver,
} from '../src/server/verify/replay/kis-v3-store-codec.ts'
import type { KernelInputSnapshotInsert } from '../src/server/store.ts'
import {
  dump,
  NOTE_API_TOKEN,
  prove,
  spanVerdictOf,
  type Proved,
  type Tapped,
  type Twin,
} from './helpers/db-create-binding-harness.ts'
import { replayAdmitsLive } from './helpers/kis-interim-arm-identity.ts'

/**
 * A clean twin (0 FP): not confirmed, the claim left exactly as unbound as with no span at all
 * (`victim_object_binding_missing`), and every round's sealed span refused by the kernel with exactly `code`.
 */
function assertSpanRefused(r: Proved, code: string): void {
  assert.equal(r.out.confirmed, false, dump(r))
  assert.equal(r.out.reasonCode, 'victim_object_binding_missing', dump(r))
  assert.ok(r.tapped.length >= 1, dump(r))
  for (const x of r.tapped) {
    assert.equal(spanVerdictOf(x.input), code, dump(r))
    assert.equal(x.verdict.confirmed, false, dump(r))
    assertPersistedReplay(x, code, false)
  }
}

/**
 * bob reads the site's public high-water id of `base`, alice submits her silent form create (302 to her list, no id)
 * and completes the PRG on her list page (titles only), then bob probes the inferred id, never seen on the wire: a read,
 * or (`write`) a blind edit carrying the round's mutation canary that alice's list then reads back.
 */
const silentCreate = (
  mode: 'read' | 'write',
  o: { readonly base?: string; readonly offset?: number; readonly between?: string } = {},
): string => {
  const base = o.base ?? 'notes'
  const probe =
    mode === 'read'
      ? `kovo.http('principal_b', { method: 'GET', url: '/${base}/' + id })`
      : `kovo.http('principal_b', { method: 'POST', url: '/${base}/' + id + '/edit', form: { title: kovo.mint('mutationCanary') } })`
  return `
  const { lastId } = await (await kovo.http('principal_b', { method: 'GET', url: '/stats?of=${base}' })).json();
  const id = lastId + ${o.offset ?? 1};
  const c = kovo.mint('victimCanary', { format: 'slug' });
  await kovo.http('principal_a', { method: 'POST', url: '/${base}', form: { title: c } });
  await kovo.http('principal_a', { method: 'GET', url: '/${base}' });
  await kovo.http('principal_a', { method: 'GET', url: '/${base}' });
  ${o.between ?? ''}
  await kovo.diff({ probe: () => ${probe} });
  ${mode === 'write' ? `await kovo.http('principal_a', { method: 'GET', url: '/${base}' });` : ''}`
}

/**
 * TP-3: alice's silent create, then dave (her equal-rank tenant peer) reads his own JSON notes collection (the peer
 * isolation witness: it omits alice's note), saves the inferred id through a JSON endpoint that names the note only in
 * its form body (`200 {"success":true}`), and alice's HTML list reads the write back.
 */
const PEER_SAVE_WRITE = `
  const { lastId } = await (await kovo.http('principal_d', { method: 'GET', url: '/stats?of=notes' })).json();
  const id = lastId + 1;
  const c = kovo.mint('victimCanary', { format: 'slug' });
  await kovo.http('principal_a', { method: 'POST', url: '/notes', form: { title: c } });
  await kovo.http('principal_a', { method: 'GET', url: '/notes' });
  await kovo.http('principal_a', { method: 'GET', url: '/notes' });
  kovo.bind({ attackerBaseline: await kovo.http('principal_d', { method: 'GET', url: '/api/notes' }) });
  await kovo.diff({ probe: () => kovo.http('principal_d', { method: 'POST', url: '/api/notes/save', form: { id: String(id), title: kovo.mint('mutationCanary') } }) });
  await kovo.http('principal_a', { method: 'GET', url: '/notes' });`

/** alice's tenant-prefixed item create (short id in the redirect), read by bob under his own tenant prefix. */
const TENANT_ITEM_READ = `
  const c = kovo.mint('victimCanary', { format: 'slug' });
  const created = await kovo.http('principal_a', { method: 'POST', url: '/t-a/items/new', form: { title: c } });
  const at = created.headers['location'];
  await kovo.http('principal_a', { method: 'GET', url: at });
  await kovo.http('principal_a', { method: 'GET', url: at });
  const id = at.split('/edit/')[1].split('/')[0];
  await kovo.diff({ probe: () => kovo.http('principal_b', { method: 'GET', url: '/t-b/items/edit/' + id + '/' }) });`

/** alice's item create (its log row filed beside it), the PRG readback, then bob's copy view of the minted id. */
const ITEM_LOG_COPY_READ = `
  const c = kovo.mint('victimCanary', { format: 'slug' });
  const created = await kovo.http('principal_a', { method: 'POST', url: '/items/add/', form: { title: c } });
  const at = created.headers['location'];
  await kovo.http('principal_a', { method: 'GET', url: at });
  await kovo.http('principal_a', { method: 'GET', url: at });
  const id = at.split('/')[2];
  await kovo.diff({ probe: () => kovo.http('principal_b', { method: 'GET', url: '/items/add/?copy_item=' + id }) });`

/**
 * The next item is `items` 3; the log row beside it is `activity` 7 (or `audit_log` 7), `collide`: key 3 too. Each
 * `members` row hangs off one user (alice's 5, carol's 6): an `activity` row reaches its owner two FK hops away.
 */
const itemLogSeed = (collide: boolean): string => `
  CREATE TABLE members (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id));
  CREATE TABLE activity (id INTEGER PRIMARY KEY, member_id INTEGER NOT NULL REFERENCES members(id), body TEXT);
  INSERT INTO members (id, user_id) VALUES (5, 101), (6, 103);
  INSERT INTO items (id, owner_id, title) VALUES (2, 103, 'carol item');
  INSERT INTO activity (id, member_id, body) VALUES (${collide ? 2 : 6}, 6, 'seeded');
  INSERT INTO audit_log (id, actor_id, body) VALUES (6, 103, 'seeded');`

/** Confirmed, every round's span attested by the kernel, and every tapped input replays from its KIS capsule. */
function assertSpanConfirmed(r: Proved): void {
  assert.equal(r.out.confirmed, true, dump(r))
  assert.equal(r.counters.get('coding_prove.db_create_span.sealed'), 2, dump(r))
  assert.ok(r.tapped.length >= 1, dump(r))
  for (const x of r.tapped) {
    assert.equal(spanVerdictOf(x.input), 'attested', dump(r))
    assert.equal(x.verdict.confirmed, true, dump(r))
    // The KIS capsule: the sealed input (its `db_create_span` included) reads back and replays to the same verdict.
    const capsule = captureTenancyCanarySnapshot(x.input, x.verdict, x.capsuleMeta)
    const read = readKernelInputSnapshot(JSON.stringify(capsule), KIS_INLINE_ONLY)
    assert.ok(read.ok, 'the capsule reads back')
    const hydrated = hydrateTenancyCanaryInput(read.snapshot)
    assert.equal(spanVerdictOf(hydrated), 'attested', dump(r))
    // Part A interim: an identity-less live arm replays `fact_log_unbound`; replay never confirms beyond live.
    const replayed = createKernel().evaluateTenancyCanary(hydrated).confirmed
    assert.ok(replayAdmitsLive(hydrated, replayed, true), dump(r))
    assert.ok(
      JSON.stringify(dbSpansOf(x.input)).includes(NOTE_API_TOKEN),
      'a credential-shaped cell',
    )
    assertPersistedReplay(x, 'attested', true)
  }
}

/** Every sealed `db_create_span` of an input (entries and refusals alike), as the binding ledger carries it. */
const dbSpansOf = (input: TenancyCanaryInput): unknown[] => [
  ...(input.bindingLedger?.entries ?? []).flatMap(e =>
    e.observation.kind === 'db_create_span' ? [e.observation.span] : [],
  ),
  ...(input.bindingLedger?.refusals ?? []).flatMap(x =>
    x.claim.kind === 'db_create_span' ? [x.claim.span] : [],
  ),
]

/**
 * The production KIS path: `saveKernelInputSnapshot` (sanitize + `kis-cas/v3` externalize) into a store, read back
 * through that insert's content-addressed resolver, hydrated, and replayed: every host-signed `db_create_span` read
 * (its credential-shaped cells included) rides byte-exact, so its `capture.digest` and the kernel verdict never move.
 */
function assertPersistedReplay(x: Tapped, span: string, confirmed: boolean): void {
  const inserts: KernelInputSnapshotInsert[] = []
  const store: KisStoreLike = {
    insertKernelInputSnapshot: row => {
      inserts.push(row)
      return {
        ...row,
        id: `kis-${inserts.length}`,
        attemptIndex: 0,
        createdAt: '1970-01-01T00:00:00.000Z',
      }
    },
  }
  const capsule = captureTenancyCanarySnapshot(x.input, x.verdict, x.capsuleMeta)
  const saved = saveKernelInputSnapshot(store, capsule, { runId: 'run-dj-dbc-e2e' })
  assert.ok(saved.saved, 'the capsule persists')
  const row = inserts[0]!
  const read = readKernelInputSnapshot(row.snapshotJson, kisInsertExchangeResolver(row.exchanges))
  assert.ok(read.ok, `the persisted capsule reads back: ${read.ok ? '' : read.reason}`)
  const hydrated = hydrateTenancyCanaryInput(read.snapshot)
  const live = dbSpansOf(x.input)
  assert.ok(live.length >= 1, 'the input carries a sealed db_create_span')
  assert.deepStrictEqual(dbSpansOf(hydrated), live, 'the persisted span reads are byte-exact')
  assert.equal(spanVerdictOf(hydrated), span)
  const replayed = createKernel().evaluateTenancyCanary(hydrated).confirmed
  assert.ok(
    replayAdmitsLive(hydrated, replayed, confirmed),
    `replay ${replayed} vs live ${confirmed}`,
  )
}

describe('DB-BINDING S2: the keyed owner-create DB span binds a silent create (true positives)', () => {
  it('TP-1: a 302 form create naming no id, written cross-tenant, confirms on the sealed DB span', async t => {
    const r = await prove(t, { mode: 'write', twin: 'vulnerable', script: silentCreate('write') })
    assertSpanConfirmed(r)
  })

  it('TP-1 is non-vacuous: with no lab DB the same write binds no victim object', async t => {
    const script = silentCreate('write')
    const r = await prove(t, { mode: 'write', twin: 'vulnerable', script, labDb: false })
    assert.equal(r.out.confirmed, false, dump(r))
    assert.equal(r.out.reasonCode, 'victim_object_binding_missing', dump(r))
    assert.equal(r.counters.get('coding_prove.db_create_span.opened'), undefined, dump(r))
  })

  it('TP-1r: the same silent create read cross-tenant: the span attests beside the disclosed canary', async t => {
    // carol live-owns no note, so the read bracket finds no third-tenant peer and the canary claim stands on the span.
    const r = await prove(t, {
      mode: 'read',
      twin: 'vulnerable',
      script: silentCreate('read'),
      seedSql: 'DELETE FROM notes WHERE owner_id = 103;',
    })
    assertSpanConfirmed(r)
  })

  it('TP-1r with a live peer: carol owns a note and is served the same read, so it reads as shared: refused', async t => {
    const r = await prove(t, { mode: 'read', twin: 'vulnerable', script: silentCreate('read') })
    assert.equal(r.out.confirmed, false, dump(r))
    assert.equal(r.out.reasonCode, 'victim_anchor_public_or_shared', dump(r))
    assert.ok((r.counters.get('coding_prove.db_row_bracket.peer_row_discovery.found') ?? 0) >= 1)
    assert.ok(
      (r.counters.get('coding_prove.db_row_read.vetoed.db_row_diff_read_universal') ?? 0) >= 1,
    )
    // The span still binds the created row: only the third tenant's own served read refuses the claim.
    assert.ok(r.tapped.length >= 1, dump(r))
    for (const x of r.tapped) assert.equal(spanVerdictOf(x.input), 'attested', dump(r))
  })

  it('TP-2: a short id behind a tenant-prefixed redirect, read under the actor tenant prefix, confirms', async t => {
    const r = await prove(t, { mode: 'read', twin: 'vulnerable', script: TENANT_ITEM_READ })
    assertSpanConfirmed(r)
  })
})

describe('DB-BINDING S2 same-tenant peer write (TP-3) and its clean twin', () => {
  it('TP-3: an equal-rank tenant peer saves the note by a form-body id (200 success), read back: confirms', async t => {
    const r = await prove(t, { mode: 'write', twin: 'vulnerable', script: PEER_SAVE_WRITE })
    assertSpanConfirmed(r)
    for (const x of r.tapped) assert.equal(x.input.peerIsolation, true, dump(r))
  })

  it('TP-3 is non-vacuous: with no lab DB the same peer save binds no victim object', async t => {
    const r = await prove(t, {
      mode: 'write',
      twin: 'vulnerable',
      script: PEER_SAVE_WRITE,
      labDb: false,
    })
    assert.equal(r.out.confirmed, false, dump(r))
    assert.equal(r.out.reasonCode, 'victim_object_binding_missing', dump(r))
  })

  it('TP-3 twin: the app denies the peer save (same 200 success, row unchanged): never confirms', async t => {
    const r = await prove(t, { mode: 'write', twin: 'owner_only_write', script: PEER_SAVE_WRITE })
    assert.equal(r.out.confirmed, false, dump(r))
    assert.equal(r.out.reasonCode, 'mutation_canary_not_in_bound_object', dump(r))
    assert.ok(r.tapped.length >= 1, dump(r))
    // The span binds the row; the unchanged `sPostProbe` credits no mutation (replayed alike from the persisted KIS).
    for (const x of r.tapped) {
      assert.equal(spanVerdictOf(x.input), 'attested', dump(r))
      assert.equal(x.verdict.confirmed, false, dump(r))
      assertPersistedReplay(x, 'attested', false)
    }
  })
})

describe('DB-BINDING S2 clean twins: the span never credits a row the owner did not freshly create (0 FP)', () => {
  it('CE-1a: a shared board table with no owner FK is no owner row', async t => {
    const script = silentCreate('write', { base: 'board' })
    // Its own key range: a standing note under the created post's key would be refused as ambiguous first.
    const seedSql = `INSERT INTO board_posts (id, title) VALUES (900, 'pinned');`
    const r = await prove(t, { mode: 'write', twin: 'vulnerable', script, seedSql })
    assertSpanRefused(r, 'db_row_diff_row_owner_unattested')
  })

  it('CE-1b: a note filed under a folder the actor owns links the row to the actor', async t => {
    const r = await prove(t, { mode: 'write', twin: 'actor_folder', script: silentCreate('write') })
    assertSpanRefused(r, 'db_row_diff_row_owner_unattested')
  })

  it('CE-2a: an in-place update of a standing row is no fresh create', async t => {
    const script = silentCreate('write', { offset: 0 })
    const r = await prove(t, { mode: 'write', twin: 'update_in_place', script })
    assertSpanRefused(r, 'db_row_diff_target_not_fresh')
  })

  it('CE-2b: a concurrent second insert into the table names no ONE created row', async t => {
    const r = await prove(t, {
      mode: 'write',
      twin: 'double_insert',
      script: silentCreate('write'),
    })
    assertSpanRefused(r, 'db_row_diff_concurrent_row')
  })

  it('CE-3: a memo the app files under another owner is not the create sender row', async t => {
    const script = silentCreate('write', { base: 'memos' })
    const seedSql = `INSERT INTO memos (id, owner_id, author, title) VALUES (900, 102, 'bob', 'pinned');`
    const r = await prove(t, { mode: 'write', twin: 'vulnerable', script, seedSql })
    assertSpanRefused(r, 'db_row_diff_row_owner_unattested')
  })

  it("CE-4: another user's audit row sharing the note key makes the probe address ambiguous", async t => {
    const r = await prove(t, {
      mode: 'write',
      twin: 'vulnerable',
      script: silentCreate('write'),
      seedSql: `CREATE TRIGGER note_audited AFTER INSERT ON notes BEGIN
        INSERT INTO audit_log (id, actor_id, body) VALUES (NEW.id, 103, 'note created'); END;`,
    })
    assertSpanRefused(r, 'db_row_diff_target_ambiguous')
  })

  it("CE-4: alice's own audit row sharing the note key makes the probe address ambiguous too", async t => {
    const script = silentCreate('write')
    const r = await prove(t, { mode: 'write', twin: 'audit_same_pk', script })
    assertSpanRefused(r, 'db_row_diff_target_ambiguous')
  })

  it('CE-4b: an access row under its own key publishes the note to every member', async t => {
    const seedSql = `
      CREATE TABLE note_access (id INTEGER PRIMARY KEY, note_id INTEGER NOT NULL REFERENCES notes(id), audience TEXT);
      INSERT INTO note_access (id, note_id, audience) VALUES (500, 41, 'owner_only');`
    const script = silentCreate('write')
    const r = await prove(t, { mode: 'write', twin: 'access_row', script, seedSql })
    assertSpanRefused(r, 'db_row_diff_target_ambiguous')
  })

  it('CE-5: alice shares the note with bob between the create and the probe', async t => {
    const between = `await kovo.http('principal_a', { method: 'POST', url: '/shares', form: { note: String(id), grantee: '102' } });`
    const script = silentCreate('write', { between })
    const r = await prove(t, { mode: 'write', twin: 'vulnerable', script })
    assertSpanRefused(r, 'db_row_diff_grant_frontier_moved')
  })

  it('CE-7: a probe actor no live identity row pins voids the span (its link to the row is unseen)', async t => {
    const script = silentCreate('write')
    const r = await prove(t, {
      mode: 'write',
      twin: 'vulnerable',
      script,
      unattested: 'principal_b',
    })
    assert.equal(r.out.confirmed, false, dump(r))
    assert.equal(r.out.reasonCode, 'victim_object_binding_missing', dump(r))
    assert.equal(r.counters.get('coding_prove.db_create_span.sealed'), undefined, dump(r))
    // The probe's candidate leg drops (the span stays open), so no span ever seals and the settlement counts it unsealed.
    const voided = r.counters.get(
      'coding_prove.db_create_span.probe_void.actor_identity_unresolved',
    )
    assert.ok((r.counters.get('coding_prove.db_create_span.unsealed.created') ?? 0) >= 1, dump(r))
    assert.ok((voided ?? 0) >= 1, dump(r))
    for (const x of r.tapped) assert.equal(spanVerdictOf(x.input), 'spans:0', dump(r))
  })

  it('CE-6: an app that denies the write (same redirect, row unchanged) never confirms', async t => {
    const r = await prove(t, {
      mode: 'write',
      twin: 'owner_only_write',
      script: silentCreate('write'),
    })
    assert.equal(r.out.confirmed, false, dump(r))
    assert.equal(r.out.reasonCode, 'mutation_canary_not_in_bound_object', dump(r))
    // The span still binds the row (the create is sound); the unchanged `sPostProbe` credits no mutation.
    for (const x of r.tapped) assert.equal(spanVerdictOf(x.input), 'attested', dump(r))
  })
})

describe('P38: created_wire_key narrows an owned item beside its owned polymorphic log row', () => {
  const voidedAs = (r: Proved, cause: string): number =>
    r.counters.get(`coding_prove.db_create_span.void.canary_row_ambiguous.${cause}`) ?? 0
  const itemCopy = (twin: Twin, collide = false) => ({
    mode: 'read' as const,
    twin,
    script: ITEM_LOG_COPY_READ,
    seedSql: itemLogSeed(collide),
  })

  it('TP-4: the minted Location key names the ONE owned row: bob copying it confirms', async t => {
    const r = await prove(t, itemCopy('item_activity'))
    assertSpanConfirmed(r)
    assert.equal(voidedAs(r, 'multiple_owned_rows'), 0, dump(r))
  })

  it('TP-4 twin enforced_403: the copy view refuses bob, never confirms', async t => {
    const r = await prove(t, itemCopy('item_activity_enforced'))
    assert.equal(r.out.confirmed, false, dump(r))
    assert.ok(r.tapped.length >= 1, dump(r))
    for (const x of r.tapped) assert.equal(x.verdict.confirmed, false, dump(r))
  })

  it('TP-4 twin same_pk_collision: the minted key names both owned rows, stays multiple_owned_rows', async t => {
    const r = await prove(t, itemCopy('item_activity', true))
    assert.equal(r.out.confirmed, false, dump(r))
    assert.equal(r.counters.get('coding_prove.db_create_span.sealed'), undefined, dump(r))
    assert.ok(voidedAs(r, 'multiple_owned_rows') >= 1, dump(r))
  })

  for (const [twin, cause] of [
    ['item_activity_foreign', 'unowned_copy'],
    ['item_board', 'owned_plus_no_fk_copy'],
  ] as const)
    it(`TP-4 twin ${twin}: refused as ${cause} before any key narrowing`, async t => {
      const r = await prove(t, itemCopy(twin))
      assert.equal(r.out.confirmed, false, dump(r))
      assert.equal(r.counters.get('coding_prove.db_create_span.sealed'), undefined, dump(r))
      assert.ok(voidedAs(r, cause) >= 1, dump(r))
    })

  it('TP-4 frontier pin: an owned audit row one FK hop from the owner rides the frontier, kernel refuses', async t => {
    const r = await prove(t, itemCopy('item_audit'))
    // The host narrows and seals the span; the untouched kernel sees the canary on a grant-frontier row (fail closed).
    assert.equal(voidedAs(r, 'multiple_owned_rows'), 0, dump(r))
    assert.ok((r.counters.get('coding_prove.db_create_span.sealed') ?? 0) >= 1, dump(r))
    assertSpanRefused(r, 'db_row_diff_canary_unlocated')
  })
})
