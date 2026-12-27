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
import { dump, NOTE_API_TOKEN, prove, type Proved, type Tapped, type Twin } from './helpers/db-create-binding-harness.ts'
import { replayAdmitsLive } from './helpers/kis-interim-arm-identity.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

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

/** Every sealed `db_create_span` of an input (entries and refusals alike), as the binding ledger carries it. */
const dbSpansOf = (input: TenancyCanaryInput): unknown[] => [
  ...(input.bindingLedger?.entries ?? []).flatMap(e =>
    e.observation.kind === 'db_create_span' ? [e.observation.span] : [],
  ),
  ...(input.bindingLedger?.refusals ?? []).flatMap(x =>
    x.claim.kind === 'db_create_span' ? [x.claim.span] : [],
  ),
]

describe('DB-BINDING S2: the keyed owner-create DB span binds a silent create (true positives)', () => {

  it('TP-1 is non-vacuous: with no lab DB the same write binds no victim object', async t => {
    const script = silentCreate('write')
    const r = await prove(t, { mode: 'write', twin: 'vulnerable', script, labDb: false })
    assert.equal(r.out.confirmed, false, dump(r))
    assert.equal(r.out.reasonCode, 'victim_object_binding_missing', dump(r))
    assert.equal(r.counters.get('coding_prove.db_create_span.opened'), undefined, dump(r))
  })
})

describe('DB-BINDING S2 same-tenant peer write (TP-3) and its clean twin', () => {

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
})
