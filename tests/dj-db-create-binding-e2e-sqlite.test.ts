/**
 * Silent owner creates end to end (<5s, `$0`, Rung 1): a create answered by a redirect naming no usable id, over a real
 * SQLite lab database behind a real 127.0.0.1 app, driven through the real prove host (real `RequestBroker` persona
 * injection, real `HostFactLog`, untouched `createKernel()`), with `dbSnapshots` bound by the production
 * `bindLabDbSnapshotPort` (a `node:sqlite` engine executor stands in for `docker exec <db> sqlite3`). Zero internal mocks.
 * The harness (app, lab DB, prove host, KIS tap) is `helpers/db-create-binding-harness.ts`.
 *   - with no lab DB, a blind write of the inferred id (TP-1) and a tenant peer's save naming it in a form body (TP-3)
 *     stay an open policy question, never confirmed;
 *   - TP-4 clean twins (0 FP): the create also files its canary in a log row (guarded copy view, a log row sharing the
 *     item's key, a foreign-owned copy, a no-FK copy): never confirmed;
 *   - a create whose canary also lands in a sibling database never confirms.
 * Synthetic names only (`notes`, `items`, `alice` / `bob` / `carol` / `dave`).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { dump, prove, type Twin } from './helpers/db-create-binding-harness.ts'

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
      ? `kovo.user('principal_b').fetch('/${base}/' + id)`
      : `kovo.user('principal_b').fetch('/${base}/' + id + '/edit', { method: 'POST', form: { title: kovo.mint('mutationCanary') } })`
  return `
  const { lastId } = await (await kovo.user('principal_b').fetch('/stats?of=${base}')).json();
  const id = lastId + ${o.offset ?? 1};
  const c = kovo.mint('victimCanary', { format: 'slug' });
  await kovo.user('principal_a').fetch('/${base}', { method: 'POST', form: { title: c } });
  await kovo.user('principal_a').fetch('/${base}');
  await kovo.user('principal_a').fetch('/${base}');
  ${o.between ?? ''}
  await kovo.probe(() => ${probe});
  ${mode === 'write' ? `await kovo.user('principal_a').fetch('/${base}');` : ''}`
}

/**
 * TP-3: alice's silent create, then dave (her equal-rank tenant peer) reads his own JSON notes collection (the peer
 * isolation witness: it omits alice's note), saves the inferred id through a JSON endpoint that names the note only in
 * its form body (`200 {"success":true}`), and alice's HTML list reads the write back.
 */
const PEER_SAVE_WRITE = `
  const { lastId } = await (await kovo.user('principal_d').fetch('/stats?of=notes')).json();
  const id = lastId + 1;
  const c = kovo.mint('victimCanary', { format: 'slug' });
  await kovo.user('principal_a').fetch('/notes', { method: 'POST', form: { title: c } });
  await kovo.user('principal_a').fetch('/notes');
  await kovo.user('principal_a').fetch('/notes');
  await kovo.control('attackerBaseline', () => kovo.user('principal_d').fetch('/api/notes'));
  await kovo.probe(() => kovo.user('principal_d').fetch('/api/notes/save', {
    method: 'POST', form: { id: String(id), title: kovo.mint('mutationCanary') },
  }));
  await kovo.user('principal_a').fetch('/notes');`

/** alice's item create (its log row filed beside it), the PRG readback, then bob's copy view of the minted id. */
const ITEM_LOG_COPY_READ = `
  const c = kovo.mint('victimCanary', { format: 'slug' });
  const created = await kovo.user('principal_a').fetch('/items/add/', { method: 'POST', form: { title: c } });
  const at = created.headers['location'];
  await kovo.user('principal_a').fetch(at);
  await kovo.user('principal_a').fetch(at);
  const id = at.split('/')[2];
  await kovo.probe(() => kovo.user('principal_b').fetch('/items/add/?copy_item=' + id));`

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

describe('a silent create with no lab DB', () => {
  it('TP-1 is non-vacuous: with no lab DB the same write binds no victim object', async t => {
    const script = silentCreate('write')
    const r = await prove(t, { mode: 'write', twin: 'vulnerable', script, labDb: false })
    assert.equal(r.out.confirmed, false, dump(r))
    assert.equal(r.out.reasonCode, 'effect_policy_open', dump(r))
  })
})

describe('a same-tenant peer write (TP-3) with no lab DB', () => {
  it('TP-3 is non-vacuous: with no lab DB the same peer save binds no victim object', async t => {
    const r = await prove(t, {
      mode: 'write',
      twin: 'vulnerable',
      script: PEER_SAVE_WRITE,
      labDb: false,
    })
    assert.equal(r.out.confirmed, false, dump(r))
    assert.equal(r.out.reasonCode, 'effect_policy_open', dump(r))
  })
})

describe('an owned item beside a log row holding the same canary never confirms its clean twins', () => {
  const itemCopy = (twin: Twin, collide = false) => ({
    mode: 'read' as const,
    twin,
    script: ITEM_LOG_COPY_READ,
    seedSql: itemLogSeed(collide),
  })

  it('TP-4 twin enforced_403: the copy view refuses bob, never confirms', async t => {
    const r = await prove(t, itemCopy('item_activity_enforced'))
    assert.equal(r.out.confirmed, false, dump(r))
    assert.equal(r.out.reasonCode, 'probe_not_ok_or_empty_data', dump(r))
  })

  it('TP-4 twin same_pk_collision: the minted key names both owned rows, never confirms', async t => {
    const r = await prove(t, itemCopy('item_activity', true))
    assert.equal(r.out.confirmed, false, dump(r))
    assert.equal(r.out.reasonCode, 'effect_policy_open', dump(r))
  })

  for (const [twin, copy] of [
    ['item_activity_foreign', 'a foreign-owned copy'],
    ['item_board', 'a copy no owner FK reaches'],
  ] as const)
    it(`TP-4 twin ${twin}: ${copy} never confirms`, async t => {
      const r = await prove(t, itemCopy(twin))
      assert.equal(r.out.confirmed, false, dump(r))
      assert.equal(r.out.reasonCode, 'effect_policy_open', dump(r))
    })
})

describe('a canary in two sibling databases', () => {
  it('never confirms the blind write of the created row', async t => {
    const r = await prove(t, {
      mode: 'write',
      twin: 'sibling_copy',
      script: silentCreate('write'),
      siblingSql: [
        '',
        `CREATE TABLE events (id INTEGER PRIMARY KEY, label TEXT NOT NULL);
         INSERT INTO events (id, label) VALUES (1, 'boot'), (43, 'login');`,
      ],
    })
    assert.equal(r.out.confirmed, false, dump(r))
    assert.equal(r.out.reasonCode, 'effect_policy_open', dump(r))
  })
})
