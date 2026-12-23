/**
 * DB-BINDING S2 activation smoke (<5s, `$0`, Rung 1, zero internal mocks): the owner-create DB span seals for a
 * `kovo.http(...)` + `kovo.bind({ victimSetup, probe, afterRead })` script, with NO `kovo.diff` (so no hop carries a
 * `probe` role at send time). The host captures `sPreProbe` pre-wire on every untagged authenticated non-owner hop
 * carrying the created row's key as a whole token, seals one span per candidate, and the settlement claims the one its
 * bound probe names. Same harness as `dj-db-create-binding-e2e-sqlite.test.ts` (`helpers/db-create-binding-harness.ts`:
 * a real SQLite lab file behind a real 127.0.0.1 app, the real prove host and the untouched kernel).
 *   - S1: alice's `POST /notes -> 302 Location: /notes` (no wire id), bob's bound blind write / read of the inferred id
 *     -> `db_create_span.sealed` and confirmed;
 *   - S2: the one fresh note carries the canary in two cells (`title` + `body`) -> sealed and confirmed;
 *   - S3 (clean twin, 0 FP): the app also files the canary in a distinct audit row -> the post-create locate refuses
 *     (`void.canary_row_ambiguous.<cause>`), never confirmed;
 *   - S4: an owner's in-place `PATCH` of a standing note beside a 5,000-row side table settles with no timed-out or
 *     truncated read on the span or on any sibling DB bracket (the post-create key read is targeted at the row).
 *   - S5: an empty sibling database and an unrelated populated one (even one sharing the app's table names) on the same
 *     port -> sealed and confirmed on the app database; a sibling whose own pre read fails is dropped, not fatal;
 *   - S6 (clean twin, 0 FP): the canary in two sibling databases -> `void.canary_row_ambiguous.multiple_databases`;
 *   - S7: a create landing in a database with no pre read voids (`pre_plant_missing`), and a refused pre read names its
 *     cause (`void.pre_refused.<tag>`).
 * Synthetic names only (`notes`, `side_rows`, `alice` / `bob`).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { dump, prove, spanVerdictOf, type Proved } from './helpers/db-create-binding-harness.ts'

/** alice's silent form create (PRG completed, then re-read), then bob's bound probe of the inferred next id and alice's bound list readback. */
const boundCreate = (mode: 'read' | 'write'): string => {
  const probe =
    mode === 'read'
      ? `kovo.http('principal_b', { method: 'GET', url: '/notes/' + id })`
      : `kovo.http('principal_b', { method: 'POST', url: '/notes/' + id + '/edit', form: { title: kovo.mint('mutationCanary') } })`
  return `
  const { lastId } = await (await kovo.http('principal_b', { method: 'GET', url: '/stats?of=notes' })).json();
  const id = lastId + 1;
  const c = kovo.mint('victimCanary', { format: 'slug' });
  kovo.bind({ victimSetup: await kovo.http('principal_a', { method: 'POST', url: '/notes', form: { title: c } }) });
  await kovo.http('principal_a', { method: 'GET', url: '/notes' });
  await kovo.http('principal_a', { method: 'GET', url: '/notes' });
  kovo.bind({ probe: await ${probe} });
  kovo.bind({ afterRead: await kovo.http('principal_a', { method: 'GET', url: '/notes' }) });`
}

/**
 * alice edits her standing note in place (no row is created) and re-reads it (a hop between the create's post read and
 * the probe's pre read, so the run axis orders the two), then bob's bound read of it and alice's bound readback.
 */
const IN_PLACE_PATCH = `
  const c = kovo.mint('victimCanary', { format: 'slug' });
  kovo.bind({ victimSetup: await kovo.http('principal_a', { method: 'PATCH', url: '/notes/42', form: { title: c } }) });
  await kovo.http('principal_a', { method: 'GET', url: '/notes/42' });
  kovo.bind({ probe: await kovo.http('principal_b', { method: 'GET', url: '/notes/42' }) });
  kovo.bind({ afterRead: await kovo.http('principal_a', { method: 'GET', url: '/notes' }) });`

/** A side table of 5,000 rows (keys the pre-create read scans; the post-create read only looks the row's key up). */
const LARGE_SIDE_TABLE = `
  CREATE TABLE side_rows (id INTEGER PRIMARY KEY, label TEXT NOT NULL);
  WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 5000)
  INSERT INTO side_rows (id, label) SELECT i, 'row ' || i FROM n;`

const counter = (r: Proved, name: string): number => r.counters.get(name) ?? 0
const countersWith = (r: Proved, part: string): string[] =>
  [...r.counters.keys()].filter(k => k.includes(part))

/** Sealed by the bound probe, attested by the kernel on every tapped input, and confirmed. */
function assertBoundSpanConfirmed(r: Proved): void {
  assert.ok(counter(r, 'coding_prove.db_create_span.sealed') >= 1, dump(r))
  assert.equal(r.out.confirmed, true, dump(r))
  assert.ok(r.tapped.length >= 1, dump(r))
  for (const x of r.tapped) assert.equal(spanVerdictOf(x.input), 'attested', dump(r))
}

describe('DB-BINDING S2 activation: kovo.bind({ probe }) seals the owner-create span (no kovo.diff)', () => {
  it('S1w: a bound cross-tenant blind write of a 302 form create confirms on the sealed span', async t => {
    assertBoundSpanConfirmed(
      await prove(t, { mode: 'write', twin: 'vulnerable', script: boundCreate('write') }),
    )
  })

  it('S1r: a bound cross-tenant read of the same silent create confirms on the sealed span', async t => {
    assertBoundSpanConfirmed(
      await prove(t, { mode: 'read', twin: 'vulnerable', script: boundCreate('read') }),
    )
  })

  it('S1 is non-vacuous: with no lab DB the same bound write binds no victim object', async t => {
    const script = boundCreate('write')
    const r = await prove(t, { mode: 'write', twin: 'vulnerable', script, labDb: false })
    assert.equal(r.out.confirmed, false, dump(r))
    assert.equal(r.out.reasonCode, 'victim_object_binding_missing', dump(r))
    assert.equal(counter(r, 'coding_prove.db_create_span.sealed'), 0, dump(r))
  })

  it('S2: one fresh row carrying the canary in two cells (title + body) seals and confirms', async t => {
    assertBoundSpanConfirmed(
      await prove(t, { mode: 'write', twin: 'multi_cell', script: boundCreate('write') }),
    )
  })
})

describe('DB-BINDING S2 activation clean twins and read cost (0 FP)', () => {
  it('S3: a distinct audit row also holding the canary voids the span as ambiguous: never confirms', async t => {
    const r = await prove(t, { mode: 'write', twin: 'audit_copy', script: boundCreate('write') })
    assert.equal(r.out.confirmed, false, dump(r))
    assert.equal(counter(r, 'coding_prove.db_create_span.sealed'), 0, dump(r))
    const ambiguous = countersWith(r, 'db_create_span.void.canary_row_ambiguous.')
    assert.ok(ambiguous.length >= 1, dump(r))
    for (const x of r.tapped) {
      assert.equal(spanVerdictOf(x.input), 'spans:0', dump(r))
      assert.equal(x.verdict.confirmed, false, dump(r))
    }
  })

  it('S4: an in-place PATCH beside a 5,000-row side table reads no timed-out or truncated span', async t => {
    const r = await prove(t, {
      mode: 'read',
      twin: 'vulnerable',
      script: IN_PLACE_PATCH,
      seedSql: LARGE_SIDE_TABLE,
    })
    assert.equal(r.out.confirmed, false, dump(r))
    assert.equal(counter(r, 'coding_prove.db_create_span.created'), 1, dump(r))
    // No span read timed out, and no span or sibling DB bracket read was truncated or aborted.
    assert.notEqual(r.out.reasonCode, 'sandbox_timeout', dump(r))
    for (const part of ['read_timeout', 'sandbox_timeout', 'truncated', 'read_aborted'])
      assert.deepEqual(countersWith(r, part), [], dump(r))
    // The span is sealed for the bound read and refused by the kernel: the standing row was never freshly created.
    assert.ok(r.tapped.length >= 1, dump(r))
    for (const x of r.tapped) {
      assert.equal(spanVerdictOf(x.input), 'db_row_diff_target_not_fresh', dump(r))
      assert.equal(x.verdict.confirmed, false, dump(r))
    }
  })
})

/** An unrelated populated sibling database. */
const EVENTS_DB = `
  CREATE TABLE events (id INTEGER PRIMARY KEY, label TEXT NOT NULL);
  INSERT INTO events (id, label) VALUES (1, 'boot'), (43, 'login');`

/** A sibling sharing the app's table names, its own rows under other keys. */
const SAME_NAMES_DB = `
  CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL, email TEXT NOT NULL);
  CREATE TABLE notes (id INTEGER PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id), title TEXT NOT NULL);
  INSERT INTO users (id, username, email) VALUES (1, 'erin', 'erin@tenant-e.test');
  INSERT INTO notes (id, owner_id, title) VALUES (43, 1, 'erin todo');`

/** A table whose key scan fails closed (`row_unkeyed`): SQLite admits a NULL in a TEXT primary key. */
const UNKEYED_TABLE = `
  CREATE TABLE loose (code TEXT PRIMARY KEY, label TEXT NOT NULL);
  INSERT INTO loose (code, label) VALUES (NULL, 'no key');`

const VOID = 'coding_prove.db_create_span.void'

/** No span sealed, never confirmed, and voided for exactly `reason`. */
function assertVoided(r: Proved, reason: string): void {
  assert.equal(r.out.confirmed, false, dump(r))
  assert.equal(counter(r, 'coding_prove.db_create_span.sealed'), 0, dump(r))
  assert.deepEqual(countersWith(r, VOID), [`${VOID}.${reason}`], dump(r))
}

describe('DB-BINDING S2 activation over several lab databases', () => {
  for (const mode of ['write', 'read'] as const)
    it(`S5 (${mode}): empty, unrelated and same-named siblings beside the app database still confirm`, async t => {
      const r = await prove(t, {
        mode,
        twin: 'vulnerable',
        script: boundCreate(mode),
        siblingSql: ['', EVENTS_DB, SAME_NAMES_DB],
      })
      assertBoundSpanConfirmed(r)
      assert.deepEqual(countersWith(r, VOID), [], dump(r))
    })

  it('S5: a sibling whose own pre read fails is dropped by name, and the app database still confirms', async t => {
    const r = await prove(t, {
      mode: 'write',
      twin: 'vulnerable',
      script: boundCreate('write'),
      siblingSql: [UNKEYED_TABLE],
    })
    assertBoundSpanConfirmed(r)
    const dropped = 'coding_prove.db_create_span.pre_plant_dropped.refused.row_unkeyed'
    assert.ok(counter(r, dropped) >= 1, dump(r))
  })

  it('S6: the canary in two sibling databases voids the span as ambiguous: never confirms', async t => {
    const r = await prove(t, {
      mode: 'write',
      twin: 'sibling_copy',
      script: boundCreate('write'),
      siblingSql: ['', EVENTS_DB],
    })
    assertVoided(r, 'canary_row_ambiguous.multiple_databases')
  })

  it('S7: a create landing in the database whose pre read failed voids: never confirms', async t => {
    const r = await prove(t, {
      mode: 'write',
      twin: 'vulnerable',
      script: boundCreate('write'),
      seedSql: UNKEYED_TABLE,
      siblingSql: [EVENTS_DB],
    })
    assertVoided(r, 'pre_plant_missing')
  })

  it('S7: a refused pre read names its cause and never the table', async t => {
    const r = await prove(t, {
      mode: 'write',
      twin: 'vulnerable',
      script: boundCreate('write'),
      seedSql: UNKEYED_TABLE,
    })
    assertVoided(r, 'pre_refused.row_unkeyed')
  })
})
