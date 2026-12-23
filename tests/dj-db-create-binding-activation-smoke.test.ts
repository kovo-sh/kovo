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
