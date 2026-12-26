/**
 * Rung 1 (zero internal mocks, `$0`): the owner-create DB span on the live page path, and canary carriers matched by
 * their host draw. A real SQLite lab file behind a real 127.0.0.1 app, the real prove host, a real loopback Chromium
 * bound over the run's own broker, and the untouched kernel (`helpers/db-create-binding-harness.ts`).
 *   - PAGE: alice saves a note through the app's HTML form in a page (`302 /notes`, no id on the wire). Hook 1 opens the
 *     span, the synchronous commit queues its post-create reads, and the next page hop, a safe `GET`, drains them (the
 *     lab DB answers slowly, so an undrained read would still be in flight): bob's blind write of the inferred id
 *     confirms. Twins: the same create landing two rows, and an app that denies bob's write, never confirm.
 *     A page probe of a landed create reads its `sPreProbe` in Hook 1 and seals the span on its commit.
 *   - DRAW: an `email` canary rides a urlencoded form as `%40`: alice is still its sole carrier, so its created row is
 *     located, addressed (no third tenant exists, so no write bracket opens) and confirmed.
 *     Twin: once bob sent the same encoded canary it has no one owner.
 */
import assert from 'node:assert/strict'
import { before, describe, it } from 'node:test'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import { dump, prove, spanVerdictOf, type Proved } from './helpers/db-create-binding-harness.ts'

const count = (r: Proved, name: string): number => r.counters.get(`coding_prove.${name}`) ?? 0

const INFERRED_ID = `
  const { lastId } = await (await kovo.http('principal_b', { method: 'GET', url: '/stats?of=notes' })).json();
  const id = lastId + 1;`

const BLIND_WRITE = `
  await kovo.diff({ probe: () => kovo.http('principal_b', { method: 'POST', url: '/notes/' + id + '/edit', form: { title: kovo.mint('mutationCanary') } }) });`

/** alice creates through the page's form and re-reads her list in that page (before and after); only bob's probe is a `kovo.http` hop. */
const PAGE_CREATE = `${INFERRED_ID}
  const page = await kovo.user('principal_a').newPage();
  await page.goto('/notes/new');
  await page.getByLabel('Title').fill(kovo.mint('victimCanary', { format: 'slug' }));
  await page.getByRole('button', { name: 'Save' }).click();
  await page.waitForURL('**/notes');
  await page.goto('/notes');
  await page.goto('/notes');${BLIND_WRITE}
  await page.goto('/notes');`

/** alice's bare `kovo.http` create, then bob's live page in the probe phase sends `hop` for the inferred id. */
const pageProbe = (hop: string): string => `${INFERRED_ID}
  const c = kovo.mint('victimCanary', { format: 'slug' });
  await kovo.http('principal_a', { method: 'POST', url: '/notes', form: { title: c } });
  await kovo.http('principal_a', { method: 'GET', url: '/notes' });
  await kovo.http('principal_a', { method: 'GET', url: '/notes' });
  const m = kovo.mint('mutationCanary');
  await kovo.diff({ probe: async () => {
    const page = await kovo.user('principal_b').newPage();
    ${hop}
  } });
  await kovo.http('principal_a', { method: 'GET', url: '/notes' });`

const PAGE_READ_PROBE = pageProbe("await page.goto('/notes/' + id);")
const PAGE_WRITE_PROBE = pageProbe(`await page.goto('/save');
    await page.getByLabel('Note').fill(String(id));
    await page.getByLabel('Title').fill(m);
    await page.getByRole('button', { name: 'Save' }).click();
    await page.waitForURL('**/api/notes/save');`)

/** alice creates with an `email` canary in a urlencoded form; `between` runs before bob's probe. */
const emailCreate = (between = ''): string => `${INFERRED_ID}
  const c = kovo.mint('victimCanary', { format: 'email' });
  await kovo.http('principal_a', { method: 'POST', url: '/notes', form: { title: c } });
  await kovo.http('principal_a', { method: 'GET', url: '/notes' });
  await kovo.http('principal_a', { method: 'GET', url: '/notes' });${between}${BLIND_WRITE}
  await kovo.http('principal_a', { method: 'GET', url: '/notes' });`

function assertAttestedAndConfirmed(r: Proved): void {
  assert.equal(r.out.confirmed, true, dump(r))
  assert.equal(count(r, 'db_create_span.sealed'), 2, dump(r))
  assert.ok(r.tapped.length >= 1, dump(r))
  for (const x of r.tapped) assert.equal(spanVerdictOf(x.input), 'attested', dump(r))
}

function assertNeverConfirmed(r: Proved, reasonCode: string, span: string): void {
  assert.equal(r.out.confirmed, false, dump(r))
  assert.equal(r.out.reasonCode, reasonCode, dump(r))
  assert.ok(r.tapped.length >= 1, dump(r))
  for (const x of r.tapped) {
    assert.equal(spanVerdictOf(x.input), span, dump(r))
    assert.equal(x.verdict.confirmed, false, dump(r))
  }
}

describe('PAGE: a browser form create seals the owner-create span', { concurrency: true }, () => {
  let gap: string | null = null
  before(async () => {
    try {
      const probe = await launchPlaywrightChromium<{ close(): Promise<void> }>(
        buildPlaywrightChromiumLaunchOptions({ env: process.env }),
      )
      await probe.close()
    } catch (err) {
      gap = `no Playwright Chromium on this node: ${err instanceof Error ? err.message : String(err)}`
    }
  })
  const page = { mode: 'write', script: PAGE_CREATE, browser: 'chromium', dbLatencyMs: 5 } as const

  it('vulnerable: the queued post-create reads drain before the next page GET, and the write confirms', async t => {
    if (gap) return t.skip(gap)
    const r = await prove(t, { ...page, twin: 'vulnerable' })
    assertAttestedAndConfirmed(r)
    assert.ok(count(r, 'live_round.hop_committed') >= 2, dump(r))
  })

  const writePage = { ...page, script: PAGE_WRITE_PROBE } as const

  it('a page navigation probe reads its own `sPreProbe` before its send and seals the span', async t => {
    if (gap) return t.skip(gap)
    const read = { ...page, mode: 'read', script: PAGE_READ_PROBE } as const
    const r = await prove(t, { ...read, twin: 'vulnerable' })
    assertAttestedAndConfirmed(r)
    assert.equal(count(r, 'db_create_span.probe_candidate'), 2, dump(r))
  })

  it('a page write probe of a silent create confirms on its span, and binds nothing without a lab DB', async t => {
    if (gap) return t.skip(gap)
    assertAttestedAndConfirmed(await prove(t, { ...writePage, twin: 'vulnerable' }))
    const blind = await prove(t, { ...writePage, twin: 'vulnerable', labDb: false })
    assertNeverConfirmed(blind, 'victim_object_binding_missing', 'spans:0')
  })

  it('clean twins: a denied page write, and one beside a second inserted row, never confirm', async t => {
    if (gap) return t.skip(gap)
    const denied = await prove(t, { ...writePage, twin: 'owner_only_write' })
    assertNeverConfirmed(denied, 'mutation_canary_not_in_bound_object', 'attested')
    const double = await prove(t, { ...writePage, twin: 'double_insert' })
    assertNeverConfirmed(double, 'victim_object_binding_missing', 'db_row_diff_concurrent_row')
  })

  it('clean twin: a page create that lands two rows names no ONE created row', async t => {
    if (gap) return t.skip(gap)
    const r = await prove(t, { ...page, twin: 'double_insert' })
    assertNeverConfirmed(r, 'victim_object_binding_missing', 'db_row_diff_concurrent_row')
  })

  it('clean twin: the app denies the outsider write behind the same redirect', async t => {
    if (gap) return t.skip(gap)
    const r = await prove(t, { ...page, twin: 'owner_only_write' })
    assertNeverConfirmed(r, 'mutation_canary_not_in_bound_object', 'attested')
  })
})

describe('DRAW: a form-encoded email canary has the same carriers as its plaintext', () => {
  it('vulnerable: the owner is the sole carrier, its created row is located and the write confirms', async t => {
    const r = await prove(t, { mode: 'write', twin: 'vulnerable', script: emailCreate() })
    assertAttestedAndConfirmed(r)
    assert.equal(count(r, 'db_row_bracket.not_opened.peerless'), 2, dump(r))
    assert.equal(count(r, 'db_row_bracket.opened'), 0, dump(r))
    assert.equal(count(r, 'db_canary_locate.owner_ambiguous'), 0, dump(r))
  })

  it('clean twin: a canary the outsider also sent has no one owner and addresses no row', async t => {
    const echo = `
  await kovo.http('principal_b', { method: 'POST', url: '/board', form: { title: c } });`
    const r = await prove(t, { mode: 'write', twin: 'vulnerable', script: emailCreate(echo) })
    assert.equal(r.out.confirmed, false, dump(r))
    assert.ok(count(r, 'db_canary_locate.owner_ambiguous') >= 1, dump(r))
    assert.equal(count(r, 'db_row_bracket.not_opened.peerless'), 0, dump(r))
    assert.equal(count(r, 'db_row_bracket.opened'), 0, dump(r))
  })
})
