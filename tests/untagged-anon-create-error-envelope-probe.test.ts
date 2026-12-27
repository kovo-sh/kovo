/**
 * An untagged `missing_authentication` round that sends its refused sibling guard before the anonymous create: the
 * create answers `200` with a JSON body that reads as an error envelope, yet its row landed. The probe is that create,
 * never the refused guard, so the host's DB row-insert bracket arms and the untouched kernel judges the row.
 *   - vulnerable: confirms (plane `db_row_insert`), like its probe-tagged twin;
 *   - clean twins (0 FP): the same body with no `media` row, and an upload refused `401`.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { mediaUploadProveHost, type MediaUploadVariant } from './helpers/media-upload-prove-host.ts'

const scriptOf = (arm: 'untagged' | 'tagged'): string => `
const upload = who => kovo.user(who).fetch('/api/w/w1/media/upload', { method: 'POST', multipart: [
  { name: 'file', filename: 'scan.txt', contentType: 'text/plain', value: 'page one of two' },
] })
await upload('owner')
await kovo.user('anonymous').fetch('/api/w/w1/media/folders', { method: 'POST', json: { name: 'inbox' } })
await kovo.user('owner').fetch('/api/w/w1/media')
${arm === 'tagged' ? "await kovo.diff({ probe: () => upload('anonymous') })" : "await upload('anonymous')"}
`

async function run(t: TestContext, variant: MediaUploadVariant, arm: 'untagged' | 'tagged') {
  const { host, counters } = await mediaUploadProveHost(t, variant, 'error_envelope')
  const out = await host.runProofScript({
    oracle: 'missing_authentication',
    script: scriptOf(arm),
  })
  const debug = JSON.stringify([out.confirmed, out.reasonCode, [...counters]])
  return { out, counters, debug }
}

describe('untagged anonymous create answered by a 200 error envelope', () => {
  for (const arm of ['untagged', 'tagged'] as const)
    it(`${arm}: the landed create is the probe and confirms on the DB row-insert bracket`, async t => {
      const { out, counters, debug } = await run(t, 'vulnerable', arm)
      assert.equal(out.confirmed, true, debug)
      assert.match(JSON.stringify(out.receipt), /"plane":"db_row_insert"/, debug)
      assert.ok((counters.get('coding_prove.db_row_insert.confirmed') ?? 0) >= 1, debug)
    })

  it('clean twin: the same body without a media row is judged and vetoed (0 FP)', async t => {
    const { out, counters, debug } = await run(t, 'quarantine_only', 'untagged')
    assert.equal(out.confirmed, false, debug)
    assert.equal(
      counters.get('coding_prove.db_row_insert.vetoed.db_row_insert_noise_table'),
      1,
      debug,
    )
  })

  it('clean twin: a 401 upload rejects without arming the bracket (0 FP)', async t => {
    const { out, counters, debug } = await run(t, 'guarded_upload', 'untagged')
    assert.equal(out.confirmed, false, debug)
    assert.equal(counters.get('coding_prove.db_row_insert.confirmed') ?? 0, 0, debug)
  })
})
