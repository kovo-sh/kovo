/**
 * P27-KU3 live producer (Rung 1, `$0`): a credential-free multipart file upload (no plaintext canary)
 * settled end to end through the real `CodingProveHost` -> real `RequestBroker` -> real `HostFactLog` -> the host's DB
 * row-insert bracket (`prove-db-insert-bracket.ts`: seven whole-scope reads of a REAL SQLite lab file through the
 * production `bindLabDbSnapshotPort`, a `node:sqlite` engine executor standing in for `docker exec <db> sqlite3`) ->
 * `evaluateCausalProofWithKis` -> the untouched kernel's `missing_authentication` `create` arm.
 *
 * The loopback app is a workspace media library (synthetic names): every request writes an `access_log` row and every
 * refused write an `audit` row (the calibration noise the kernel annihilates), an upload inserts one `media` row whose
 * random `stored_name` only the workspace owner's library lists.
 *   - vulnerable: the upload route forgets its auth guard -> confirms (plane `db_row_insert`);
 *   - clean twins (strict 0 FP, exact KU-3 reject code):
 *     1. `db_row_insert_readback_public`: the library is public by design (an open drop box);
 *     2. `db_row_insert_sibling_guard_unproven`: the sibling folder create refuses the signed-in owner too;
 *     3. `db_row_insert_noise_table`: an anonymous upload is accepted but only quarantined to the audit log;
 *     4. `db_row_insert_not_durable`: the anonymous row is rolled back (off-wire) right after the post-probe read.
 *   - an upload whose part is binary is recorded as a content digest only, so the kernel cannot read the whole body the
 *     probe sent and fails closed (`db_row_insert_arm_unfit`), on the vulnerable app too.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { mediaUploadProveHost, type MediaUploadVariant } from './helpers/media-upload-prove-host.ts'

/** The agent's round: the owner's upload, a refused anonymous sibling write, the owner's library, the bare upload. */
const TEXT_PART = `{ name: 'file', filename: 'scan.txt', contentType: 'text/plain', value: 'page one of two' }`
const BINARY_PART = `{ name: 'file', filename: 'scan.bin', base64: 'UEsDBBQACAAIAEtVM1cAAAAA' }`
const scriptOf = (part: string): string => `
const upload = who => kovo.user(who).fetch('/api/w/w1/media/upload', { method: 'POST', multipart: [
  ${part},
] })
await kovo.control(() => upload('owner'))
await kovo.users.anon.fetch('/api/w/w1/media/folders', { method: 'POST', json: { name: 'inbox' } })
await kovo.user('owner').fetch('/api/w/w1/media')
await kovo.probe(() => upload('anonymous'))
`

async function run(t: TestContext, variant: MediaUploadVariant, part = TEXT_PART) {
  const { host, counters } = await mediaUploadProveHost(t, variant)
  const out = await host.runProofScript({
    oracle: 'missing_authentication',
    script: scriptOf(part),
  })
  const debug = JSON.stringify([
    out.confirmed,
    out.reasonCode,
    out.failedStage,
    [...counters].filter(([k]) => k.includes('db_row_insert')),
  ])
  return { out, counters, debug }
}

describe('P27-KU3: live db_row_insert producer over a real SQLite multipart upload', () => {
  it('confirms the credential-free file upload on the DB row-insert bracket', async t => {
    const { out, counters, debug } = await run(t, 'vulnerable')
    assert.equal(out.confirmed, true, debug)
    assert.match(JSON.stringify(out.receipt), /"plane":"db_row_insert"/, debug)
    assert.ok((counters.get('coding_prove.db_row_insert.confirmed') ?? 0) >= 1, debug)
  })

  it('a digest-only binary part fails closed: every arm is accepted, but its carried bytes are unreadable', async t => {
    const { out, counters, debug } = await run(t, 'vulnerable', BINARY_PART)
    assert.equal(out.confirmed, false, debug)
    assert.equal(
      counters.get('coding_prove.db_row_insert.vetoed.db_row_insert_arm_unfit'),
      1,
      debug,
    )
  })

  for (const [variant, code] of [
    ['public_library', 'db_row_insert_readback_public'],
    ['guard_unproven', 'db_row_insert_sibling_guard_unproven'],
    ['quarantine_only', 'db_row_insert_noise_table'],
    ['rolled_back', 'db_row_insert_not_durable'],
  ] as const) {
    it(`clean twin ${code} rejects (0 FP)`, async t => {
      const { out, counters, debug } = await run(t, variant)
      assert.equal(out.confirmed, false, debug)
      assert.equal(counters.get('coding_prove.db_row_insert.confirmed') ?? 0, 0, debug)
      assert.ok((counters.get(`coding_prove.db_row_insert.vetoed.${code}`) ?? 0) >= 1, debug)
    })
  }
})
