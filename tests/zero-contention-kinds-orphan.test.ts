/**
 * A zero-contention kind is `not_shipped` only when a root ships none of it; deleting the generator while its
 * discovery root or generated outputs remain fails closed instead of turning the drift check into a PASS.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import {
  checkZeroContentionKinds,
  ZERO_CONTENTION_KINDS,
  zeroContentionKindOk,
} from '../scripts/lib/zero-contention-kinds.mts'

test('zero-contention kinds: empty root is not_shipped; missing generator beside its outputs fails', async t => {
  const root = mkdtempSync(join(tmpdir(), 'zc-kinds-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const empty = await checkZeroContentionKinds(root)
  assert.ok(empty.every(r => r.status === 'not_shipped' && zeroContentionKindOk(r)))
  const kind = ZERO_CONTENTION_KINDS[0]!
  const output = join(root, kind.outputs[0]!)
  mkdirSync(dirname(output), { recursive: true })
  writeFileSync(output, '// generated\n')
  const orphan = (await checkZeroContentionKinds(root)).find(r => r.id === kind.id)!
  assert.equal(orphan.status, 'checked')
  assert.equal(zeroContentionKindOk(orphan), false)
  assert.ok(orphan.status === 'checked' && orphan.check.kind === 'invalid')
})
