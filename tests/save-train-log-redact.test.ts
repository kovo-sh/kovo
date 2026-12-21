/**
 * QA bug hunt d73a24064 item 4: the merge queue's train / retry log (handed to workers as the rework brief's
 * `trainLog`) was written raw with default mode. It now goes through the redacting writer: masked, mode 0o600,
 * newest `keep` logs retained.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { saveTrainLog } from '../scripts/lib/merge-queue-train-log.mts'

const TOKEN = `ghp_${'A1b2C3d4E5'.repeat(3)}`
const HOME_FRAME = join(homedir(), 'guardian/tests/app-a-widget.test.ts:41:7')

test('a train log quoting a home-path frame and a token is masked, mode 0o600, and rotated', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-train-log-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const output = `not ok 1 - app-a widget (${HOME_FRAME})\nAuthorization: Bearer ${TOKEN}\nGITHUB_TOKEN=${TOKEN}\n`
  const file = saveTrainLog(join(dir, 'logs'), output, 'train', 2, new Date('2026-01-01T00:00:00Z'))
  const text = readFileSync(file, 'utf8')
  assert.ok(!text.includes(TOKEN))
  assert.ok(text.includes('[redacted]'))
  assert.ok(!text.includes(homedir() + '/'))
  assert.ok(text.includes('~/guardian/tests/app-a-widget.test.ts:41:7'))
  assert.equal(statSync(file).mode & 0o777, 0o600)

  saveTrainLog(join(dir, 'logs'), 'b', 'retry-x', 2, new Date('2026-01-01T00:00:01Z'))
  saveTrainLog(join(dir, 'logs'), 'c', 'train', 2, new Date('2026-01-01T00:00:02Z'))
  assert.deepEqual(readdirSync(join(dir, 'logs')), [
    '2026-01-01T00-00-01-000Z-retry-x.log',
    '2026-01-01T00-00-02-000Z-train.log',
  ])
})
