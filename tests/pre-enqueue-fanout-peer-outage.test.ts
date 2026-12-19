import assert from 'node:assert/strict'
import { test } from 'node:test'
import { remoteTreeVerdict } from '../scripts/lib/pre-enqueue-tree-result.mts'

const FILES = ['tests/pre-enqueue-fanout-peer-outage.test.ts']
const stats = (selected: number, deferredBuild: number, selection: string) => ({
  elapsedMs: 1,
  selected,
  deferredBuild,
  selection,
})
const line = (files: string[], ok: boolean) =>
  'PRE_ENQUEUE_RESULT ' +
  JSON.stringify(
    ok
      ? { ...stats(files.length, 0, 'shard'), ok, tsc: 'ok', ran: files }
      : {
          ...stats(files.length, 0, 'shard'),
          ok,
          reason: 'fast-test',
          detail: `FAIL ${files[0]}`,
          firstError: `FAIL ${files[0]}`,
          failedFiles: [files[0]],
        },
  )

for (const [why, status, output] of [
  ['exit 75 with a stale fail line', 75, line(FILES, false)],
  ['killed by SIGTERM', 143, ''],
  ['killed by SIGKILL with a stale fail line', 137, line(FILES, false)],
  ['coreutils timeout', 124, ''],
  ['spawn error', 127, 'spawn failed: ENOENT'],
  ['ssh drop', 1, 'Connection reset by peer'],
  ['torn pass receipt', 0, 'PRE_ENQUEUE_RESULT {'],
] as const) {
  test(`a peer shard is inconclusive after ${why}`, () => {
    assert.equal(remoteTreeVerdict(status, output, 'peer').kind, 'inconclusive')
  })
}

test('a peer shard that named a failure still fails the branch', () => {
  const result = remoteTreeVerdict(1, line(FILES, false), 'peer')
  assert.ok(result.kind === 'conclusive' && !result.value.ok)
  assert.deepEqual(result.value.failedFiles, FILES)
})
