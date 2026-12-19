import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'

// A local full gate selects every test file. The runner used to hand that list to node as one env string
// (FAST_TEST_ONLY_FILES); past Linux MAX_ARG_STRLEN (128 KiB per string) exec of node failed with E2BIG.
test('run-fast-tests --check-only accepts a selected-file list larger than one 128 KiB env string', t => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-rft-e2big-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const testsDir = join(root, 'tests')
  mkdirSync(testsDir)
  const files: string[] = []
  for (let i = 0; i < 3500; i++) {
    const name = `synthetic-selected-suite-${String(i).padStart(5, '0')}-padding-xxxxxxxx.test.ts`
    writeFileSync(join(testsDir, name), '')
    files.push(`tests/${name}`)
  }
  const joinedBytes = Buffer.byteLength(files.join('\n'))
  assert.ok(joinedBytes > 128 * 1024, `fixture must exceed MAX_ARG_STRLEN, got ${joinedBytes}`)
  const listPath = join(root, 'selected.files')
  writeFileSync(listPath, `${files.join('\n')}\n`)
  writeFileSync(
    join(root, 'quarantine.json'),
    '{"version":2,"maxQuarantinedCases":0,"maxKernelVerdictQuarantinedCases":0,"entries":[]}\n',
  )

  const r = spawnSync(
    'bash',
    [
      'scripts/run-fast-tests.sh',
      '--check-only',
      '--json',
      '--tests-dir',
      testsDir,
      '--quarantine',
      join(root, 'quarantine.json'),
      '--files-from',
      listPath,
    ],
    { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, timeout: 20_000 },
  )
  assert.doesNotMatch(r.stderr, /Argument list too long/)
  assert.equal(r.status, 0, r.stderr.slice(-2000))
  const report = JSON.parse(r.stdout) as { ok: boolean; selectedFiles: string[] }
  assert.equal(report.ok, true)
  assert.equal(report.selectedFiles.length, files.length)
})
