import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'

import {
  readOpenApiSpecFiles,
  SPEC_NAME_RE,
} from '../src/server/discovery/audit/openapi-yaml-reader.ts'
import { DATA_ACCESS_OBLIGATION_SCAN_DEFAULTS } from '../src/server/run-safety-budgets.ts'
import { cpuTimed } from './helpers/cpu-time.ts'

test('openapi spec-name regex stays linear on separator-heavy names', () => {
  const evil = 'openapi' + '-'.repeat(80)
  const { value: matched, cpuMs } = cpuTimed(() => SPEC_NAME_RE.test(evil))
  assert.equal(matched, false)
  assert.ok(cpuMs < 50, `spec-name match must complete in <50ms CPU (${cpuMs}ms)`)
})

test('openapi spec-name regex matches canonical spec file names', () => {
  for (const name of ['openapi.yaml', 'my-swagger_v2.json', 'api.openapi-3.yml', 'OpenAPI.JSON']) {
    assert.ok(SPEC_NAME_RE.test(name.toLowerCase()), name)
  }
  for (const name of ['openapi.txt', 'myopenapi.yaml', 'openapi--.yaml.bak']) {
    assert.equal(SPEC_NAME_RE.test(name), false, name)
  }
})

test('openapi spec reader accepts long directory entry names', t => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-openapi-spec-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))

  const prefix = 'openapi-'
  const extension = '.yaml'
  const name = prefix + 'a'.repeat(255 - prefix.length - extension.length) + extension
  const spec = 'openapi: 3.0.0\npaths: {}\n'
  writeFileSync(join(root, name), spec)

  assert.deepEqual(readOpenApiSpecFiles(root, DATA_ACCESS_OBLIGATION_SCAN_DEFAULTS), {
    files: [{ rel: name, ext: extension, text: spec }],
    truncated: false,
  })
})
