/**
 * Canary-10 v14 P1-3a (hermetic, <5s): server-rendered `.html` / `.htm` templates count as non-code in the repo
 * topology digest.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { buildRepoTopologyDigest } from '../src/server/discovery/repo-topology.ts'

describe('template topology', () => {
  test('`.html` / `.htm` server templates count as non-code in the topology digest', () => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-topology-html-'))
    try {
      mkdirSync(join(root, 'templates'))
      writeFileSync(
        join(root, 'templates', 'search.html'),
        '<ul>{% for i in items %}{% endfor %}</ul>\n',
      )
      writeFileSync(join(root, 'templates', 'legacy.htm'), '<p>{{ name }}</p>\n')
      writeFileSync(join(root, 'views.py'), 'def search_items(request):\n    return None\n')
      const { telemetry, repoFiles } = buildRepoTopologyDigest(root)
      assert.equal(telemetry.files, 3)
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })
})
