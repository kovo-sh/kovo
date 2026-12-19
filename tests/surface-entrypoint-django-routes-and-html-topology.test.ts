/**
 * Canary-10 v14 P1-3a (hermetic, <5s):
 * - a bare-call module-level route table with relative patterns (`urlpatterns = [path("a/", views.h, name=...)]`)
 *   indexes the last POSITIONAL argument as the handler (a keyword argument never wins), through the run's real
 *   polyglot IR;
 * - a receiver call whose last positional argument is a literal (`s.rsplit("/", 1)`) is never an entrypoint;
 * - server-rendered `.html` / `.htm` templates count as non-code in the repo topology digest;
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import { ENTRYPOINT_SINK_INDEX_MAX_BYTES } from '../src/server/core/budgets/run-safety-budgets-whitebox.ts'
import { buildRepoTopologyDigest } from '../src/server/discovery/repo-topology.ts'
import { buildEntrypointSinkIndex } from '../src/server/discovery/surface-entrypoint-sink-index.ts'
import { createPolyglotSyntaxIndex } from '../src/server/discovery/syntax/index.ts'
import {
  closePolyglotParseClient,
  createPolyglotLowerFn,
} from '../src/server/discovery/syntax/polyglot-client.ts'

after(() => closePolyglotParseClient())

const URLS = [
  'from django.urls import path',
  'from . import views',
  '',
  'urlpatterns = [',
  '    path("notifications/search/", views.search_items, name="search_items"),',
  '    path("lists/", views.ListView.as_view()),',
  ']',
  '',
  'def split_name(name):',
  '    return name.rsplit("/", 1)',
  '',
  'def local_table():',
  '    return [path("nested/", views.nested)]',
  '',
].join('\n')

type Row = Record<string, unknown> & { kind: string; at: string; symbol: string }

function entrypoints(files: Record<string, string>): Row[] {
  const host = createPolyglotSyntaxIndex(
    createPolyglotLowerFn({ deadlineAtMs: Date.now() + 4_000 }),
  )
  try {
    for (const [rel, text] of Object.entries(files))
      host.syntaxOf({ rel, realpath: `/r/${rel}`, text })
    const index = buildEntrypointSinkIndex({
      files: [],
      syntaxFiles: host.parsedFiles(),
      policy: null,
      maxBytes: ENTRYPOINT_SINK_INDEX_MAX_BYTES,
      shouldStop: () => false,
    })
    return index.text
      .trim()
      .split('\n')
      .filter(Boolean)
      .map(l => JSON.parse(l) as Row)
      .filter(r => r.kind === 'entrypoint')
  } finally {
    host.dispose()
  }
}

describe('Django route tables, callable handlers and template topology', () => {
  test('a bare-call module-level route table indexes the last positional handler', () => {
    const rows = entrypoints({ 'app/urls.py': URLS })
    const search = rows.find(r => r.symbol === 'views.search_items')
    assert.equal(search?.at, 'app/urls.py:5')
    assert.equal(search?.hint, 'path notifications/search/')
    assert.deepEqual(search?.chain, [], 'the keyword argument is neither handler nor chain')
    assert.equal(rows.find(r => r.symbol === 'views.ListView.as_view')?.at, 'app/urls.py:6')
    assert.equal(rows.length, 2, `only the table rows are entrypoints: ${JSON.stringify(rows)}`)
  })

  test('a literal last positional argument (`rsplit("/", 1)`) is never a route handler', () => {
    const rows = entrypoints({ 'app/names.py': 'def f(name):\n    return name.rsplit("/", 1)\n' })
    assert.deepEqual(rows, [])
  })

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
