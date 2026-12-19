/**
 * C98 W0C formal-parameter handler input keys (hermetic, <5s):
 * - a Django route table (`urls.py`) resolves its handler cross-file to `views.py` (`handlerAt`), and the entrypoint
 *   row's `inputKeys` are exactly the literal keys read off the handler's formal parameter (`request.GET.get('next')`,
 *   `request.POST['username']`): containers (`GET`, `POST`) and called members (`get`) are never keys;
 * - a TS / Express registration resolves an imported handler cross-file; property leaves, subscripts, member-call
 *   string arguments and destructured names rooted on a formal are keys, nested-closure parameters and module
 *   globals never are, and an inline handler is its own definition;
 * - the index carries no `id_refs` rows and reports the `input_keys` / `handlers_resolved` counters.
 */
import assert from 'node:assert/strict'
import { after, describe, test } from 'node:test'
import { ENTRYPOINT_SINK_INDEX_MAX_BYTES } from '../src/server/core/budgets/run-safety-budgets-whitebox.ts'
import {
  buildEntrypointSinkIndex,
  type EntrypointSinkIndexInput,
} from '../src/server/discovery/surface-entrypoint-sink-index.ts'
import { createPolyglotSyntaxIndex } from '../src/server/discovery/syntax/index.ts'
import {
  closePolyglotParseClient,
  createPolyglotLowerFn,
} from '../src/server/discovery/syntax/polyglot-client.ts'

after(() => closePolyglotParseClient())

const URLS = [
  'from django.urls import path',
  'from app import views',
  '',
  'urlpatterns = [',
  '    path("login/", views.login_view, name="login"),',
  ']',
  '',
].join('\n')

const VIEWS = [
  'from django.shortcuts import redirect, render',
  '',
  'def login_view(request):',
  "    target = request.GET.get('next')",
  "    user = request.POST['username']",
  "    settings_flag = CONFIG['debug']",
  "    return redirect(target or '/')",
  '',
].join('\n')

const ROUTES_TS = [
  "import express from 'express'",
  "import { updateProfile } from './handlers/profile'",
  'const router = express.Router()',
  "router.post('/profile', updateProfile)",
  "router.get('/search', (req, res) => res.json(req.query['term']))",
  '',
].join('\n')

const PROFILE_TS = [
  'export function updateProfile(req, res) {',
  '  const { displayName } = req.body',
  '  const email = req.body.email.trim()',
  "  const host = req.get('host')",
  '  const ids = req.body.items.map(item => item.sku)',
  '  res.json({ displayName, email, host, ids, env: process.env.HOME })',
  '}',
  '',
].join('\n')

type Row = Record<string, unknown> & { kind: string; at: string; symbol: string }

function build(over: Partial<EntrypointSinkIndexInput>) {
  const index = buildEntrypointSinkIndex({
    files: [],
    syntaxFiles: [],
    policy: null,
    maxBytes: ENTRYPOINT_SINK_INDEX_MAX_BYTES,
    shouldStop: () => false,
    ...over,
  })
  const rows = index.text
    .trim()
    .split('\n')
    .filter(Boolean)
    .map(l => JSON.parse(l) as Row)
  return { rows, counts: index.counts }
}

function lowered(files: Record<string, string>): EntrypointSinkIndexInput['syntaxFiles'] {
  const host = createPolyglotSyntaxIndex(
    createPolyglotLowerFn({ deadlineAtMs: Date.now() + 4_000 }),
  )
  try {
    for (const [rel, text] of Object.entries(files))
      host.syntaxOf({ rel, realpath: `/r/${rel}`, text })
    return host.parsedFiles()
  } finally {
    host.dispose()
  }
}

describe('formal-parameter handler input keys', () => {
  test('Django urls.py -> views.py: cross-file handlerAt and formal-rooted literal keys', () => {
    const syntaxFiles = lowered({ 'app/urls.py': URLS, 'app/views.py': VIEWS })
    assert.equal(syntaxFiles.length, 2)
    const { rows, counts } = build({ syntaxFiles })
    const ep = rows.find(r => r.kind === 'entrypoint' && r.symbol === 'views.login_view')
    assert.equal(ep?.at, 'app/urls.py:5')
    assert.equal(ep?.handlerAt, 'app/views.py:3')
    assert.deepEqual(ep?.inputKeys, ['next', 'username'])
    assert.equal(counts['surface.entrypoint_sink_index.handlers_resolved'], 1)
    assert.equal(counts['surface.entrypoint_sink_index.input_keys'], 2)
    assert.ok(rows.every(r => r.kind !== 'id_refs'))
  })

  test('TS: imported handler resolves cross-file; inline handler is its own definition', () => {
    const files = [
      { rel: 'src/routes.ts', ext: '.ts', text: ROUTES_TS },
      { rel: 'src/handlers/profile.ts', ext: '.ts', text: PROFILE_TS },
    ]
    const { rows, counts } = build({ files })
    const profile = rows.find(r => r.kind === 'entrypoint' && r.symbol === 'updateProfile')
    assert.equal(profile?.handlerAt, 'src/handlers/profile.ts:1')
    assert.deepEqual(profile?.inputKeys, ['displayName', 'email', 'host', 'items'])
    const inline = rows.find(r => r.kind === 'entrypoint' && r.hint === 'get /search')
    assert.equal(inline?.handlerAt, 'src/routes.ts:5')
    assert.deepEqual(inline?.inputKeys, ['term'])
    assert.equal(counts['surface.entrypoint_sink_index.handlers_resolved'], 2)
    assert.equal(counts['surface.entrypoint_sink_index.input_keys'], 5)
  })
})
