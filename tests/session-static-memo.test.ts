/**
 * Content-keyed session static-pass memo: inside one `withSessionStaticMemo` scope, runs over fresh copies of the SAME
 * checkout analyse it once (identical surfaces, isolated from caller mutation); a changed file, changed analysis
 * options, or a run the deadline already overtook re-analyses (zero stale reuse); outside a scope nothing is memoized.
 */
import assert from 'node:assert/strict'
import { cpSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test, { after, describe } from 'node:test'
import {
  closePolyglotParseClient,
  polyglotParseClientStats,
} from '../src/server/discovery/syntax/polyglot-client.ts'
import type { LiveRunGraph } from '../src/server/engine/live-adapters.ts'
import type { RuntimeServerAction } from '../src/server/engine/probing-helpers.ts'
import { withSessionStaticMemo } from '../src/server/orchestration/session-static-memo.ts'
import {
  buildSessionStaticSurface,
  type SessionStaticSurface,
} from '../src/server/orchestration/session-static-surface.ts'
import type { Run } from '../src/server/store.ts'

const roots: string[] = []
after(async () => {
  await closePolyglotParseClient()
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})

const FILES: Record<string, string> = {
  'app/views.py':
    'from flask import Flask\napp = Flask(__name__)\n\n' +
    "@app.route('/api/orgs/<org_id>/export')\n@login_required\ndef export_org(org_id):\n    return org_id\n\n" +
    "@app.route('/api/orgs/<org_id>/public')\ndef public_org(org_id):\n    return org_id\n",
  'api/routes.ts':
    "import express from 'express'\nconst r = express.Router()\n" +
    "r.get('/api/items/:itemId', requireAuth, getItem)\nr.post('/api/items/:itemId', putItem)\n" +
    'function getItem(req) {\n  return req.params.itemId\n}\nfunction putItem(req) {\n  return req.body.ownerId\n}\n',
  'openapi.json': JSON.stringify({
    openapi: '3.0.0',
    paths: { '/api/items/{itemId}': { get: { responses: {} } } },
  }),
}

function checkout(): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-static-memo-src-'))
  roots.push(root)
  for (const [rel, content] of Object.entries(FILES)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), content)
  }
  return root
}

/** A fresh copy of `src` at a new path (what each harness case mounts). */
function copyOf(src: string): string {
  const parent = mkdtempSync(join(tmpdir(), 'kovo-static-memo-copy-'))
  roots.push(parent)
  const dest = join(parent, 'app-a')
  cpSync(src, dest, { recursive: true })
  return dest
}

interface Pass {
  readonly surface: SessionStaticSurface
  readonly memo: Record<string, unknown> | undefined
  readonly grammarCalls: number
}

function pass(
  repoDir: string,
  opts: { actions?: readonly RuntimeServerAction[]; deadlineMs?: number } = {},
): Pass {
  const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
  const graph = {
    signal: new AbortController().signal,
    storage: {
      event: (_r: string, kind: string, _m: string, detail: Record<string, unknown>) =>
        events.push({ kind, detail }),
    },
  } as unknown as LiveRunGraph
  const before = polyglotParseClientStats().calls
  const surface = buildSessionStaticSurface({
    graph,
    run: { id: 'run_static_memo' } as Run,
    assignmentId: 'asg_memo',
    repoDir,
    runtimeServerActions: opts.actions ?? [],
    deadlineMs: opts.deadlineMs ?? Number.POSITIVE_INFINITY,
  })
  return {
    surface,
    memo: events.find(e => e.kind === 'session.static_surface.memo')?.detail,
    grammarCalls: polyglotParseClientStats().calls - before,
  }
}

describe('session static-pass memo', () => {
  test('copies of one checkout analyse once; hits are identical and isolated from caller mutation', async () => {
    const src = checkout()
    await withSessionStaticMemo(async () => {
      const first = pass(copyOf(src))
      assert.equal(first.memo?.kind, 'miss')
      assert.equal(first.memo?.stored, true, JSON.stringify(first.memo))
      assert.ok(first.grammarCalls > 0, 'the miss ran the grammar phase')
      assert.ok(first.surface.routeIr.length > 0, 'fixture yields route IR')
      const snapshot = structuredClone(first.surface)
      // A caller mutating its own view never poisons the memo.
      ;(first.surface.routeIr as unknown[]).length = 0
      const second = pass(copyOf(src))
      assert.equal(second.memo?.kind, 'hit')
      assert.equal(second.grammarCalls, 0, 'a hit runs no analyzer work')
      assert.deepEqual(second.surface, snapshot)
      ;(second.surface.policyLeads as unknown[]).push('poison')
      const third = pass(copyOf(src))
      assert.equal(third.memo?.kind, 'hit')
      assert.deepEqual(third.surface, snapshot)
    })
    // The uncached pass is structurally identical to the memoized one (and emits no memo event outside a scope).
    const plain = pass(copyOf(src))
    assert.equal(plain.memo, undefined)
    assert.ok(plain.grammarCalls > 0)
    await withSessionStaticMemo(async () =>
      assert.deepEqual(pass(copyOf(src)).surface, plain.surface),
    )
  })

  test('concurrent cases in one scope analyse once', async () => {
    const src = checkout()
    await withSessionStaticMemo(async () => {
      const runs = await Promise.all([0, 1, 2].map(async () => pass(copyOf(src))))
      assert.deepEqual(runs.map(r => r.memo?.kind).sort(), ['hit', 'hit', 'miss'])
      assert.equal(runs.filter(r => r.grammarCalls > 0).length, 1)
      assert.deepEqual(runs[1]!.surface, runs[0]!.surface)
      assert.deepEqual(runs[2]!.surface, runs[0]!.surface)
    })
  })

  test('a changed file, new file, changed options or a past deadline re-analyses (zero stale reuse)', async () => {
    const src = checkout()
    await withSessionStaticMemo(async () => {
      assert.equal(pass(copyOf(src)).memo?.kind, 'miss')
      const edited = copyOf(src)
      writeFileSync(join(edited, 'openapi.json'), JSON.stringify({ openapi: '3.0.0', paths: {} }))
      const afterEdit = pass(edited)
      assert.equal(afterEdit.memo?.kind, 'miss')
      assert.equal(
        afterEdit.surface.routeIr.length,
        0,
        'the edited spec is analysed, not the cached one',
      )
      const added = copyOf(src)
      writeFileSync(join(added, 'app/extra.py'), 'x = 1\n')
      assert.equal(pass(added).memo?.kind, 'miss')
      const action: RuntimeServerAction = {
        origin: 'http://127.0.0.1:3000',
        actionId: 'a'.repeat(40),
        exportName: 'archive',
      }
      assert.equal(pass(copyOf(src), { actions: [action] }).memo?.kind, 'miss')
      const late = pass(copyOf(src), { deadlineMs: Date.now() - 1 })
      assert.equal(late.memo?.kind, 'bypass')
      assert.equal(late.memo?.reason, 'run_not_live')
      assert.equal(
        late.surface.routeIr.length,
        0,
        'the overtaken run degrades afresh, never a cached hit',
      )
      assert.equal(pass(copyOf(src)).memo?.kind, 'hit', 'the original key still hits')
    })
    // A settled scope drops its table.
    await withSessionStaticMemo(async () => assert.equal(pass(copyOf(src)).memo?.kind, 'miss'))
  })

  test('a file a grammar bound left unparsed (no counted fault) is never stored', async () => {
    // A worker-side bound (`maxCstNodes` here; a call timeout / parse cancel in production) returns an unparsed
    // `budget_exceeded` file without bumping the client's fault counter: the partial analysis must not be reused.
    const src = checkout()
    writeFileSync(join(src, 'app/bulk.py'), 'a=1\n'.repeat(60_000))
    await withSessionStaticMemo(async () => {
      const first = pass(copyOf(src))
      assert.equal(first.memo?.kind, 'miss')
      assert.equal(first.memo?.stored, false, JSON.stringify(first.memo))
      assert.equal(first.memo?.reason, 'not_reusable')
      const second = pass(copyOf(src))
      assert.equal(second.memo?.kind, 'miss', 'the bounded partial is re-analysed, never a hit')
      assert.ok(second.grammarCalls > 0)
    })
  })
})
