/**
 * Polyglot syntax index callers (hermetic, <5s): `extractPolicyModel` called with no syntax source reads real polyglot
 * IR through an extraction-scoped index, and in a fresh process that never loaded the runtime compute pool the grammar
 * worker boots as the client's own bounded, unref'd isolate (no call-deadline stall) and the process exits unclosed.
 * The run session's static surface attaches its own run-scoped index and reports counts-only syntax coverage.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

import type { LiveRunGraph } from '../src/server/engine/live-adapters.ts'
import { closePolyglotParseClient } from '../src/server/discovery/syntax/polyglot-client.ts'
import { buildSessionStaticSurface } from '../src/server/orchestration/session-static-surface.ts'
import type { Run } from '../src/server/store.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const roots: string[] = []
after(async () => {
  await closePolyglotParseClient()
  for (const root of roots) rmSync(root, { recursive: true, force: true })
})

const GUARDED_VIEW = [
  'from functools import wraps',
  '',
  'def admin_required(fn):',
  '    @wraps(fn)',
  '    def inner(request, *args, **kwargs):',
  "        if request.user.role != 'admin':",
  '            raise PermissionDenied()',
  '        return fn(request, *args, **kwargs)',
  '    return inner',
  '',
  '@admin_required',
  'def delete_project(request, project_id):',
  '    return project_id',
  '',
].join('\n')

function fixture(files: Readonly<Record<string, string>>): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-syntax-callers-'))
  roots.push(root)
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text, 'utf8')
  }
  return root
}

test('extractPolicyModel in a fresh process without the runtime pool reads real polyglot IR and exits', async t => {
  const url = (rel: string) => JSON.stringify(pathToFileURL(join(repoRoot, rel)).href)
  const script = [
    `const { extractPolicyModel } = await import(${url('src/server/discovery/audit/policy-model-extractor.ts')})`,
    `const { isComputePoolRegistered } = await import(${url('src/server/core/ports/runtime-discovery.ts')})`,
    `const started = Date.now()`,
    `const index = { files: [{ rel: 'app/views.py', ext: '.py', text: ${JSON.stringify(GUARDED_VIEW)} }], truncated: false, bytesRead: 0 }`,
    `const model = extractPolicyModel({ index, env: {} })`,
    `const out = { coverage: model.syntaxCoverage, ms: Date.now() - started, pool: isComputePoolRegistered() }`,
    `console.log(JSON.stringify(out))`,
  ].join('\n')
  const env = { ...process.env }
  delete env.NODE_TEST_CONTEXT
  const started = Date.now()
  const child = await spawnAsync(
    t,
    process.execPath,
    ['--disable-proto=delete', '--input-type=module', '-e', script],
    { cwd: repoRoot, env, timeout: 4_500 },
  )
  assert.equal(child.status, 0, child.stderr)
  checkPerfBudget({
    file: import.meta.filename,
    name: 'parse-client-exit',
    ms: Date.now() - started,
    budgetMs: 4_500,
  })
  const out = JSON.parse(child.stdout.trim().split('\n').at(-1) ?? '{}') as {
    coverage: Record<string, number>
    ms: number
    pool: boolean
  }
  assert.equal(out.pool, false, 'the runtime compute pool was never loaded')
  assert.equal(out.coverage.parsed, 1, JSON.stringify(out.coverage))
  assert.equal(out.coverage['unparsed.parse_fault'], 0)
  assert.equal(out.coverage['unparsed.budget_exceeded'], 0)
  assert.equal(out.coverage.lineGrammar, 0, 'no caller silently falls back to the line grammar')
  checkPerfBudget({ file: import.meta.filename, name: 'extraction', ms: out.ms, budgetMs: 2_000 })
})

test('the session static surface attaches a run-scoped polyglot syntax index', () => {
  const root = fixture({ 'app/views.py': GUARDED_VIEW })
  const events: { kind: string; detail: Record<string, unknown> }[] = []
  const storage = {
    event: (_runId: string, kind: string, _message: string, detail: Record<string, unknown>) => {
      events.push({ kind, detail })
    },
  }
  const graph = { signal: new AbortController().signal, storage } as unknown as LiveRunGraph
  buildSessionStaticSurface({
    graph,
    run: { id: 'run_syntax_callers' } as Run,
    assignmentId: 'asg_syntax',
    repoDir: root,
    runtimeServerActions: [],
    deadlineMs: Date.now() + 30_000,
  })
  const built = events.find(e => e.kind === 'session.static_surface.built')?.detail
  assert.ok(built, JSON.stringify(events.map(e => e.kind)))
  const coverage = built.policySyntaxCoverage as Record<string, number> | null
  assert.ok(coverage, 'policy stage ran and reported syntax coverage')
  assert.equal(coverage.parsed, 1, JSON.stringify(coverage))
  assert.equal(coverage.lineGrammar, 0)
})
