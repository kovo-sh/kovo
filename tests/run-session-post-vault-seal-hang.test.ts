/**
 * Rung-1 (<5s, $0, no network): the post-vault-seal session hang. After `autorize.vault.tiers`, `openRunSession` runs
 * the synchronous session static surface. A white-box source line holding an unterminated quote followed by a
 * backslash run (an inline email-validation regex literal) sent the policy walkers' backtracking string matcher
 * exponential, pinning the event loop: no deadline timer or abort could fire, so the scan hung to the external kill.
 * Pins: the policy model over that line terminates (bounded in a worker, so a regression fails instead of hanging the
 * suite), the session opens to `session.static_surface.built` promptly, and a passed run deadline degrades every
 * static stage (`aborted`) with a durable event instead of walking.
 */
import assert from 'node:assert/strict'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { Worker } from 'node:worker_threads'
import { composeRun } from '../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { replaceQuotedLiterals } from '../src/server/discovery/audit/source-string-mask.ts'
import type { LiveRunGraph } from '../src/server/engine/live-adapters.ts'
import { openRunSession } from '../src/server/orchestration/run-session.ts'
import { createLlmTurnSource } from '../src/server/orchestration/run-session-turn-sources.ts'
import { buildSessionStaticSurface } from '../src/server/orchestration/session-static-surface.ts'
import '../src/server/remediation/github-connector.ts' // registers the mounted-repo reader port
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { Store } from '../src/server/store.ts'
import type { Run } from '../src/server/store.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { cpuTimed } from './helpers/cpu-time.ts'

const ORIGIN = 'https://post-vault-seal.example.test'
/** Unterminated quote + an 80-backslash run: Fibonacci(80) paths for the retired `(?:\\.|(?!\1).)*` matcher. */
const PATHOLOGICAL_LINE = `export const EMAIL_RE = /^'${'\\'.repeat(80)}x$/`
const GUARDED_SOURCE = [
  'export function requireRole(user: { roles: string[] }, allowed: string[]) {',
  "  if (!allowed.includes(user.roles[0] ?? '')) throw new Error('forbidden')",
  '}',
  'export function deleteProject(user: { roles: string[] }, id: string) {',
  "  requireRole(user, ['ADMIN', 'OWNER'])",
  '  return id',
  '}',
  PATHOLOGICAL_LINE,
  '',
].join('\n')

const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

/** A mounted white-box repo (`<reposDir>/<owner>/<repo>`) whose role-guarded source holds the pathological line. */
function mountRepo(reposDir: string): string {
  const repo = join(reposDir, 'local', 'fx')
  mkdirSync(join(repo, 'src'), { recursive: true })
  writeFileSync(join(repo, 'src', 'admin-guard.ts'), GUARDED_SOURCE)
  return repo
}

test('the quoted-literal mask is linear on the pathological line and keeps the matcher pairing', () => {
  const { value: masked, cpuMs } = cpuTimed(() =>
    replaceQuotedLiterals(PATHOLOGICAL_LINE, () => '""'),
  )
  assert.equal(masked, PATHOLOGICAL_LINE)
  assert.ok(cpuMs < 1000, `unterminated quote stays plain text in linear time (${cpuMs}ms CPU)`)
  const tag = (s: string): string => `<${s}>`
  assert.equal(replaceQuotedLiterals(`f('a', "b\\"c", \`d\`)`, tag), `f(<'a'>, <"b\\"c">, <\`d\`>)`)
  assert.equal(replaceQuotedLiterals("a('x\ny')", tag), "a('x\ny')", 'a literal never spans lines')
  assert.equal(
    replaceQuotedLiterals("'it\\'s", tag),
    "<'it\\'>s",
    'no plain close: the escaped quote closes',
  )
})

test('the policy model over the pathological source terminates (bounded worker: a regression fails, never hangs)', async () => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-post-vault-seal-policy-'))
  dirs.push(root)
  const repo = mountRepo(root)
  const url = new URL('../src/server/discovery/audit/policy-model-extractor.ts', import.meta.url)
    .href
  const worker = new Worker(
    `const { parentPort, workerData } = require('node:worker_threads')
     import(workerData.url).then(m => parentPort.postMessage(m.extractPolicyModel({ repoRoot: workerData.repo }).filesScanned))`,
    { eval: true, workerData: { url, repo } },
  )
  let timer: NodeJS.Timeout | undefined
  const outcome = await Promise.race([
    new Promise<number>((resolve, reject) => {
      worker.once('message', resolve)
      worker.once('error', reject)
    }),
    new Promise<'hung'>(resolve => {
      timer = setTimeout(() => resolve('hung'), 4000)
    }),
  ])
  clearTimeout(timer)
  await worker.terminate()
  assert.notEqual(
    outcome,
    'hung',
    'extractPolicyModel pinned its thread on the pathological literal',
  )
  assert.equal(outcome, 1)
})

async function approvedRun(storage: Store): Promise<string> {
  const { runId } = await setupApprovedRun(storage, {
    environment: 'public',
    seeds: [ORIGIN],
    tier: 2,
    budgetRequests: 10,
    personas: [
      {
        handle: 'owner-a',
        roleLabel: 'org-a owner',
        authKind: 'bearer',
        secret: `tok_seal_${randomUUID().replace(/-/g, '')}`,
      },
    ],
  })
  storage.updateRun(runId, { status: 'running', phase: 'threat_model' })
  return runId
}

test('openRunSession over the pathological white-box repo reaches session.static_surface.built promptly', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-post-vault-seal-'))
  dirs.push(dir)
  const storage = new Store(dir)
  const runId = await approvedRun(storage)
  t.after(() => {
    disposeRunScope(runId)
    storage.close()
  })
  const repo = mountRepo(join(dir, 'repos', storage.run(runId).projectId))
  const graph = composeRun(
    {
      storage,
      broker: {
        executeHttp: async () => {
          throw new Error('no network in post-vault-seal test')
        },
      } as never,
      personaAuth: new PersonaAuthManager(),
      canaryBroker: new CanaryBroker({ storage }),
      profiles: [],
      signal: new AbortController().signal,
      maxDurationMs: 60_000,
      permitted: () => true,
    },
    storage.run(runId),
  )
  const started = Date.now()
  const session = openRunSession(graph, storage.run(runId), createLlmTurnSource())
  checkPerfBudget({
    file: import.meta.filename,
    name: 'session-open-pathological-repo',
    ms: Date.now() - started,
    budgetMs: 4000,
  })
  assert.equal(session.repoDir, repo, 'the static surface walked the mounted white-box repo')
  const kinds = storage.eventsAfter(runId, 0).map(e => e.kind)
  assert.ok(kinds.includes('session.static_surface.built'), 'the static surface completed')
  assert.equal(kinds.includes('session.advisory_stage.degraded'), false, 'no stage degraded')
  await session.dispose()
  assert.equal(session.closed, true)
})

test('a passed run deadline degrades every static stage (aborted) with a durable event instead of walking', () => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-post-vault-seal-deadline-'))
  dirs.push(root)
  const repo = mountRepo(root)
  const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
  const graph = {
    signal: new AbortController().signal,
    storage: {
      event: (_runId: string, kind: string, _message: string, detail: Record<string, unknown>) => {
        events.push({ kind, detail })
      },
    },
  } as unknown as LiveRunGraph
  const surface = buildSessionStaticSurface({
    graph,
    run: { id: 'run_post_vault_seal_deadline' } as Run,
    assignmentId: 'asg_deadline',
    repoDir: repo,
    runtimeServerActions: [],
    deadlineMs: Date.now() - 1,
  })
  assert.equal(
    surface.routeIr.length + surface.policyLeads.length + surface.diskSdlOperations.length,
    0,
  )
  const degraded = events.filter(e => e.kind === 'session.advisory_stage.degraded')
  assert.deepEqual(
    degraded.map(e => e.detail.stage),
    ['session.route_ir', 'session.policy_model', 'session.data_access_obligations'],
  )
  for (const e of degraded) {
    const failures = e.detail.failures as ReadonlyArray<{ readonly code: string }>
    assert.deepEqual(
      failures.map(f => f.code),
      ['aborted'],
    )
  }
  assert.equal(events.filter(e => e.kind === 'session.static_surface.built').length, 1)
})
