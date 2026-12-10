/**
 * Queue ↔ server approval-sibling contract: the blast-radius preview carries the exact pending sibling ids
 * each scope would also resolve (`pendingApprovalIds`), and the queue consumes them instead of a client-side
 * re-implementation of route / prefix / host matching. Also pins the board composer's no-silent-truncation
 * contract for `@specialist` posts.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import vm from 'node:vm'
import ts from 'typescript'
import {
  canonicalBoardHandles,
  maxBoardBodyLength,
  newRun,
  parseBoardMentions,
  runCommand,
} from '../src/domain.ts'
import { Store } from '../src/server/store.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const ORIGIN = 'https://app.pending-siblings.example'
const readSrc = (rel: string) => readFileSync(join(REPO_ROOT, rel), 'utf8')

function setupTier3Run(t: test.TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-pending-siblings-'))
  const store = new Store(join(dir, 'kovo.db'))
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const project = store.createProject({
    requestId: randomUUID(),
    name: `Pending siblings ${randomUUID().slice(0, 6)}`,
    environment: 'public',
    seeds: [ORIGIN],
  })
  const created = store.createRun(
    newRun.parse({
      requestId: randomUUID(),
      projectId: project.id,
      goal: 'Verify server-computed pending sibling ids',
      sourceMode: 'public',
      capabilityTier: 3,
      approvalPolicy: 'auto_review',
    }),
  )
  store.command(
    runCommand.parse({
      requestId: randomUUID(),
      runId: created.id,
      action: 'discover',
      consent: true,
    }),
  )
  const discovered = store.run(created.id)
  store.command(
    runCommand.parse({
      requestId: randomUUID(),
      runId: discovered.id,
      action: 'scope',
      assetIds: discovered.candidates.map(c => c.id),
      expectedScopeRevision: discovered.scopeRevision,
      consent: true,
      capabilityTier: 3,
      approvalPolicy: 'auto_review',
    }),
  )
  store.updateRun(discovered.id, { phase: 'investigation', status: 'running' })
  const run = store.run(discovered.id)
  const worker = store.makeWorker(
    run,
    'investigation',
    run.candidates[0],
    'Sibling worker',
    'Verify siblings',
    {
      sourceOrigins: [ORIGIN],
    },
  )
  const card = (method: string, pathAndQuery: string, personaHandle: string) =>
    store.createApprovalRequest(store.run(run.id), worker, {
      origin: ORIGIN,
      method,
      pathAndQuery,
      personaHandle,
      rationale: `${personaHandle} ${method} ${pathAndQuery}`,
      requestPreview: '{}',
      riskLevel: 'low',
    })
  return { store, runId: run.id, card }
}

test('blast-radius preview returns the exact pending sibling ids per scope, persona-bound unless crossPersona', t => {
  const { store, runId, card } = setupTier3Run(t)
  const primary = card('POST', '/api/v1/users/42', 'alice')
  const routeTwin = card('POST', '/api/v1/users/43', 'alice')
  const prefixSibling = card('POST', '/api/v1/orders/9', 'alice')
  const hostSibling = card('PATCH', '/api/v1/profile', 'alice')
  const bobRouteTwin = card('POST', '/api/v1/users/44', 'bob')

  const bound = store.runsRepo.previewApprovalBlastRadius(runId, primary.id)
  assert.deepEqual(bound.once.pendingApprovalIds, [])
  assert.deepEqual(bound.route.pendingApprovalIds, [routeTwin.id])
  assert.deepEqual(
    new Set(bound.prefix.pendingApprovalIds),
    new Set([routeTwin.id, prefixSibling.id]),
  )
  assert.deepEqual(
    new Set(bound.host_nondestructive.pendingApprovalIds),
    new Set([routeTwin.id, prefixSibling.id, hostSibling.id]),
  )
  for (const scope of ['route', 'prefix', 'host_nondestructive'] as const) {
    assert.equal(
      bound[scope].pendingApprovalCount,
      bound[scope].pendingApprovalIds.length + 1,
      `${scope} count = ids + self`,
    )
    assert.equal(
      bound[scope].pendingApprovalIds.includes(primary.id),
      false,
      `${scope} ids exclude the card itself`,
    )
  }

  const cross = store.runsRepo.previewApprovalBlastRadius(runId, primary.id, { crossPersona: true })
  assert.deepEqual(
    new Set(cross.route.pendingApprovalIds),
    new Set([routeTwin.id, bobRouteTwin.id]),
  )
})

test('queue consumes server pendingApprovalIds and never truncates the follow-up hint', () => {
  const queue = readSrc('src/components/run/views/queue.tsx')
  assert.equal(
    queue.includes('matchingPendingApprovalIds'),
    false,
    'client sibling matcher must stay deleted',
  )
  assert.match(
    queue,
    /serverPreviews\?\.\[s\]\.pendingApprovalIds/,
    'sibling keys come from the server preview',
  )
  assert.equal(
    /hint: `Follow up on[^`]*`\.slice\(/.test(queue),
    false,
    'follow-up hint must not be silently sliced',
  )
})

test('board composer never slices @specialist posts; over-limit posts are blocked with a live counter', () => {
  const src = readSrc('src/components/run/coordinator.tsx')
  const start = src.indexOf('export const NON_WAKEABLE_BOARD_HANDLES')
  const end = src.indexOf('/** One approval row:', start)
  assert.ok(start >= 0 && end > start)
  const { outputText } = ts.transpileModule(src.slice(start, end), {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
  })
  const mod = { exports: {} as Record<string, unknown> }
  vm.runInNewContext(outputText, {
    exports: mod.exports,
    module: mod,
    Set,
    canonicalBoardHandles,
    maxBoardBodyLength,
    parseBoardMentions,
  })
  const composerCommandForText = mod.exports.composerCommandForText as (
    content: string,
    raw: string,
  ) => { action: string; body?: string }
  const long = `@auth ${'x'.repeat(maxBoardBodyLength + 50)}`
  const cmd = composerCommandForText(long, long)
  assert.equal(cmd.action, 'board_post')
  assert.equal(
    cmd.body,
    long,
    'peer post body must be the full operator text (schema is the only length enforcer)',
  )

  assert.match(
    src,
    /disabled=\{!draftCommand \|\| boardOverLimit\}/,
    'Send is disabled above the board body limit',
  )
  assert.match(
    src,
    /if \(!draftCommand \|\| boardOverLimit\) return/,
    'Enter / ⌘↵ submit is blocked above the limit',
  )
  assert.match(src, /data-testid="board-composer-counter"/, 'live counter renders for board posts')
})

test('rail drops the dead confirmed badge and shows the live label for the active run', () => {
  const rail = readSrc('src/components/run/rail.tsx')
  assert.equal(rail.includes('railConfirmedCount'), false)
  assert.match(rail, /runLabel\(r\.goal, active \? detail\.run\.label : null\)/)
  assert.match(
    readSrc('src/components/run/palette.tsx'),
    /runLabel\(r\.goal, r\.id === model\.run\.id \? model\.run\.label : null\)/,
  )
})
