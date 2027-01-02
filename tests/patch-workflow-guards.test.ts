/**
 * Verified patch workflow guards (hermetic, <5s):
 *   - repo resolution strips the `/repos/` mount prefix from the first mounted repo;
 *   - duplicate `runId`/`findingId` requests share one in-flight workflow, cleaned up once it settles;
 *   - a patch the run's budget does not pay for says so in plain words; every other failure keeps its own;
 *   - a Gate-6 setup failure is surfaced (event), releases its retest assignment, and withholds the proposal;
 *   - author `fixBefore snippet not found` / tool exceptions become structured feedback inside the session;
 *   - a throwing repair round keeps the earlier evaluated attempt;
 *   - a transport error on the post-patch baseline probe is `withheld` / `retest_inconclusive`, not `breaks_callers`;
 *   - the author's snippet match, `read` / `rg` tools, and Gate-1 syntax check return raw facts (no pick, pad, hide or cut).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import type { ClaimHandle } from '../src/server/assignment-claim.ts'
import { PATCH_AUTHOR_BUDGETS } from '../src/server/core/budgets/run-safety-budgets-patch-author.ts'
import {
  failGate6Setup,
  GATE6_SETUP_FAILED_EVENT,
  gate6SetupFailedStatus,
  PatchOverBudgetError,
  resolvePatchWorkflowRepo,
  runPatchWorkflowSingleFlight,
} from '../src/server/orchestration/execution-patch-workflow-guards.ts'
import {
  runExecutionPatchWorkflow,
  type PatchWorkflowHost,
} from '../src/server/orchestration/execution-patch-workflow.ts'
import {
  buildUnifiedDiffFromSnippet,
  generateAndReviewPatch,
} from '../src/server/remediation/patch-workflow.ts'
import { createPatchAuthorSession } from '../src/server/remediation/patch-workflow-author.ts'
import {
  PATCH_AUTHOR_TOOL_TRUNCATED_COUNTER,
  runAuthorTool,
} from '../src/server/remediation/patch-workflow-author-tools.ts'
import { evaluateGate6BaselineDecision } from '../src/server/remediation/patch-workflow-gate6-baseline.ts'
import type {
  PatchLlmCall,
  PatchWorkflowParams,
} from '../src/server/remediation/patch-workflow-types.ts'
import { projectReposMount } from '../src/server/orchestration/execution-grants.ts'
import { verifyPatchApplicability } from '../src/server/remediation/patch-workflow-validate.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import {
  loopbackModel,
  type ModelAnswer,
  seedPatchRun,
  seedPricedModel,
} from './helpers/patch-budget-run.ts'
import { storeScratchDir } from './helpers/store-scratch-root.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { withEnv } from './helpers/with-env.ts'
import { NoWorker, type OnWorker } from '../src/server/storage/assignment-machine.ts'

type T = { after: (fn: () => void) => void }

const APP_SOURCE = 'export function getInvoice(req, db) {\n  return db.invoice(req.params.id)\n}\n'

function repoFixture(t: T): { reposDir: string } {
  const reposDir = mkdtempSync(join(tmpdir(), 'kovo-b5-guards-'))
  t.after(() => rmSync(reposDir, { recursive: true, force: true }))
  mkdirSync(join(reposDir, 'app'))
  writeFileSync(join(reposDir, 'app', 'app.js'), APP_SOURCE)
  return { reposDir }
}

function params(reposDir: string, authorLlmCall: PatchLlmCall): PatchWorkflowParams {
  const finding = {
    id: 'f-1',
    title: 'Cross-tenant invoice read',
    cwe: 'CWE-639',
    category: 'broken-access-control',
    severity: 'high',
    origin: 'http://127.0.0.1:1',
    reason: 'No owner check.',
    impact: 'Foreign invoice disclosure.',
    remediation: 'Enforce the owner check.',
    codeLocations: [],
  } as unknown as PatchWorkflowParams['finding']
  return {
    runId: 'run-1',
    finding,
    repo: 'app',
    reposDir,
    authorLlmCall,
    registryPolicy: 'offline_only',
  }
}

const patchReply = (fixBefore: string, diff?: string) =>
  JSON.stringify({
    coverageInventory: [],
    fixBefore,
    fixAfter: '  return db.invoiceForOwner(req.params.id, req.user.tenantId)',
    ...(diff !== undefined ? { diff } : {}),
    codeLocations: [{ file: 'app.js', startLine: 2, endLine: 2 }],
    rationale: 'Scope the lookup to the caller tenant.',
  })

function scriptedCall(replies: Array<string | Error>, prompts: string[]): PatchLlmCall {
  return async ({ userPrompt }) => {
    prompts.push(userPrompt)
    const next = replies.shift()
    if (next === undefined) throw new Error('script exhausted')
    if (next instanceof Error) throw next
    return next
  }
}

test('repo resolution strips the /repos/ mount prefix; override and cited repo win', () => {
  assert.equal(resolvePatchWorkflowRepo(undefined, undefined, ['/repos/acme-api']), 'acme-api')
  assert.equal(resolvePatchWorkflowRepo('  pinned ', 'cited', ['/repos/acme-api']), 'pinned')
  assert.equal(resolvePatchWorkflowRepo(undefined, 'cited', ['/repos/acme-api']), 'cited')
  assert.throws(() => resolvePatchWorkflowRepo(undefined, undefined, []), /No mounted source/)
})

test('single-flight shares the in-flight promise per run/finding and clears it once settled', async () => {
  let starts = 0
  let release!: (v: string) => void
  const start = () => {
    starts += 1
    return new Promise<string>(resolve => {
      release = resolve
    })
  }
  const a = runPatchWorkflowSingleFlight('r', 'f', start)
  const b = runPatchWorkflowSingleFlight('r', 'f', start)
  assert.equal(a, b)
  const other = runPatchWorkflowSingleFlight('r', 'f2', async () => 'other')
  assert.notEqual(other, a)
  assert.equal(starts, 1)
  release('done')
  assert.equal(await a, 'done')
  await runPatchWorkflowSingleFlight('r', 'f', async () => {
    starts += 1
    throw new Error('boom')
  }).catch(() => undefined)
  assert.equal(starts, 2, 'a settled workflow is not reused')
  await runPatchWorkflowSingleFlight('r', 'f', async () => {
    starts += 1
    return 'x'
  })
  assert.equal(starts, 3, 'a rejected workflow is cleaned up too')
})

test('runExecutionPatchWorkflow: duplicate clicks share one workflow (one storage read)', async () => {
  let reads = 0
  const host = {
    storage: {
      run: () => {
        reads += 1
        throw new Error('run lookup failed')
      },
    },
  } as unknown as PatchWorkflowHost
  const first = runExecutionPatchWorkflow(host, 'run-dup', 'f-dup')
  const second = runExecutionPatchWorkflow(host, 'run-dup', 'f-dup')
  assert.equal(first, second)
  await assert.rejects(first, /run lookup failed/)
  assert.equal(reads, 1)
})

/** Ask for a patch on a real store, with `leftUsd` of a $5 budget left and the model on loopback. */
async function askForPatch(t: T, leftUsd: number, answer: ModelAnswer) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_MODEL: '1' })
  t.after(() => env[Symbol.dispose]())
  const model = await loopbackModel(answer)
  t.after(model.close)
  const dir = storeScratchDir('kovo-patch-budget-')
  const storage = openPrimedStore(dir)
  await seedPricedModel(storage, model.endpoint)
  const { runId, findingId } = await seedPatchRun(storage, leftUsd)
  t.after(() => {
    disposeRunScope(runId)
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const host = {
    storage,
    projectReposMount: (id: string) => projectReposMount({ storage }, id),
    getLabTargetHandle: () => undefined,
    safeEvent: () => undefined,
  } as unknown as PatchWorkflowHost
  const [settled] = await Promise.allSettled([runExecutionPatchWorkflow(host, runId, findingId)])
  return { settled, calls: model.state.calls, run: storage.run(runId) }
}

for (const [leftUsd, reason] of [
  [0, 'This scan’s budget is used up: nothing is left of its $5.00.'],
  [
    0.004,
    'This scan’s budget is used up: less than $0.01 of its $5.00 is left, too little for a patch.',
  ],
  [0.02, 'This scan’s budget is used up: $0.02 of its $5.00 is left, too little for a patch.'],
] as const)
  test(`a patch with $${leftUsd} of the budget left names the reason and sends nothing`, async t => {
    const { settled, calls, run } = await askForPatch(t, leftUsd, 'patch')
    assert.ok(settled.status === 'rejected')
    assert.ok(settled.reason instanceof PatchOverBudgetError, String(settled.reason))
    assert.equal(settled.reason.message, reason)
    assert.equal(settled.reason.budgetUsd, 5)
    assert.equal(calls, 0)
    assert.ok(run.spentUsd <= 5 && run.reservedUsd < 1e-9, 'nothing was spent or stays set aside')
  })

test('a patch with enough of the budget left is generated as before', async t => {
  const { settled, calls } = await askForPatch(t, 4, 'patch')
  assert.ok(settled.status === 'fulfilled', JSON.stringify(settled))
  assert.match(settled.value.diff, /invoiceForOwner/)
  assert.ok(calls > 0)
})

test('a patch that fails for another reason keeps the words of that failure', async t => {
  const { settled, calls } = await askForPatch(t, 4, 'refuses_the_key')
  assert.ok(settled.status === 'rejected')
  assert.ok(!(settled.reason instanceof PatchOverBudgetError))
  assert.equal(settled.reason.message, 'The provider rejected the API key.')
  assert.ok(calls > 0)
})

test('a patch without a usable model tells the person who asked which key failed', async t => {
  const dir = storeScratchDir('kovo-patch-no-model-')
  const storage = openPrimedStore(dir)
  const { runId, findingId } = await seedPatchRun(storage, 4)
  t.after(() => {
    disposeRunScope(runId)
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  await seedPricedModel(storage, 'http://127.0.0.1:9/v1')
  rmSync(join(dir, 'credentials'), { recursive: true })
  const host = {
    storage,
    projectReposMount: (id: string) => projectReposMount({ storage }, id),
    safeEvent: () => assert.fail('no model was resolved'),
  } as unknown as PatchWorkflowHost
  await assert.rejects(
    runExecutionPatchWorkflow(host, runId, findingId),
    /^Error: V9_MODEL_REQUIRED: None of the 1 enabled.*'Priced model': The saved API key is gone/,
  )
})

test('Gate-6 setup failure: event,failed claim settle or queued-row cancel, proposal withheld', () => {
  const events: Array<{ kind: string; detail?: Record<string, unknown> }> = []
  const updates: Array<{ id: string; event: OnWorker['kind'] }> = []
  const host = {
    storage: {
      sendWorker: (id: string, event: OnWorker) => {
        updates.push({ id, event: event.kind })
        return { ok: false, error: NoWorker.Ended } as const
      },
    },
    safeEvent: (_r: string, kind: string, _m: string, detail?: Record<string, unknown>) => {
      events.push({ kind, ...(detail ? { detail } : {}) })
    },
  }
  const settled: unknown[] = []
  const claim = {
    assignmentId: 'a-claimed',
    settle: (input: unknown) => settled.push(input),
  } as unknown as ClaimHandle
  const err = failGate6Setup(host, {
    runId: 'r',
    findingId: 'f',
    error: new Error('spec row missing'),
    claim,
    queuedAssignmentId: 'a-claimed',
  })
  assert.equal(err, 'spec row missing')
  assert.deepEqual(settled, [
    { status: 'failed', outcome: 'Patch Gate 6 setup failed: spec row missing' },
  ])
  assert.equal(updates.length, 0)

  failGate6Setup(host, {
    runId: 'r',
    findingId: 'f',
    error: new Error('claim lost'),
    claim: null,
    queuedAssignmentId: 'a-queued',
  })
  assert.deepEqual(updates, [{ id: 'a-queued', event: 'Cancel' }])
  assert.deepEqual(
    events.map(e => [e.kind, e.detail?.assignmentId]),
    [
      [GATE6_SETUP_FAILED_EVENT, 'a-claimed'],
      [GATE6_SETUP_FAILED_EVENT, 'a-queued'],
    ],
  )
  assert.equal(gate6SetupFailedStatus('approved'), 'withheld')
  assert.equal(gate6SetupFailedStatus('draft'), 'withheld')
  assert.equal(gate6SetupFailedStatus('rejected'), 'rejected')
  assert.equal(gate6SetupFailedStatus('export_blocked'), 'export_blocked')
})

test('author: fixBefore snippet not found becomes structured feedback, then the repair is proposed', async t => {
  const { reposDir } = repoFixture(t)
  const prompts: string[] = []
  const call = scriptedCall(
    [
      patchReply('  return db.NOT_IN_FILE(req.params.id)'),
      patchReply('  return db.invoice(req.params.id)'),
    ],
    prompts,
  )
  const session = createPatchAuthorSession(params(reposDir, call))
  const out = await session.propose()
  assert.ok(out, `session ended: ${session.endReason}`)
  assert.match(out.diff, /invoiceForOwner/)
  assert.equal(prompts.length, 2)
  assert.match(
    prompts[1]!,
    /HOST ERROR:\n\{"code":"patch_unbuildable","step":"patch","error":"fixBefore snippet not found/,
  )
})

test('author: a throwing tool becomes structured feedback instead of ending the session', async t => {
  const { reposDir } = repoFixture(t)
  const prompts: string[] = []
  const call = scriptedCall(
    [
      // A NUL byte in an argv entry makes the real ripgrep spawn throw.
      JSON.stringify({ tool: 'rg', pattern: 'a\u0000b' }),
      patchReply('  return db.invoice(req.params.id)'),
    ],
    prompts,
  )
  const out = await createPatchAuthorSession(params(reposDir, call)).propose()
  assert.ok(out)
  assert.match(
    prompts[1]!,
    /HOST ERROR:\n\{"code":"tool_failed","step":"rg","error":"[^\n]*null bytes/,
  )
})

test('repair loop: a throwing repair round keeps the earlier evaluated attempt', async t => {
  const { reposDir } = repoFixture(t)
  const badDiff = [
    '--- a/app.js',
    '+++ b/app.js',
    '@@ -1,3 +1,3 @@',
    ' export function getInvoice(req, db) {',
    '-  return db.invoice(req.params.id)',
    '+  return db.invoiceForOwner(req.params.id, req.user.tenantId)',
    ' }',
    '',
  ].join('\n')
  // fixBefore mismatch fails Gate 1 (repairable); the repair round's LLM call then throws.
  const call = scriptedCall(
    [patchReply('  return db.STALE(req.params.id)', badDiff), new Error('provider 503')],
    [],
  )
  const result = await generateAndReviewPatch(params(reposDir, call))
  assert.equal(result.diff, badDiff)
  assert.notEqual(result.status, 'approved')
  assert.match(
    result.reviewNotes,
    /repair round failed \(provider 503\); kept the earlier evaluated attempt/,
  )
})

test('Gate 4/6: post-patch baseline transport error is withheld/retest_inconclusive, never breaks_callers', () => {
  for (const retestVerdict of ['fixed', 'inconclusive'] as const) {
    assert.deepEqual(
      evaluateGate6BaselineDecision({
        retestVerdict,
        baselineObserved: true,
        baselineHealthyBefore: true,
        baselineHealthy: false,
        baselineAfterProbeError: true,
      }),
      {
        outcome: 'withheld',
        dynamicRetestVerdict: 'skipped',
        gatePassed: false,
        reasonCode: 'retest_inconclusive',
        callerCompatibility: null,
      },
    )
  }
  // A real HTTP regression is still patch-attributable.
  assert.equal(
    evaluateGate6BaselineDecision({
      retestVerdict: 'fixed',
      baselineObserved: true,
      baselineHealthyBefore: true,
      baselineHealthy: false,
      baselineAfterProbeError: false,
    }).reasonCode,
    'baseline_regressed',
  )
  // A still-reproducing exploit stays rejected regardless of the probe error.
  assert.equal(
    evaluateGate6BaselineDecision({
      retestVerdict: 'reproduced',
      baselineObserved: true,
      baselineHealthyBefore: true,
      baselineHealthy: false,
      baselineAfterProbeError: true,
    }).outcome,
    'rejected',
  )
})

test('author: an ambiguous fixBefore names every matching line instead of picking one', () => {
  const src = ['a()', 'dup()', 'b()', 'dup()', ''].join('\n')
  assert.throws(
    () => buildUnifiedDiffFromSnippet('app.js', src, 'dup()', 'fixed()'),
    /fixBefore snippet matches 2 places in app\.js \(lines 2, 4\)/,
  )
  const once = buildUnifiedDiffFromSnippet('app.js', src, 'b()\ndup()', 'b()\nfixed()')
  assert.deepEqual([once.startLine, once.endLine], [3, 4])
})

test('author read tool: exactly the requested lines, verbatim, bounded only by the registered ceiling', async t => {
  const { reposDir } = repoFixture(t)
  const repoRoot = join(reposDir, 'app')
  const text = Array.from({ length: 400 }, (_, i) => `line ${i + 1}\r\n`).join('')
  writeFileSync(join(repoRoot, 'big.js'), text)
  const counters: string[] = []
  const read = async (range: { startLine?: number; endLine?: number }, file = 'big.js') =>
    JSON.parse(
      await runAuthorTool(
        {
          repoRoot,
          currentDiff: () => '',
          image: '',
          registryPolicy: 'offline_only',
          onCounter: name => counters.push(name),
        },
        { tool: 'read', file, ...range },
      ),
    ) as {
      content: string
      truncated: boolean
      startLine: number
      endLine: number
      totalLines: number
    }
  const window = await read({ startLine: 200, endLine: 201 })
  assert.equal(window.content, 'line 200\r\nline 201\r')
  assert.deepEqual([window.startLine, window.endLine, window.totalLines], [200, 201, 401])
  assert.equal((await read({})).content, text, 'no range reads the whole file verbatim')
  assert.equal((await read({ startLine: 400 })).content, 'line 400\r\n')
  assert.equal((await read({ startLine: 9_999 })).content, '')
  assert.deepEqual(counters, [])

  writeFileSync(join(repoRoot, 'huge.js'), 'x'.repeat(PATCH_AUTHOR_BUDGETS.toolOutputBytes + 1))
  const huge = await read({}, 'huge.js')
  assert.equal(huge.truncated, true)
  assert.equal(huge.content.length, PATCH_AUTHOR_BUDGETS.toolOutputBytes)
  assert.deepEqual(counters, [PATCH_AUTHOR_TOOL_TRUNCATED_COUNTER])
})

test('author prompt: a cited file past the inline ceiling is cited by its exact lines, never a blind head', async t => {
  const { reposDir } = repoFixture(t)
  const filler = '// filler\n'.repeat(PATCH_AUTHOR_BUDGETS.toolOutputBytes / 10)
  writeFileSync(join(reposDir, 'app', 'big.js'), `${filler}sink()\n`)
  const sinkLine = filler.split('\n').length
  const prompts: string[] = []
  const p = params(reposDir, scriptedCall([JSON.stringify({ giveUp: 'seen' })], prompts))
  p.finding.codeLocations = [
    { repo: 'app', file: 'app.js', startLine: 2, endLine: 2 },
    { repo: 'app', file: 'big.js', startLine: sinkLine, endLine: sinkLine },
  ]
  await createPatchAuthorSession(p).propose()
  const { files } = JSON.parse(prompts[0]!) as { files: Array<{ file: string; content: string }> }
  assert.deepEqual(
    files.map(f => [f.file, f.content]),
    [
      ['app.js', APP_SOURCE],
      ['big.js', 'sink()'],
    ],
  )
})

test('author: re-reading a file and re-running rg is allowed; rg searches vendored dirs too', async t => {
  const { reposDir } = repoFixture(t)
  mkdirSync(join(reposDir, 'app', 'vendor'))
  writeFileSync(join(reposDir, 'app', 'vendor', 'lib.js'), 'vendoredSink()\n')
  const prompts: string[] = []
  const read = JSON.stringify({ tool: 'read', file: 'app.js' })
  const rg = JSON.stringify({ tool: 'rg', pattern: 'vendoredSink' })
  const replies = [read, rg, read, rg, patchReply('  return db.invoice(req.params.id)')]
  const session = createPatchAuthorSession(params(reposDir, scriptedCall(replies, prompts)))
  assert.ok(await session.propose(), `session ended: ${session.endReason}`)
  assert.equal(prompts.at(-1)!.split('TOOL RESULT:').length - 1, 4)
  assert.match(prompts[2]!, /vendor\/lib\.js/)
})

test('Gate 1: JSON is parsed once, full diagnostics are kept, and conflict-marker text in a fixture is no failure', async t => {
  const { reposDir } = repoFixture(t)
  const repoRoot = join(reposDir, 'app')
  const check = (file: string, before: string, after: string) => {
    writeFileSync(join(repoRoot, file), `${before}\n`)
    return verifyPatchApplicability({
      repoRoot,
      repo: 'app',
      diff: buildUnifiedDiffFromSnippet(file, `${before}\n`, before, after).diff,
      fixBefore: before,
      fixAfter: after,
      codeLocations: [{ repo: 'app', file, startLine: 1, endLine: 1 }],
      registryPolicy: 'offline_only',
    })
  }
  const good = await check('ok.json', '{"a":1}', '{"a":2}')
  assert.equal(good.syntaxCheck.kind, 'passed', JSON.stringify(good.syntaxCheck))
  const bad = await check('bad.json', '{"a":1}', '{"a":}')
  assert.equal(bad.syntaxCheck.kind, 'failed')
  assert.match(bad.error ?? '', /FAIL: bad\.json: SyntaxError/)
  const conflict = 'export const s = `\n<<<<<<< ours\na\n=======\nb\n>>>>>>> theirs\n`'
  const fixture = await check('fixture.js', 'export const s = 1', conflict)
  assert.equal(fixture.syntaxCheck.kind, 'passed', JSON.stringify(fixture.syntaxCheck))
  const broken = Array.from({ length: 300 }, (_, i) => `const v${i} = = ${i}`).join('\n')
  const many = await check('many.js', 'export const s = 1', broken)
  assert.equal(many.syntaxCheck.kind, 'failed')
  assert.ok((many.syntaxCheck.output ?? '').length > 2_000, 'diagnostics are never silently cut')
})
