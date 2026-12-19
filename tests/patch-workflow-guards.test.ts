/**
 * Verified patch workflow guards (hermetic, <5s):
 *   - repo resolution strips the `/repos/` mount prefix from the first mounted repo;
 *   - duplicate `runId`/`findingId` requests share one in-flight workflow, cleaned up once it settles;
 *   - a Gate-6 setup failure is surfaced (event), releases its retest assignment, and withholds the proposal;
 *   - author `fixBefore snippet not found` / tool exceptions become structured feedback inside the session;
 *   - a throwing repair round keeps the earlier evaluated attempt;
 *   - a transport error on the post-patch baseline probe is `withheld` / `retest_inconclusive`, not `breaks_callers`;
 *   - transcript path tokens match through the WHATWG URL parse (`/items/ent%2D42` binds `ent-42`) as a strict
 *     superset of the historical delimited wire-form match (never narrowing).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import type { HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import type { ClaimHandle } from '../src/server/assignment-claim.ts'
import {
  failGate6Setup,
  GATE6_SETUP_FAILED_EVENT,
  gate6SetupFailedStatus,
  resolvePatchWorkflowRepo,
  runPatchWorkflowSingleFlight,
} from '../src/server/orchestration/execution-patch-workflow-guards.ts'
import {
  runExecutionPatchWorkflow,
  type PatchWorkflowHost,
} from '../src/server/orchestration/execution-patch-workflow.ts'
import { generateAndReviewPatch } from '../src/server/remediation/patch-workflow.ts'
import { createPatchAuthorSession } from '../src/server/remediation/patch-workflow-author.ts'
import { evaluateGate6BaselineDecision } from '../src/server/remediation/patch-workflow-gate6-baseline.ts'
import {
  bindPatchWorkflowHostPort,
  patchWorkflowHost,
  type PatchLlmCall,
  type PatchWorkflowParams,
} from '../src/server/remediation/patch-workflow-types.ts'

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

test('Gate-6 setup failure: event, failed claim settle or queued-row cancel, proposal withheld', () => {
  const events: Array<{ kind: string; detail?: Record<string, unknown> }> = []
  const updates: Array<{ id: string; status: unknown }> = []
  const host = {
    storage: {
      updateWorker: (id: string, state: { status?: unknown }) => {
        updates.push({ id, status: state.status })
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
  assert.deepEqual(updates, [{ id: 'a-queued', status: 'canceled' }])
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
  const real = patchWorkflowHost()
  bindPatchWorkflowHostPort({
    ...real,
    extractFocusedFileContext: (root, file, ranges) => {
      if (file === 'boom.js') throw new Error('read exploded')
      return real.extractFocusedFileContext(root, file, ranges)
    },
  })
  t.after(() => bindPatchWorkflowHostPort(real))
  const prompts: string[] = []
  const call = scriptedCall(
    [
      JSON.stringify({ tool: 'read', file: 'boom.js' }),
      patchReply('  return db.invoice(req.params.id)'),
    ],
    prompts,
  )
  const out = await createPatchAuthorSession(params(reposDir, call)).propose()
  assert.ok(out)
  assert.match(
    prompts[1]!,
    /HOST ERROR:\n\{"code":"tool_failed","step":"read","error":"read exploded"\}/,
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

const pathEntry = (pathAndQuery: string) =>
  ({ entityId: null, step: { pathAndQuery } }) as unknown as HostTranscriptEntry

// Historical delimited match, kept verbatim as the parity oracle the URL-token match must never narrow.
const legacyPathMatch = (path: string, tok: string): boolean =>
  new RegExp(`(?:^|[/=?&])${tok.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?:$|[/&?#])`).test(path)

test('transcript path tokens: WHATWG URL decoding widens matches and never narrows the legacy wire match', () => {
  const has = (path: string, tok: string) =>
    patchWorkflowHost().entryHasToken(pathEntry(path), tok, false)
  assert.equal(has('/items/ent%2D42', 'ent-42'), true)
  assert.equal(has('/items/ent%2D42', 'ent%2D42'), true)
  assert.equal(has('/a/b%2Fc', 'b/c'), true)
  assert.equal(has('/items;id=ent%2D42/x', 'ent-42'), true)
  assert.equal(has('/q?owner=ent%2D42&x=1', 'ent-42'), true)
  assert.equal(has('/q?ent%2D42', 'ent-42'), true)
  assert.equal(has('/items/ent-420', 'ent-42'), false)
  assert.equal(has('/items/xent%2D42', 'ent-42'), false)
  assert.equal(has('/items/ent%ZZ', 'ent'), false)

  const alphabet = [
    'a',
    '4',
    '2',
    '-',
    '/',
    '=',
    '?',
    '&',
    '#',
    '%',
    '%2D',
    '%2F',
    '\\',
    '..',
    '+',
    ' ',
    'é',
    '//',
  ]
  let seed = 7
  const rnd = (n: number) => (seed = (seed * 1103515245 + 12345) % 2147483648) % n
  const gen = (len: number) =>
    Array.from({ length: len }, () => alphabet[rnd(alphabet.length)]).join('')
  const fixed: Array<[string, string]> = [
    ['//host/x', 'host'],
    ['/a/../b', '..'],
    ['/a/../b', 'a'],
    ['?a=1&b=2', '1&b=2'],
    ['/a\\b', 'a\\b'],
    ['items/42', 'items'],
    ['/x/42#frag', '42'],
    ['/a=b/c', 'b/c'],
    ['/x=y=z', 'y=z'],
    ['/x?42&y', '42'],
  ]
  for (const [path, tok] of fixed)
    assert.equal(has(path, tok), legacyPathMatch(path, tok), `${path} :: ${tok}`)
  for (let k = 0; k < 20_000; k++) {
    const path = gen(1 + rnd(8))
    const at = rnd(path.length)
    const tok = rnd(2) ? path.slice(at, at + 1 + rnd(4)) : gen(rnd(3))
    if (legacyPathMatch(path, tok))
      assert.equal(has(path, tok), true, JSON.stringify({ path, tok }))
  }
})
