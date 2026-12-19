/**
 * Tool-equipped author repair loop + Gate-4/6 decided by before/after benign baseline caller replay
 * (`RETIRE-PATCH-REVIEWER: a`), hermetic (<5s, loopback transport + PATH docker shim):
 *   - Go / Rails / Spring / Express: an unconditional caller-breaking patch is `breaks_callers` (rejected) purely from
 *     the baseline replay (no framework regex exists any more); the valid owner-check patch is fixed + attacker_only.
 *   - A pre-patch-unhealthy baseline is never blamed on the patch.
 *   - The LLM author uses `rg` / `read`, receives the real Gate-6 regression verbatim, and repairs to an approved patch.
 *   - A rollback desync after a patch-attributable regression is terminal (withheld, no repair round).
 *   - A stored coding-prove artifact retests through `retestProveScript` (fresh mints, unpatched control first); every
 *     fixture finding persists one, since a recipe-only (pre-C42) record fails closed as `inconclusive`.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import type { Finding } from '../src/domain.ts'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { applyUnifiedDiffToDirectory, type LabRunner } from '../src/server/lab-runner.ts'
import { generateAndReviewPatch } from '../src/server/remediation/patch-workflow.ts'
import {
  runGate6LabTrial,
  type Gate6State,
} from '../src/server/remediation/patch-workflow-gate6.ts'
import type {
  PatchAuthorOutput,
  PatchLabRetestContext,
  PatchWorkflowParams,
} from '../src/server/remediation/patch-workflow-types.ts'
import type { WorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import { Store } from '../src/server/store.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import {
  buildPersistedProveArtifact,
  proveArtifactStorageRow,
} from '../src/server/verify/coding-prove/prove-artifact.ts'
import { provePersonasOfGrant } from '../src/server/verify/replay/replay-prove-retest.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type T = { after: (fn: () => void) => void }

function tempDir(prefix: string, t: T): string {
  const dir = mkdtempSync(join(tmpdir(), `kovo-repair-${prefix}-`))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** Real-process Docker CLI stand-in: every repo build/test command "passes" (Tier 1 offline run). */
function dockerShim(t: T): void {
  const dir = tempDir('shim', t)
  writeFileSync(join(dir, 'docker'), '#!/bin/sh\necho "repo tests ok"\nexit 0\n')
  chmodSync(join(dir, 'docker'), 0o755)
  const previous = process.env.PATH
  process.env.PATH = `${dir}:${previous ?? ''}`
  t.after(() => {
    process.env.PATH = previous
  })
}

const persona = (handle: string, origin: string) => ({
  id: `p-${handle}`,
  handle,
  roleLabel: 'member',
  originAllowlist: [origin],
  authKind: 'bearer' as const,
  headerName: 'Authorization',
  secret: `Bearer tok-${handle}`,
  canaryMarkers: [],
})

function makeGrant(origin: string, handles: readonly string[]): Grant {
  return {
    origin,
    tier: 2,
    allowLocalLab: true,
    // Loopback fixture: lift the default 10 rps pacing to the per-origin ceiling so tests do not sleep.
    maxRpsPerOrigin: 200,
    canRead: (o: string) => o === origin,
    audit: () => {},
    personas: new Map(handles.map(h => [h, persona(h, origin)])),
  } as unknown as Grant
}

function recipeSpec(origin: string): DeclarativeReplaySpec {
  return {
    version: 1,
    kind: 'http_chain',
    origin,
    title: 'Cross-tenant invoice read',
    category: 'broken-access-control',
    cwe: 'CWE-639',
    severity: 'high',
    severityRationale: 'Reads another tenant record.',
    impact: 'Unauthorized disclosure of a foreign invoice.',
    remediation: 'Enforce the owner check.',
    recheckInstructions: 'Replay recipe.',
    assertionsJq: '.steps | length > 0',
    spaCatchallControl: false,
    recipe: {
      recipeId: 'access_boundary',
      args: {
        origin,
        method: 'GET',
        pathAndQuery: '/api/invoices/101',
        vulnClass: 'bola',
        owner: { handle: 'alice', role: 'member', tenant: 'org-a', auth: 'bearer', sameSite: null },
        probe: { handle: 'bob', role: 'member', tenant: 'org-b', auth: 'bearer', sameSite: null },
        denied: {
          handle: 'guest',
          role: 'viewer',
          tenant: 'org-c',
          auth: 'bearer',
          sameSite: null,
        },
      },
    },
    steps: [
      {
        id: 'c1',
        role: 'control',
        description: 'owner read',
        request: {
          origin,
          method: 'GET',
          pathAndQuery: '/api/invoices/101',
          persona: 'alice',
          followRedirects: false,
        },
      },
      {
        id: 'p1',
        role: 'probe',
        description: 'foreign read',
        request: {
          origin,
          method: 'GET',
          pathAndQuery: '/api/invoices/101',
          persona: 'bob',
          followRedirects: false,
        },
      },
    ],
  } as DeclarativeReplaySpec
}

/** One framework fixture: the vulnerable handler, a valid owner-check fix, and an unconditional caller-breaking patch. */
interface Framework {
  readonly name: string
  readonly file: string
  readonly extraFiles?: Record<string, string>
  readonly testCommand?: string
  readonly source: string
  /** Line that serves the invoice; absent after a caller-breaking patch. */
  readonly successLine: string
  readonly fix: { readonly before: string; readonly after: string; readonly marker: string }
  readonly breaking: { readonly before: string; readonly after: string }
}

const FRAMEWORKS: readonly Framework[] = [
  {
    name: 'Express',
    file: 'src/routes/invoices.js',
    source: [
      "router.get('/api/invoices/:id', (req, res) => {",
      '  const invoice = findInvoice(req.params.id)',
      '  return res.json(invoice)',
      '})',
      '',
    ].join('\n'),
    successLine: '  return res.json(invoice)',
    fix: {
      before: '  return res.json(invoice)',
      after:
        "  if (invoice.ownerId !== req.user.id) return res.status(403).json({ error: 'forbidden' })\n  return res.json(invoice)",
      marker: 'invoice.ownerId !== req.user.id',
    },
    breaking: {
      before: '  return res.json(invoice)',
      after: "  return res.status(403).json({ error: 'forbidden' })",
    },
  },
  {
    name: 'Go',
    file: 'handlers/invoice.go',
    extraFiles: { 'go.mod': 'module app\n', 'vendor/modules.txt': '# vendored\n' },
    testCommand: 'go build ./... && go test ./...',
    source: [
      'package handlers',
      '',
      'func GetInvoice(w http.ResponseWriter, r *http.Request) {',
      '\tinv := findInvoice(r)',
      '\tjson.NewEncoder(w).Encode(inv)',
      '}',
      '',
    ].join('\n'),
    successLine: '\tjson.NewEncoder(w).Encode(inv)',
    fix: {
      before: '\tjson.NewEncoder(w).Encode(inv)',
      after:
        '\tif inv.OwnerID != userID(r) {\n\t\thttp.Error(w, "forbidden", http.StatusForbidden)\n\t\treturn\n\t}\n\tjson.NewEncoder(w).Encode(inv)',
      marker: 'inv.OwnerID != userID(r)',
    },
    breaking: {
      before: '\tjson.NewEncoder(w).Encode(inv)',
      after: '\thttp.Error(w, "forbidden", http.StatusForbidden)',
    },
  },
  {
    name: 'Rails',
    file: 'app/controllers/invoices_controller.rb',
    // Ruby has no host-local parser: Gate 1 passes only once the repo's own (vendored, offline) test run passes.
    extraFiles: {
      Gemfile: "source 'https://rubygems.org'\n",
      'vendor/bundle/README': 'vendored gems\n',
    },
    testCommand: 'bundle exec rails test',
    source: [
      'class InvoicesController < ApplicationController',
      '  def show',
      '    invoice = Invoice.find(params[:id])',
      '    render json: invoice',
      '  end',
      'end',
      '',
    ].join('\n'),
    successLine: '    render json: invoice',
    fix: {
      before: '    render json: invoice',
      after:
        '    return head :forbidden unless invoice.owner_id == current_user.id\n    render json: invoice',
      marker: 'invoice.owner_id == current_user.id',
    },
    breaking: { before: '    render json: invoice', after: '    head :forbidden' },
  },
  {
    name: 'Spring',
    file: 'src/main/java/app/InvoiceController.java',
    extraFiles: { 'pom.xml': '<project/>\n', 'vendor/README': 'pre-fetched jars\n' },
    testCommand: 'mvn -o -q test',
    source: [
      'package app;',
      '',
      'public class InvoiceController {',
      '    public Invoice get(long id, Principal p) {',
      '        Invoice inv = repo.find(id);',
      '        return inv;',
      '    }',
      '}',
      '',
    ].join('\n'),
    successLine: '        return inv;',
    fix: {
      before: '        return inv;',
      after:
        '        if (!inv.getOwner().equals(p.getName())) throw new ResponseStatusException(HttpStatus.FORBIDDEN);\n        return inv;',
      marker: 'inv.getOwner().equals(p.getName())',
    },
    breaking: {
      before: '        return inv;',
      after: '        throw new ResponseStatusException(HttpStatus.FORBIDDEN);',
    },
  },
]

// Gate 6 retests a finding only through its persisted coding-prove artifact (`retestProveScript`); a recipe-only
// record is a pre-C42 record and fails closed. The proof script only routes host-minted boolean-pair handles.
const PROOF_SCRIPT = `
  const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' });
  await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.base), role: 'baseline' });
  await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.trueArm) });
  await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.falseArm) });
`

/** `/rows` evaluates an embedded equality until `patched` (the proof reproduces unpatched, is refuted patched). */
function rowsResponse(url: string | URL, patched: boolean) {
  const raw = new URL(url).searchParams.get('id') ?? ''
  const eq = /(\d+)\s*=\s*(\d+)/.exec(raw)
  const matches = patched ? raw === '1' : !eq || Number(eq[1]) === Number(eq[2])
  return {
    status: 200,
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ rows: matches ? [{ id: 1 }] : [] }),
  }
}

/** Persist the finding's coding-prove artifact (personas bound exactly as the retest grant projects them). */
function persistProveArtifact(
  storage: Store,
  runId: string,
  findingId: string,
  origin: string,
  grant: Grant,
): void {
  const artifact = buildPersistedProveArtifact({
    proof: {
      oracle: 'query_differential',
      mode: 'sqli_boolean',
      script: PROOF_SCRIPT,
      hypothesis: 'embedded equality',
    },
    targetOrigin: origin,
    personas: provePersonasOfGrant(grant),
    createdAt: Date.now(),
  })
  storage.findingsRepo.recordProveArtifact(runId, findingId, proveArtifactStorageRow(artifact))
}

/**
 * Repo + live lab dir + lab runner + a loopback target whose behavior follows the live (patched or not) source, and an
 * approved run whose finding carries a persisted prove artifact (Gate 6 retests it via `retestProveScript`).
 */
async function makeLab(t: T, fw: Framework, opts: { ownerAlwaysFails?: boolean } = {}) {
  const origin = 'http://127.0.0.1:4593'
  const storage = openPrimedStore(join(tempDir('store', t), 'data'))
  t.after(() => storage.close())
  const { runId } = await setupApprovedRun(storage, { seeds: [origin], environment: 'local-lab' })
  const reposDir = tempDir('repos', t)
  const liveDir = tempDir('live', t)
  for (const root of [join(reposDir, 'app'), liveDir]) {
    for (const [rel, content] of Object.entries({
      ...(fw.extraFiles ?? {}),
      [fw.file]: fw.source,
    })) {
      mkdirSync(join(root, rel, '..'), { recursive: true })
      writeFileSync(join(root, rel), content)
    }
  }
  const labRunner = {
    rebuildWithPatch: async (_runId: string, diff: string) => {
      applyUnifiedDiffToDirectory(liveDir, diff)
      return {
        targetId: 't',
        origin,
        containerName: 'c',
        containerNames: ['c'],
        containerIp: '127.0.0.1',
        internalPort: 4593,
        healthPath: '/health',
        networkName: 'net',
        imageName: 'img',
        sanitizedRepoDir: liveDir,
        startedAt: Date.now(),
      }
    },
  } as unknown as LabRunner
  const broker = new RequestBroker({
    rejectUnauthorized: false,
    transport: async (url, _addr, _sig, options) => {
      const live = readFileSync(join(liveDir, fw.file), 'utf8')
      // Both the owner-check fix and the unconditional deny close the hole; only the latter breaks callers.
      const closed = !live.includes(fw.successLine) || live.includes(fw.fix.marker)
      if (new URL(url).pathname === '/rows') return rowsResponse(url, closed)
      const auth =
        Object.entries(options?.headers ?? {}).find(
          ([k]) => k.toLowerCase() === 'authorization',
        )?.[1] ?? ''
      const isOwner = auth.includes('tok-alice')
      const json = (status: number, body: unknown) => ({
        status,
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(body),
      })
      if (opts.ownerAlwaysFails && isOwner) return json(500, { error: 'fixture missing' })
      if (!live.includes(fw.successLine)) return json(403, { error: 'forbidden' })
      if (live.includes(fw.fix.marker) && !isOwner) return json(403, { error: 'forbidden' })
      return json(200, { id: 101, owner: 'alice', amount: 9500 })
    },
  })
  const grant = makeGrant(origin, ['alice', 'bob', 'guest'])
  const labRetest: PatchLabRetestContext = {
    labRunner,
    runId,
    sanitizedRepoDir: liveDir,
    replaySpec: recipeSpec(origin),
    broker,
    backend: { workerImage: 'kovo-worker:test' } as unknown as WorkerBackend,
    grant,
    storage,
    baselineCaller: { origin, method: 'GET', pathAndQuery: '/api/invoices/101', persona: 'alice' },
    baselineExpectStatus: [200],
  }
  const finding = {
    id: `finding-${randomUUID().slice(0, 8)}`,
    origin,
    title: `Missing owner check (${fw.name})`,
    cwe: 'CWE-639',
    category: 'broken-access-control',
    severity: 'high',
    status: 'confirmed',
    reason: 'A foreign tenant reads the owner invoice.',
    remediation: 'Enforce the owner check.',
    evidenceIds: [],
    scopeRevision: 1,
    codeLocations: [{ repo: 'app', file: fw.file, startLine: 2, endLine: 5 }],
  } as unknown as Finding
  persistProveArtifact(storage, runId, finding.id, origin, grant)
  return { reposDir, liveDir, labRetest, finding }
}

const candidate = (fw: Framework, change: { before: string; after: string }) => ({
  fixBefore: change.before,
  fixAfter: change.after,
  codeLocations: [{ repo: 'app', file: fw.file, startLine: 2, endLine: 5 }],
  rationale: 'Owner check.',
  ...(fw.testCommand ? { testCommand: fw.testCommand } : {}),
})

for (const fw of FRAMEWORKS) {
  test(`${fw.name}: caller-breaking patch is breaks_callers by baseline replay; valid patch is fixed + attacker_only`, async t => {
    dockerShim(t)
    const lab = await makeLab(t, fw)
    const base = {
      runId: lab.labRetest.runId,
      finding: lab.finding,
      repo: 'app',
      reposDir: lab.reposDir,
      labRetest: lab.labRetest,
      backend: lab.labRetest.backend,
    }

    const breaking = await generateAndReviewPatch({
      registryPolicy: 'allow_public',
      ...base,
      candidatePatch: candidate(fw, fw.breaking),
    })
    assert.equal(
      breaking.gates[0]!.passed,
      true,
      `Gate 1 passes statically (${fw.name}): ${breaking.gates[0]!.detail}`,
    )
    assert.equal(breaking.status, 'rejected', breaking.reviewNotes)
    assert.equal(breaking.callerCompatibility, 'breaks_callers')
    assert.equal(breaking.gates[3]!.passed, false)
    assert.match(
      breaking.dynamicRetestSummary ?? '',
      /regressed from HTTP 200 before the patch to HTTP 403 after it/,
    )
    assert.equal(readFileSync(join(lab.liveDir, fw.file), 'utf8'), fw.source, 'lab rolled back')

    const counters: string[] = []
    const valid = await generateAndReviewPatch({
      registryPolicy: 'allow_public',
      ...base,
      onCounter: c => counters.push(c),
      candidatePatch: candidate(fw, fw.fix),
    })
    assert.equal(valid.status, 'approved', valid.reviewNotes)
    assert.equal(valid.dynamicRetestVerdict, 'fixed')
    assert.ok(
      counters.includes('retest.prove_script.reproduced') &&
        counters.includes('retest.prove_script.fixed'),
      'approval comes from the prove-script retest (unpatched control reproduces, patched lab refutes)',
    )
    assert.equal(valid.callerCompatibility, 'attacker_only')
    assert.equal(
      valid.gates[3]!.passed,
      true,
      'Gate 4 passes only from the healthy -> healthy replay',
    )
    assert.equal(valid.gates[5]!.passed, true)
    assert.equal(readFileSync(join(lab.liveDir, fw.file), 'utf8'), fw.source, 'lab rolled back')
  })
}

test('a baseline already unhealthy on the unpatched lab is never blamed on the patch', async t => {
  const fw = FRAMEWORKS[0]!
  const lab = await makeLab(t, fw, { ownerAlwaysFails: true })
  const res = await generateAndReviewPatch({
    registryPolicy: 'allow_public',
    runId: lab.labRetest.runId,
    finding: lab.finding,
    repo: 'app',
    reposDir: lab.reposDir,
    labRetest: lab.labRetest,
    candidatePatch: candidate(fw, fw.breaking),
  })
  assert.equal(res.status, 'withheld', res.reviewNotes)
  assert.equal(
    res.callerCompatibility,
    'needs_operator_step',
    'Gate 4 stays undecided, never breaks_callers',
  )
  assert.equal(res.gates[3]!.passed, false)
})

test('LLM author uses rg/read, gets the real Gate-6 regression verbatim, and repairs to an approved patch', async t => {
  const fw = FRAMEWORKS[0]!
  const lab = await makeLab(t, fw)
  const prompts: string[] = []
  const patchReply = (change: { before: string; after: string }) =>
    JSON.stringify({
      coverageInventory: [
        {
          file: fw.file,
          line: 3,
          symbol: 'getInvoice',
          role: 'primary_sink',
          coveredByPatch: true,
          notes: 'route',
        },
      ],
      fixBefore: change.before,
      fixAfter: change.after,
      codeLocations: [{ file: fw.file, startLine: 2, endLine: 5 }],
      rationale: 'Owner check.',
    })
  const replies = [
    JSON.stringify({ tool: 'rg', pattern: 'res.json' }),
    JSON.stringify({ tool: 'read', file: fw.file, startLine: 1, endLine: 4 }),
    JSON.stringify({ tool: 'read', file: '.env' }),
    patchReply(fw.breaking),
    patchReply(fw.fix),
  ]
  const counters: string[] = []
  const res = await generateAndReviewPatch({
    registryPolicy: 'allow_public',
    runId: lab.labRetest.runId,
    finding: lab.finding,
    repo: 'app',
    reposDir: lab.reposDir,
    labRetest: lab.labRetest,
    onCounter: c => counters.push(c),
    authorLlmCall: async ({ userPrompt }) => {
      prompts.push(userPrompt)
      return replies[prompts.length - 1] ?? replies.at(-1)!
    },
  })
  assert.equal(prompts.length, 5)
  assert.match(prompts[1]!, /TOOL RESULT:\n\{"tool":"rg".*src\/routes\/invoices\.js:3:/s)
  assert.match(prompts[2]!, /"tool":"read".*return res\.json\(invoice\)/s)
  assert.match(prompts[3]!, /path refused/, 'sensitive paths are refused to the author')
  assert.ok(
    prompts[4]!.startsWith(prompts[0]!),
    'verbatim memory: the initial prompt prefix never changes',
  )
  assert.match(
    prompts[4]!,
    /HOST GATE FEEDBACK[\s\S]*Gate 6 \(baseline_regressed\)[\s\S]*HTTP 200 before the patch to HTTP 403/,
  )
  assert.equal(res.status, 'approved', res.reviewNotes)
  assert.equal(res.callerCompatibility, 'attacker_only')
  assert.equal(res.dynamicRetestVerdict, 'fixed')
  assert.match(res.reviewNotes, /Author repaired the patch after: Gate 6 \(baseline_regressed\)/)
  assert.deepEqual(
    counters.filter(c => c === 'remediation.patch_author.repair_rounds'),
    ['remediation.patch_author.repair_rounds'],
  )
})

test('author repeating an already-tested diff ends the loop (no progress) with the last verdict', async t => {
  const fw = FRAMEWORKS[0]!
  const lab = await makeLab(t, fw)
  let calls = 0
  const breakingReply = JSON.stringify({
    coverageInventory: [],
    fixBefore: fw.breaking.before,
    fixAfter: fw.breaking.after,
    codeLocations: [{ file: fw.file, startLine: 2, endLine: 5 }],
    rationale: 'Deny.',
  })
  const res = await generateAndReviewPatch({
    registryPolicy: 'allow_public',
    runId: lab.labRetest.runId,
    finding: lab.finding,
    repo: 'app',
    reposDir: lab.reposDir,
    labRetest: lab.labRetest,
    authorLlmCall: async () => {
      calls += 1
      return calls === 1 ? breakingReply : `${breakingReply}\n`
    },
  })
  assert.equal(calls, 2)
  assert.equal(res.status, 'rejected')
  assert.equal(res.callerCompatibility, 'breaks_callers')
  assert.match(res.reviewNotes, /re-proposed an already-tested diff/)
})

test('a Gate-6 rollback desync is terminal: no repair round even after a repairable baseline regression', async t => {
  const fw = FRAMEWORKS[0]!
  const lab = await makeLab(t, fw)
  let rebuilds = 0
  const realRunner = lab.labRetest.labRunner
  const labRetest: PatchLabRetestContext = {
    ...lab.labRetest,
    labRunner: {
      // The patch applies; every revert (inverse diff, then snapshot identity rebuild) fails.
      rebuildWithPatch: async (runId: string, diff: string, signal: AbortSignal) => {
        rebuilds += 1
        if (rebuilds > 1) throw new Error('lab container unreachable')
        return await realRunner.rebuildWithPatch(runId, diff, signal)
      },
    } as unknown as LabRunner,
  }
  let calls = 0
  const counters: string[] = []
  const res = await generateAndReviewPatch({
    registryPolicy: 'allow_public',
    runId: labRetest.runId,
    finding: lab.finding,
    repo: 'app',
    reposDir: lab.reposDir,
    labRetest,
    onCounter: c => counters.push(c),
    authorLlmCall: async () => {
      calls += 1
      return JSON.stringify({
        coverageInventory: [],
        fixBefore: calls === 1 ? fw.breaking.before : fw.fix.before,
        fixAfter: calls === 1 ? fw.breaking.after : fw.fix.after,
        codeLocations: [{ file: fw.file, startLine: 2, endLine: 5 }],
        rationale: 'Deny.',
      })
    },
  })
  assert.equal(calls, 1, 'the author is never re-prompted against a desynced lab')
  assert.equal(res.status, 'withheld')
  assert.equal(res.dynamicRetestVerdict, 'skipped')
  assert.match(
    res.dynamicRetestSummary ?? '',
    /Gate-6 rollback desync: .*lab container unreachable/,
  )
  assert.ok(!counters.includes('remediation.patch_author.repair_rounds'))
})

test('runGate6LabTrial returns the settled outcome: rejected regression twin, withheld once the rollback desyncs', async t => {
  const fw = FRAMEWORKS[0]!
  const diff = [
    `--- a/${fw.file}`,
    `+++ b/${fw.file}`,
    '@@ -3 +3 @@',
    `-${fw.breaking.before}`,
    `+${fw.breaking.after}`,
    '',
  ].join('\n')
  const settle = async (failRollback: boolean) => {
    const lab = await makeLab(t, fw)
    const realRunner = lab.labRetest.labRunner
    let rebuilds = 0
    const lr: PatchLabRetestContext = {
      ...lab.labRetest,
      labRunner: {
        rebuildWithPatch: async (runId: string, d: string, signal: AbortSignal) => {
          rebuilds += 1
          if (failRollback && rebuilds > 1) throw new Error('lab container unreachable')
          return await realRunner.rebuildWithPatch(runId, d, signal)
        },
        stopLabTarget: async () => {},
      } as unknown as LabRunner,
    }
    const st: Gate6State = {
      finalStatus: 'approved',
      callerCompatibility: 'needs_operator_step',
      dynamicRetestVerdict: 'skipped',
      gates: [],
    }
    const params = { runId: lr.runId, finding: lab.finding } as unknown as PatchWorkflowParams
    const author = { diff } as unknown as PatchAuthorOutput
    return { outcome: await runGate6LabTrial(params, lr, author, 'proposal-settled', st), st }
  }
  const clean = await settle(false)
  assert.equal(clean.outcome, 'rejected', clean.st.dynamicRetestSummary ?? '')
  assert.equal(clean.st.reasonCode, 'baseline_regressed')
  const desynced = await settle(true)
  assert.equal(desynced.outcome, 'withheld', 'rollback desync overrides the rejected decision')
  assert.equal(desynced.st.reasonCode, 'rollback_desync')
  assert.equal(desynced.st.finalStatus, 'withheld')
})

test('Gate 6 retests a stored prove artifact via retestProveScript (unpatched control, fresh mints)', async t => {
  const dir = tempDir('store', t)
  const storage = openPrimedStore(join(dir, 'data'))
  t.after(() => storage.close())
  const origin = 'http://127.0.0.1:4594'
  const { runId } = await setupApprovedRun(storage, { seeds: [origin], environment: 'local-lab' })
  const reposDir = tempDir('repos', t)
  const liveDir = tempDir('live', t)
  const vuln =
    'export function rows(id) {\n  return db.query("SELECT * FROM rows WHERE id = " + id)\n}\n'
  for (const root of [join(reposDir, 'app'), liveDir]) {
    mkdirSync(join(root, 'lib'), { recursive: true })
    writeFileSync(join(root, 'lib/rows.js'), vuln)
  }
  const seen: string[] = []
  const broker = new RequestBroker({
    rejectUnauthorized: false,
    transport: async url => {
      const u = new URL(url)
      if (u.pathname !== '/rows') return { status: 404, headers: {}, body: '' }
      seen.push(u.searchParams.get('id') ?? '')
      return rowsResponse(url, readFileSync(join(liveDir, 'lib/rows.js'), 'utf8').includes('[id]'))
    },
  })
  const findingId = randomUUID()
  const artifact = buildPersistedProveArtifact({
    proof: {
      oracle: 'query_differential',
      mode: 'sqli_boolean',
      script: PROOF_SCRIPT,
      hypothesis: 'embedded equality',
    },
    targetOrigin: origin,
    personas: [],
    createdAt: Date.now(),
  })
  storage.findingsRepo.recordProveArtifact(runId, findingId, proveArtifactStorageRow(artifact))
  const labRunner = {
    rebuildWithPatch: async (_r: string, diff: string) => {
      applyUnifiedDiffToDirectory(liveDir, diff)
      return {
        targetId: 't',
        origin,
        containerName: 'c',
        containerNames: ['c'],
        containerIp: '127.0.0.1',
        internalPort: 4594,
        healthPath: '/health',
        networkName: 'net',
        imageName: 'img',
        sanitizedRepoDir: liveDir,
        startedAt: Date.now(),
      }
    },
  } as unknown as LabRunner
  const counters: string[] = []
  const run = (fixAfter: string) =>
    generateAndReviewPatch({
      registryPolicy: 'allow_public',
      runId,
      finding: {
        id: findingId,
        origin,
        title: 'SQL filter injection',
        status: 'confirmed',
        severity: 'high',
        reason: 'x',
        remediation: 'bind',
        evidenceIds: [],
        scopeRevision: 1,
        codeLocations: [{ repo: 'app', file: 'lib/rows.js', startLine: 2, endLine: 2 }],
      } as unknown as Finding,
      repo: 'app',
      reposDir,
      onCounter: c => counters.push(c),
      candidatePatch: {
        fixBefore: '  return db.query("SELECT * FROM rows WHERE id = " + id)',
        fixAfter,
        codeLocations: [{ repo: 'app', file: 'lib/rows.js', startLine: 2, endLine: 2 }],
        rationale: 'Bind the id.',
      },
      labRetest: {
        labRunner,
        runId,
        sanitizedRepoDir: liveDir,
        replaySpec: recipeSpec(origin),
        broker,
        backend: { workerImage: 'kovo-worker:test' } as unknown as WorkerBackend,
        grant: makeGrant(origin, []),
        storage,
        baselineCaller: { origin, method: 'GET', pathAndQuery: '/rows?id=1' },
        baselineExpectStatus: [200],
      },
    })

  const noop = await run('  return db.query("SELECT * FROM rows WHERE id = " + id) // reviewed')
  assert.equal(noop.status, 'rejected', `${noop.dynamicRetestSummary}`)
  assert.equal(noop.dynamicRetestVerdict, 'reproduced')
  assert.match(noop.dynamicRetestSummary ?? '', /Prove script still reproduced/)

  const before = seen.length
  const fixed = await run('  return db.query("SELECT * FROM rows WHERE id = ?", [id])')
  assert.equal(fixed.status, 'approved', fixed.reviewNotes)
  assert.equal(fixed.dynamicRetestVerdict, 'fixed')
  assert.equal(fixed.callerCompatibility, 'attacker_only')
  assert.match(fixed.dynamicRetestSummary ?? '', /prove-script retest \(fresh mints\)/)
  const mints = seen.slice(before).filter(v => v !== '1')
  assert.ok(mints.length >= 8, 'unpatched control + patched retest each mint their own arms')
  // Each round re-sends its own pair; across the unpatched control and the patched retest the pairs are fresh.
  const pairs = new Set(mints.map(v => v.replace(/=\d+$/, '')))
  assert.ok(
    pairs.size >= 2,
    `control and patched rounds mint fresh pairs: ${JSON.stringify(mints)}`,
  )
  assert.ok(
    counters.includes('retest.prove_script.fixed') &&
      counters.includes('retest.prove_script.reproduced'),
  )
  assert.equal(readFileSync(join(liveDir, 'lib/rows.js'), 'utf8'), vuln, 'lab rolled back')
})
