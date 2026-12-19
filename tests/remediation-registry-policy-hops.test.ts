/**
 * Remediation seam ADTs (SEAM-ADT-AUDIT Lens 12), hermetic (<5s):
 *   - required `registryPolicy: 'offline_only'` survives every hop (workflow params → author `exec` tool →
 *     `execOnPatchedRepoCopy` → `kovo.repoExec`, and workflow params → `verifyPatchApplicability` → `kovo.repoExec`)
 *     without ever starting a container (a real-process Docker CLI shim on PATH records any launch);
 *   - `PatchSyntaxCheckResult` is switched exhaustively: only `passed` clears Gate 1, and the legacy boolean shape
 *     (`{ ran: false, passed: false }`, which used to pass Gate 1) now fails closed instead of reading as green.
 */
import assert from 'node:assert/strict'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, test } from 'node:test'
import type { Finding } from '../src/domain.ts'
import {
  generateAndReviewPatch,
  verifyPatchApplicability,
} from '../src/server/remediation/patch-workflow.ts'
import { runAuthorTool } from '../src/server/remediation/patch-workflow-author-tools.ts'
import { evaluatePatchStaticGates } from '../src/server/remediation/patch-workflow-static-gates.ts'
import type {
  PatchAuthorOutput,
  PatchSyntaxCheckResult,
} from '../src/server/remediation/patch-workflow-types.ts'
import type { WorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'

const cleanup: string[] = []
afterEach(() => {
  for (const dir of cleanup.splice(0)) rmSync(dir, { recursive: true, force: true })
})

function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  cleanup.push(dir)
  return dir
}

function writeRepo(root: string, files: Record<string, string>): string {
  for (const [rel, content] of Object.entries(files)) {
    mkdirSync(join(root, rel, '..'), { recursive: true })
    writeFileSync(join(root, rel), content)
  }
  return root
}

/** A supported lockfile and no installed deps dir: only Tier 2 (public registry) could run the command. */
const NPM_FILES = {
  'package.json': JSON.stringify({ name: 'app', version: '1.0.0', scripts: { test: 'node t.js' } }),
  'package-lock.json': JSON.stringify({ lockfileVersion: 3, packages: {} }),
  'src/app.js': 'module.exports = function check(user) {\n  return true\n}\n',
}
const APP_DIFF = [
  '--- a/src/app.js',
  '+++ b/src/app.js',
  '@@ -1,3 +1,3 @@',
  ' module.exports = function check(user) {',
  '-  return true',
  '+  return Boolean(user && user.isOwner)',
  ' }',
  '',
].join('\n')
const backend = { workerImage: 'kovo-test-toolchain' } as unknown as WorkerBackend
const finding = {
  id: 'f-registry-policy',
  title: 'Missing owner check',
  codeLocations: [{ repo: 'app', file: 'src/app.js', startLine: 2, endLine: 2 }],
} as unknown as Finding

/** Real-process Docker CLI stand-in on PATH that only marks that some hop tried to start a container. */
async function withDockerShim<T>(fn: (marker: string) => Promise<T>): Promise<T> {
  const shimDir = tempDir('registry-policy-shim-')
  const marker = join(shimDir, 'ran')
  writeFileSync(join(shimDir, 'docker'), `#!/bin/sh\ntouch '${marker}'\n`)
  chmodSync(join(shimDir, 'docker'), 0o755)
  const previous = process.env.PATH
  process.env.PATH = `${shimDir}:${previous ?? ''}`
  try {
    return await fn(marker)
  } finally {
    process.env.PATH = previous
  }
}

test('registryPolicy offline_only survives workflow → author exec tool → repoExec (no container, no egress)', async () => {
  const reposDir = tempDir('registry-policy-repos-')
  writeRepo(join(reposDir, 'app'), NPM_FILES)
  const prompts: string[] = []
  await withDockerShim(async marker => {
    const run = generateAndReviewPatch({
      runId: 'run-registry-policy-author',
      finding,
      repo: 'app',
      reposDir,
      backend,
      registryPolicy: 'offline_only',
      authorLlmCall: async ({ userPrompt }) => {
        prompts.push(userPrompt)
        return prompts.length === 1
          ? JSON.stringify({ tool: 'exec', command: 'npm test' })
          : JSON.stringify({ giveUp: 'policy observed' })
      },
    })
    await assert.rejects(run, /author gave up: policy observed/)
    assert.equal(existsSync(marker), false, 'offline_only must never start a container')
  })
  assert.equal(prompts.length, 2)
  const toolResult = prompts[1]!.slice(
    prompts[1]!.lastIndexOf('TOOL RESULT:\n') + 'TOOL RESULT:\n'.length,
  )
  const exec = JSON.parse(toolResult.split('\n')[0]!) as { status: string; reason?: string }
  assert.equal(exec.status, 'toolchain_unavailable')
  assert.equal(exec.reason, 'public_registry_deps_opted_out')
})

test('registryPolicy offline_only survives workflow → verifyPatchApplicability → repoExec (Gate 5 reason)', async () => {
  const reposDir = tempDir('registry-policy-repos-')
  writeRepo(join(reposDir, 'app'), NPM_FILES)
  const proposal = await withDockerShim(async marker => {
    const out = await generateAndReviewPatch({
      runId: 'run-registry-policy-candidate',
      finding,
      repo: 'app',
      reposDir,
      backend,
      registryPolicy: 'offline_only',
      candidatePatch: {
        diff: APP_DIFF,
        fixBefore: '  return true',
        fixAfter: '  return Boolean(user && user.isOwner)',
        testCommand: 'npm test',
      },
    })
    assert.equal(existsSync(marker), false, 'offline_only must never start a container')
    return out
  })
  assert.match(proposal.gates.find(g => g.gate === 5)!.detail, /public_registry_deps_opted_out/)
})

test('registryPolicy allow_public is forwarded too (reaches the lockfile check instead of the opt-out)', async () => {
  const repoRoot = writeRepo(tempDir('registry-policy-nolock-'), {
    'src/app.js': NPM_FILES['src/app.js'],
  })
  const raw = await runAuthorTool(
    {
      repoRoot,
      currentDiff: () => '',
      image: 'kovo-test-toolchain',
      registryPolicy: 'allow_public',
    },
    { tool: 'exec', command: 'npm test' },
  )
  const exec = JSON.parse(raw) as { status: string; reason?: string }
  assert.equal(exec.status, 'toolchain_unavailable')
  assert.equal(exec.reason, 'no_supported_lockfile')
})

function authorWith(syntaxCheck: PatchSyntaxCheckResult): PatchAuthorOutput {
  return {
    repo: 'app',
    coverageInventory: [],
    fixBefore: '  return true',
    fixAfter: '  return Boolean(user && user.isOwner)',
    diff: APP_DIFF,
    codeLocations: [{ repo: 'app', file: 'src/app.js', startLine: 2, endLine: 2 }],
    rationale: 'owner check',
    syntaxCheck,
    applicability: {
      applicable: true,
      filesModified: ['src/app.js'],
      syntaxCheck,
      hasSubstantiveDiffChange: true,
      citedFileModified: true,
      fixAppliedToCitedFile: true,
    },
  }
}

test('PatchSyntaxCheckResult: only kind=passed clears Gate 1; every other kind fails closed', () => {
  const cases: Array<[PatchSyntaxCheckResult, boolean]> = [
    [{ kind: 'passed', command: 'offline static AST sanity' }, true],
    [{ kind: 'failed', command: 'offline syntax check', output: 'FAIL: src/app.js: x' }, false],
    [{ kind: 'toolchain_unavailable', reason: 'toolchain_unavailable: go:src/main.go' }, false],
    [{ kind: 'not_applicable', reason: 'fixBefore mismatch' }, false],
  ]
  for (const [check, gate1] of cases) {
    const res = evaluatePatchStaticGates(authorWith(check))
    assert.equal(res.gates[0]!.passed, gate1, `Gate 1 for kind=${check.kind}`)
    assert.equal(res.approved, gate1, `approval for kind=${check.kind}`)
    if (!gate1)
      assert.match(res.repairFeedback ?? '', new RegExp(`Syntax/static check \\(${check.kind}\\)`))
  }
  // The legacy independent-boolean shape that used to clear Gate 1 now hits the exhaustive guard.
  const legacy = { ran: false, passed: false } as unknown as PatchSyntaxCheckResult
  assert.throws(
    () => evaluatePatchStaticGates(authorWith(legacy)),
    /Unhandled PatchSyntaxCheckResult kind/,
  )
})

test('verifyPatchApplicability: an unapplied patch is not_applicable and a clean JS patch is passed', async () => {
  const repoRoot = writeRepo(tempDir('registry-policy-syntax-'), NPM_FILES)
  const base = {
    repoRoot,
    repo: 'app',
    diff: APP_DIFF,
    fixAfter: '  return Boolean(user && user.isOwner)',
    codeLocations: [{ repo: 'app', file: 'src/app.js', startLine: 2, endLine: 2 }],
    registryPolicy: 'offline_only' as const,
  }
  const mismatch = await verifyPatchApplicability({ ...base, fixBefore: '  return false' })
  assert.equal(mismatch.applicable, false)
  assert.equal(mismatch.syntaxCheck.kind, 'not_applicable')
  const clean = await verifyPatchApplicability({ ...base, fixBefore: '  return true' })
  assert.equal(clean.applicable, true)
  assert.equal(clean.syntaxCheck.kind, 'passed')
  assert.equal(clean.error, undefined)
})
