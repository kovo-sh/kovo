/**
 * A repository file that exists but cannot be read (out of file descriptors, a disk error) is its own outcome on every
 * patch-workflow surface: never "does not exist", never "not a regular file", never left out of the work copy.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { runAuthorTool } from '../src/server/remediation/patch-workflow-author-tools.ts'
import { createPatchAuthorSession } from '../src/server/remediation/patch-workflow-author.ts'
import { verifyPatchApplicability } from '../src/server/remediation/patch-workflow-validate.ts'
import {
  REPO_EXEC_TOOLCHAINS,
  stageLockfilesOnly,
} from '../src/server/remediation/repo-exec-policy.ts'
import { failFs } from './helpers/fs-fault.ts'

const BODY = 'export const a = 1\n'
const DIFF =
  '--- a/src/a.ts\n+++ b/src/a.ts\n@@ -1 +1 @@\n-export const a = 1\n+export const a = 2\n'

function repoFixture(t: { after: (fn: () => void) => void }) {
  const base = realpathSync(mkdtempSync(join(tmpdir(), 'patch-read-failures-')))
  t.after(() => rmSync(base, { recursive: true, force: true }))
  const repo = join(base, 'app')
  mkdirSync(join(repo, 'src', 'dir.ts'), { recursive: true })
  writeFileSync(join(repo, 'src', 'a.ts'), BODY)
  writeFileSync(join(repo, 'src', 'b.ts'), 'export const b = 1\n')
  return { base, repo, source: join(repo, 'src', 'a.ts') }
}

const applicability = (repoRoot: string, file = 'src/a.ts') =>
  verifyPatchApplicability({
    repoRoot,
    repo: 'app',
    diff: DIFF,
    fixBefore: 'export const a = 1',
    fixAfter: 'export const a = 2',
    codeLocations: [{ repo: 'app', file, startLine: 1, endLine: 1 }],
    registryPolicy: 'offline_only',
  })

test('validate names an unreadable cited file instead of calling it missing', async t => {
  const { repo, source } = repoFixture(t)
  const healthy = await applicability(repo)
  assert.equal(healthy.fixAppliedToCitedFile, true)
  assert.match((await applicability(repo, 'src/gone.ts')).error ?? '', /does not exist in app/)
  using _ = failFs('openSync', 'EMFILE', path => path === source)
  const unread = await applicability(repo)
  assert.equal(unread.applicable, false)
  assert.equal(unread.error, 'Referenced file src/a.ts could not be read in app.')
  assert.match((await applicability(repo, 'src/dir.ts')).error ?? '', /is not a regular file/)
})

test('validate never reads an unreadable patched file as "fix not applied"', async t => {
  const { repo } = repoFixture(t)
  // Only the work copy fails, and only once the diff has been written to it.
  using _ = failFs(
    'openSync',
    'EMFILE',
    path => /kovo-patch-check-.*src\/a\.ts$/.test(path) && readFileSync(path, 'utf8') !== BODY,
  )
  const unread = await applicability(repo)
  assert.equal(unread.applicable, false, JSON.stringify(unread))
  assert.match(unread.error ?? '', /src\/a\.ts could not be read/)
})

test('a file whose lstat fails stops the work copy with the real reason', async t => {
  const { repo } = repoFixture(t)
  const sibling = join(repo, 'src', 'b.ts')
  assert.equal((await applicability(repo)).applicable, true)
  // The copy filter checks the entry twice before it classifies it: only the classifying lstat fails here.
  let calls = 0
  using _ = failFs('lstatSync', 'EIO', path => path === sibling && ++calls === 3)
  const failed = await applicability(repo)
  assert.equal(failed.applicable, false, 'a copy that lost a file is never validated')
  assert.match(failed.error ?? '', /EIO: injected, lstat/)
})

test('the author read tool tells an unreadable file from a missing one', async t => {
  const { repo, source } = repoFixture(t)
  const read = async (file: string): Promise<Record<string, unknown>> =>
    JSON.parse(
      await runAuthorTool(
        { repoRoot: repo, currentDiff: () => '', image: '', registryPolicy: 'offline_only' },
        { tool: 'read', file },
      ),
    )
  assert.equal((await read('src/a.ts')).content, BODY)
  assert.equal((await read('src/gone.ts')).error, 'file not found or not a regular file')
  using _ = failFs('openSync', 'EMFILE', path => path === source)
  assert.equal((await read('src/a.ts')).error, 'file could not be read')
})

test('the author session reports an unreadable cited file and never drafts a diff from it', async t => {
  const { base, repo, source } = repoFixture(t)
  const reply = {
    coverageInventory: [
      {
        file: 'src/a.ts',
        line: 1,
        symbol: 'a',
        role: 'primary_sink',
        coveredByPatch: true,
        notes: '',
      },
    ],
    fixBefore: 'export const a = 1',
    fixAfter: 'export const a = 2',
    codeLocations: [{ repo: 'app', file: 'src/a.ts', startLine: 1, endLine: 1 }],
    rationale: 'close the hole',
  }
  const session = (prompts: string[], onCall: () => void = () => {}) =>
    createPatchAuthorSession({
      runId: 'run-read-failures',
      reposDir: base,
      repo: 'app',
      finding: {
        id: 'f1',
        title: 'Foreign read',
        status: 'confirmed',
        severity: 'high',
        origin: 'http://127.0.0.1:1',
        category: 'access_control',
        cwe: 'CWE-639',
        reason: 'bob read an item of another tenant',
        remediation: 'Check the tenant.',
        evidenceIds: [],
        scopeRevision: 1,
        codeLocations: reply.codeLocations,
      },
      registryPolicy: 'offline_only',
      authorLlmCall: async ({ userPrompt }) => {
        prompts.push(userPrompt)
        if (prompts.length > 2) throw new Error(`unexpected third author turn: ${userPrompt}`)
        onCall()
        return JSON.stringify({ ...reply, rationale: `draft ${prompts.length}` })
      },
    })

  const healthy: string[] = []
  const first = await session(healthy).propose()
  assert.equal(first?.applicability?.applicable, true)
  assert.equal(JSON.parse(healthy[0]!).files[0].content, BODY)
  assert.equal(repo, join(base, 'app'))

  let broken = true
  using _ = failFs('openSync', 'EMFILE', path => path === source && broken)
  const prompts: string[] = []
  // The first draft meets the fault; the file is readable again before the second.
  const faulty = session(prompts, () => {
    broken = prompts.length === 1
  })
  const repaired = await faulty.propose()
  assert.deepEqual(JSON.parse(prompts[0]!).files[0], {
    file: 'src/a.ts',
    citedLines: [{ startLine: 1, endLine: 1 }],
    content: null,
    error: 'unreadable',
  })
  assert.match(prompts[1] ?? '', /patch_unbuildable.*src\/a\.ts could not be read/)
  assert.equal(repaired?.applicability?.applicable, true)
  assert.equal(repaired?.diff, first?.diff)
})

test('repoExec staging names an unreadable manifest and still stages a readable set', t => {
  const { base, repo } = repoFixture(t)
  const npm = REPO_EXEC_TOOLCHAINS[0]!
  const staging = join(base, 'staging')
  mkdirSync(staging)
  assert.throws(() => stageLockfilesOnly(repo, npm, staging), /"package-lock\.json" is missing/)
  writeFileSync(join(repo, 'package-lock.json'), '{}')
  assert.deepEqual(stageLockfilesOnly(repo, npm, staging), [
    { path: 'package-lock.json', content: '{}' },
  ])
  using _ = failFs('openSync', 'EMFILE', path => path === join(repo, 'package-lock.json'))
  assert.throws(() => stageLockfilesOnly(repo, npm, staging), /could not read "package-lock\.json"/)
})
