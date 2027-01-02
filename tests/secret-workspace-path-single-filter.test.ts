/**
 * One secret-path list: the canonical `core/fs/secret-workspace-path.ts` classifier decides every remediation surface
 * (author `read` and `rg`, repo jail, staged work copy, patch targets, `repoExec` Phase 1). A second, shorter list used
 * to let `secrets.yaml`, `.envrc`, `.pgpass` and similar files through to the patch author.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test, { after } from 'node:test'
import { isSecretWorkspacePath } from '../src/server/core/fs/secret-workspace-path.ts'
import { err, ok } from '../src/server/core/fx/result.ts'
import { isPatchWithheldPath } from '../src/server/remediation/patch-path-custody.ts'
import { parseRipgrepJsonRecords } from '../src/server/remediation/patch-search-records.ts'
import { runAuthorTool } from '../src/server/remediation/patch-workflow-author-tools.ts'
import {
  copyRepoTreeWithoutSymlinks,
  safeReadRepoFile,
} from '../src/server/remediation/patch-workflow-git.ts'
import { hostParsedRepoRelPath } from '../src/server/remediation/patch-workflow-types.ts'
import { verifyPatchApplicability } from '../src/server/remediation/patch-workflow-validate.ts'
import {
  REPO_EXEC_TOOLCHAINS,
  stageLockfilesOnly,
} from '../src/server/remediation/repo-exec-policy.ts'
import { loadJailedSourceLines } from '../src/server/engine/source-tools.ts'
import { stageReadableReposTree } from '../src/server/runtime/sandbox/worker-backend.ts'

const FORMERLY_LEAKED = [
  'secrets.yaml',
  'secrets.yml',
  'secrets.toml',
  '.envrc',
  '.pgpass',
  '.my.cnf',
  'terraform.tfstate',
  'terraform.tfstate.backup',
  'terraform.tfstate.1700000000.backup',
  'prod.tfvars',
  'prod.auto.tfvars.json',
  'prod.env',
  'production.env',
  'AuthKey_ABC123.p8',
]
const WITHHELD = [...FORMERLY_LEAKED, ...FORMERLY_LEAKED.map(name => `deploy/${name}`)]
/** First-party Terraform text next to the withheld state and values. */
const TERRAFORM_SOURCE = [
  'infra/main.tf',
  'infra/prod.tfvars.example',
  'src/parse.tfstate.ts',
  'src/env.ts',
]
const READABLE = [
  'src/app.ts',
  'config/settings.yaml',
  'pyproject.toml',
  '.env.example',
  'config/app.env',
  ...TERRAFORM_SOURCE,
]
const BODY = 'canary = 1\n'

const root = mkdtempSync(join(tmpdir(), 'kovo-single-secret-filter-'))
after(() => rmSync(root, { recursive: true, force: true }))
const repo = join(root, 'repo')
for (const rel of [...WITHHELD, ...READABLE]) {
  mkdirSync(dirname(join(repo, rel)), { recursive: true })
  writeFileSync(join(repo, rel), BODY)
}

const authorRead = async (file: string): Promise<Record<string, unknown>> =>
  JSON.parse(
    await runAuthorTool(
      { repoRoot: repo, currentDiff: () => '', image: '', registryPolicy: 'offline_only' },
      { tool: 'read', file },
    ),
  )

const applicability = (file: string, cited: string) =>
  verifyPatchApplicability({
    repoRoot: repo,
    repo: 'app',
    diff: `--- a/${file}\n+++ b/${file}\n@@ -1 +1 @@\n-canary = 1\n+canary = 2\n`,
    fixBefore: 'canary = 1',
    codeLocations: [{ repo: 'app', file: cited, startLine: 1, endLine: 1 }],
    registryPolicy: 'offline_only',
  })

test('author read and the repo jail refuse every canonical secret and still read source', async () => {
  for (const rel of WITHHELD) {
    assert.equal(isSecretWorkspacePath(rel), true, rel)
    assert.equal((await authorRead(rel)).error, 'path refused (sensitive)', rel)
    assert.deepEqual(safeReadRepoFile(repo, hostParsedRepoRelPath(rel)), err('absent'), rel)
  }
  for (const rel of READABLE) {
    assert.equal((await authorRead(rel)).content, BODY, rel)
    assert.deepEqual(safeReadRepoFile(repo, hostParsedRepoRelPath(rel)), ok(BODY), rel)
  }
})

test('the engine source read and the sandbox /repos mount hold no secret file', () => {
  const mount = join(root, 'repos-mount')
  stageReadableReposTree(repo, mount)
  for (const rel of WITHHELD) {
    const read = loadJailedSourceLines(repo, rel)
    assert.equal(read.ok ? '' : read.errorCode, 'SECRET_PATH', rel)
    assert.equal(existsSync(join(mount, rel)), false, rel)
  }
  for (const rel of READABLE) {
    assert.equal(loadJailedSourceLines(repo, rel).ok, true, rel)
    assert.equal(existsSync(join(mount, rel)), true, rel)
  }
})

test('author search drops matches in secret files only', () => {
  const stdout = [...WITHHELD, ...READABLE]
    .map(rel =>
      JSON.stringify({
        type: 'match',
        data: { path: { text: `./${rel}` }, lines: { text: BODY }, line_number: 1 },
      }),
    )
    .map(line => `${line}\n`)
    .join('')
  assert.deepEqual(
    parseRipgrepJsonRecords(stdout, false).matches,
    READABLE.map(rel => `${rel}:1:canary = 1`),
  )
})

test('the staged copy that validate and exec run on holds no secret file', () => {
  const work = join(root, 'work')
  copyRepoTreeWithoutSymlinks(repo, work, { excludeSensitive: true })
  for (const rel of WITHHELD) assert.equal(existsSync(join(work, rel)), false, rel)
  for (const rel of READABLE) assert.equal(existsSync(join(work, rel)), true, rel)
})

test('validate refuses a secret file as the cited file and as a patch target', async () => {
  for (const rel of WITHHELD) {
    const cited = await applicability('src/app.ts', rel)
    assert.match(cited.error ?? '', /^Refusing access to sensitive repository path/, rel)
    const target = await applicability(rel, 'src/app.ts')
    assert.match(target.error ?? '', /^Refusing patch targeting sensitive repository path/, rel)
  }
  assert.equal((await applicability('src/app.ts', 'src/app.ts')).applicable, true)
})

test('repoExec Phase 1 refuses to stage a secret root file and stages each real toolchain set', () => {
  const toolchain = REPO_EXEC_TOOLCHAINS[0]!
  const staging = join(root, 'staging')
  mkdirSync(staging)
  for (const rel of FORMERLY_LEAKED)
    assert.throws(
      () => stageLockfilesOnly(repo, { ...toolchain, stageFiles: [rel] }, staging),
      /refused to stage non-root or sensitive path/,
      rel,
    )
  for (const { stageFiles } of REPO_EXEC_TOOLCHAINS)
    for (const rel of stageFiles) assert.equal(isSecretWorkspacePath(rel), false, rel)
})

test('a bare dotfile named like a secret extension is withheld by the canonical list', () => {
  for (const rel of ['.token', '.pem', 'ops/.key'])
    assert.equal(isSecretWorkspacePath(rel), true, rel)
  assert.equal(isSecretWorkspacePath('src/token.ts'), false)
})

test('patch admissions never reach past a credential store or a credentials directory', () => {
  for (const suffix of ['sample', 'template', 'dist', 'schema']) {
    assert.equal(isPatchWithheldPath(`app/.env.${suffix}`), false, suffix)
    assert.equal(isPatchWithheldPath(`.ssh/.env.${suffix}`), true, suffix)
    assert.equal(isPatchWithheldPath(`src/credentials/.env.${suffix}`), true, suffix)
  }
  assert.equal(isPatchWithheldPath('.env.production'), true)
  assert.equal(isPatchWithheldPath('src/credentials/../find.sql'), true)
})
