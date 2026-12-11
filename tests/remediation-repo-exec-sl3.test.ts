/**
 * `kovo.repoExec` guards for the five Shift-Left Round 3 repo-exec P1s, hermetic (<5s):
 *   01 the validate copy keeps installed-dependency symlinks (`.bin/*`, pnpm) for Tier 1 (real Docker CLI via PATH shim);
 *   02 the per-project `allowPublicRegistryDeps: false` opt-out reaches `execInPatchedRepo` through the patch workflow;
 *   03 a failed offline Phase-2 rebuild is `toolchain_unavailable: dependency_rebuild_failed`, never a test failure;
 *   04 every toolchain's default registry host is on the Phase-1 egress allowlist (yarn classic included);
 *   05 Tier 1 needs the SELECTED toolchain's own deps dir (an unrelated `vendor/` never bypasses Tier 2);
 *   06 a concurrent same-key cache publish (rename ENOTEMPTY) reuses the winner's tree instead of throwing;
 *   07 host-side scratch/cache I/O errors are `toolchain_unavailable: host_error`, never an inapplicable patch.
 */
import assert from 'node:assert/strict'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, test } from 'node:test'
import type { Finding } from '../src/domain.ts'
import {
  generateAndReviewPatch,
  verifyPatchApplicability,
} from '../src/server/remediation/patch-workflow.ts'
import {
  execInPatchedRepo,
  type DockerExecResult,
  type RepoExecDocker,
} from '../src/server/remediation/repo-exec.ts'
import {
  detectPreinstalledDeps,
  lockfileCacheKey,
  REPO_EXEC_REGISTRY_HOSTS,
  REPO_EXEC_TOOLCHAINS,
  selectRepoExecToolchain,
} from '../src/server/remediation/repo-exec-policy.ts'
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

function makeRepo(files: Record<string, string>, root = tempDir('sl3-repo-')): string {
  for (const [rel, content] of Object.entries(files)) {
    mkdirSync(join(root, rel, '..'), { recursive: true })
    writeFileSync(join(root, rel), content)
  }
  return root
}

const ok = (over: Partial<DockerExecResult> = {}): DockerExecResult => ({
  exitCode: 0,
  stdout: '',
  stderr: '',
  outputTruncated: false,
  ...over,
})

const mountSource = (args: readonly string[]): string =>
  /source=([^,]+)/.exec(args[args.indexOf('--mount') + 1]!)![1]!

function listTree(root: string, rel = ''): string[] {
  return readdirSync(join(root, rel), { withFileTypes: true }).flatMap(e => {
    const path = rel ? `${rel}/${e.name}` : e.name
    return e.isDirectory() ? [path + '/', ...listTree(root, path)] : [path]
  })
}

const NPM_FILES = {
  'package.json': JSON.stringify({
    name: 'app',
    version: '1.0.0',
    scripts: { test: 'node test.js' },
  }),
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

/** Real-process Docker CLI stand-in on PATH: reports what the container would see, and marks that it ran. */
async function withDockerShim<T>(fn: (marker: string) => Promise<T>): Promise<T> {
  const shimDir = tempDir('sl3-shim-')
  const marker = join(shimDir, 'ran')
  writeFileSync(
    join(shimDir, 'docker'),
    [
      '#!/usr/bin/env node',
      "const fs = require('fs')",
      `fs.writeFileSync(${JSON.stringify(marker)}, 'x')`,
      'const a = process.argv.slice(2)',
      "const src = /source=([^,]+)/.exec(a[a.indexOf('--mount') + 1])[1]",
      "let link = 'missing'",
      "try { link = fs.lstatSync(src + '/node_modules/.bin/left').isSymbolicLink() ? 'symlink' : 'file' } catch {}",
      "console.log('binlink:' + link)",
      "console.log('cmd:' + a[a.length - 1].split('\\n').pop())",
    ].join('\n'),
  )
  chmodSync(join(shimDir, 'docker'), 0o755)
  const previous = process.env.PATH
  process.env.PATH = `${shimDir}:${previous ?? ''}`
  try {
    return await fn(marker)
  } finally {
    process.env.PATH = previous
  }
}

const backend = { workerImage: 'kovo-worker:sl3' } as unknown as WorkerBackend

test('SL3-07-01: validate keeps node_modules/.bin symlinks for Tier 1 (deps copied verbatim from repoRoot)', async () => {
  const repo = makeRepo({ ...NPM_FILES, 'node_modules/left/index.js': 'module.exports = 1\n' })
  mkdirSync(join(repo, 'node_modules', '.bin'))
  symlinkSync('../left/index.js', join(repo, 'node_modules', '.bin', 'left'))
  const res = await withDockerShim(() =>
    verifyPatchApplicability({
      registryPolicy: 'allow_public',
      repoRoot: repo,
      repo: 'app',
      diff: APP_DIFF,
      fixBefore: '  return true',
      fixAfter: '  return Boolean(user && user.isOwner)',
      codeLocations: [{ repo: 'app', file: 'src/app.js', startLine: 2, endLine: 2 }],
      backend,
      testCommand: 'npm test',
    }),
  )
  assert.equal(res.applicable, true, res.error ?? 'applicable')
  assert.equal(res.repoExec?.tier, 'offline_preinstalled')
  assert.equal(res.repoExec?.status, 'passed')
  assert.match(
    res.repoExec!.stdout,
    /binlink:symlink/,
    'the .bin symlink must survive into the Tier-1 tree',
  )
  assert.match(res.repoExec!.stdout, /cmd:npm test/)
})

test('SL3-07-02: allowPublicRegistryDeps=false skips egress and surfaces public_registry_deps_opted_out', async () => {
  const repo = makeRepo(NPM_FILES)
  const direct = await withDockerShim(async marker => {
    const res = await verifyPatchApplicability({
      repoRoot: repo,
      repo: 'app',
      diff: APP_DIFF,
      fixBefore: '  return true',
      fixAfter: '  return Boolean(user && user.isOwner)',
      codeLocations: [{ repo: 'app', file: 'src/app.js', startLine: 2, endLine: 2 }],
      backend,
      testCommand: 'npm test',
      registryPolicy: 'offline_only',
    })
    assert.equal(existsSync(marker), false, 'opt-out must not start any container')
    return res
  })
  assert.equal(direct.repoExec?.status, 'toolchain_unavailable')
  assert.equal(direct.repoExec?.reason, 'public_registry_deps_opted_out')

  // Contract: the project-level flag plumbs PatchWorkflowParams -> author -> verifyPatchApplicability -> repoExec.
  const reposDir = tempDir('sl3-repos-')
  makeRepo(NPM_FILES, join(reposDir, 'app'))
  const finding = {
    id: 'f-sl3',
    title: 'Missing owner check',
    codeLocations: [{ repo: 'app', file: 'src/app.js', startLine: 2, endLine: 2 }],
  } as unknown as Finding
  const proposal = await withDockerShim(async marker => {
    const out = await generateAndReviewPatch({
      runId: 'run-sl3',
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
    assert.equal(existsSync(marker), false, 'workflow opt-out must not start any container')
    return out
  })
  const gate5 = proposal.gates.find(g => g.gate === 5)!
  assert.equal(gate5.passed, false)
  assert.match(gate5.detail, /public_registry_deps_opted_out/)
})

test('SL3-07-03: a failed offline rebuild is dependency_rebuild_failed (toolchain_unavailable), never a failed test', async () => {
  const commands: string[] = []
  const docker: RepoExecDocker = async args => {
    const cmd = args.at(-1)!.split('\n').pop()!
    commands.push(args.includes('ci') ? 'install' : cmd)
    if (args.includes('ci'))
      mkdirSync(join(mountSource(args), 'node_modules', 'left'), { recursive: true })
    return cmd === 'npm rebuild' ? ok({ exitCode: 1, stderr: 'gyp ERR! offline' }) : ok()
  }
  const res = await execInPatchedRepo({
    registryPolicy: 'allow_public',
    repoDir: makeRepo(NPM_FILES),
    command: 'npm test',
    image: 'kovo-worker:test',
    cacheDir: tempDir('sl3-cache-'),
    docker,
    egress: async () => ({ socketDir: tempDir('sl3-egress-'), denials: [], close: async () => {} }),
  })
  assert.equal(res.status, 'toolchain_unavailable')
  assert.equal(res.reason, 'dependency_rebuild_failed')
  assert.match(res.stderr, /gyp ERR!/)
  assert.deepEqual(
    commands,
    ['install', 'npm rebuild'],
    'the test command never runs after a failed rebuild',
  )
})

test('SL3-07-04: every toolchain default registry host is on the Phase-1 egress allowlist', () => {
  assert.ok(REPO_EXEC_TOOLCHAINS.length > 0)
  for (const toolchain of REPO_EXEC_TOOLCHAINS) {
    assert.ok(
      toolchain.registryHosts.length > 0,
      `${toolchain.id} declares its default registry host(s)`,
    )
    for (const host of toolchain.registryHosts) {
      assert.ok(
        REPO_EXEC_REGISTRY_HOSTS.includes(host),
        `${toolchain.id}: ${host} must be allowlisted`,
      )
    }
  }
  assert.ok(REPO_EXEC_REGISTRY_HOSTS.includes('registry.yarnpkg.com'))
  const yarn = selectRepoExecToolchain(makeRepo({ 'package.json': '{}', 'yarn.lock': '' }))
  assert.deepEqual(yarn?.registryHosts, ['registry.yarnpkg.com'])
})

test('SL3-07-05: an unrelated vendor/ never selects Tier 1 for a lockfile repo without its own deps dir', async () => {
  const repo = makeRepo({ ...NPM_FILES, 'vendor/assets/lib.js': '// vendored asset\n' })
  assert.deepEqual(
    detectPreinstalledDeps(repo),
    [],
    'npm lockfile selects node_modules, which is absent',
  )
  const calls: Array<{ phase: string; tree: string[] }> = []
  let egressOpened = 0
  const docker: RepoExecDocker = async args => {
    const src = mountSource(args)
    const phase = args.includes('ci') ? 'install' : args.at(-1)!.split('\n').pop()!
    if (phase === 'install') mkdirSync(join(src, 'node_modules', 'left'), { recursive: true })
    calls.push({ phase, tree: listTree(src) })
    return ok()
  }
  const res = await execInPatchedRepo({
    registryPolicy: 'allow_public',
    repoDir: repo,
    command: 'npm test',
    image: 'kovo-worker:test',
    cacheDir: tempDir('sl3-cache-'),
    docker,
    egress: async () => {
      egressOpened += 1
      return { socketDir: tempDir('sl3-egress-'), denials: [], close: async () => {} }
    },
  })
  assert.equal(
    res.tier,
    'registry_deps',
    'Tier 2 installs node_modules instead of running without deps',
  )
  assert.equal(egressOpened, 1)
  const run = calls.find(c => c.phase === 'npm test')!
  assert.ok(
    run.tree.includes('vendor/assets/lib.js'),
    'vendored tree still reaches the test container',
  )
  assert.ok(run.tree.includes('node_modules/left/'))

  // No supported lockfile (e.g. a vendored Go module tree): any present deps dir is Tier-1 eligible.
  const goRepo = makeRepo({ 'go.mod': 'module app\n', 'vendor/modules.txt': '# vendored\n' })
  assert.equal(selectRepoExecToolchain(goRepo), null)
  assert.deepEqual(detectPreinstalledDeps(goRepo), ['vendor'])
  const goRes = await execInPatchedRepo({
    registryPolicy: 'allow_public',
    repoDir: goRepo,
    command: 'go test ./...',
    image: 'kovo-worker:test',
    cacheDir: tempDir('sl3-cache-'),
    docker: async () => ok(),
    egress: () => assert.fail('Tier 1 never opens egress'),
  })
  assert.equal(goRes.tier, 'offline_preinstalled')
})

const noEgress = async () => ({
  socketDir: tempDir('sl3-egress-'),
  denials: [],
  close: async () => {},
})

test('SL3-07-06: a concurrent same-key cache publish (rename ENOTEMPTY) reuses the winner tree', async () => {
  const repo = makeRepo(NPM_FILES)
  const cacheDir = tempDir('sl3-cache-')
  const image = 'kovo-worker:test'
  const npm = REPO_EXEC_TOOLCHAINS.find(t => t.id === 'npm')!
  const key = lockfileCacheKey(npm, image, [
    { path: 'package.json', content: NPM_FILES['package.json'] },
    { path: 'package-lock.json', content: NPM_FILES['package-lock.json'] },
  ])
  let testTree: string[] = []
  const docker: RepoExecDocker = async args => {
    const src = mountSource(args)
    if (args.includes('ci')) {
      mkdirSync(join(src, 'node_modules', 'mine'), { recursive: true })
      // A sibling run finishes its install first and publishes the same lockfile key before our rename.
      mkdirSync(join(cacheDir, key, 'node_modules', 'winner'), { recursive: true })
    } else if (args.at(-1)!.endsWith('npm test')) {
      testTree = listTree(src)
    }
    return ok()
  }
  const res = await execInPatchedRepo({
    registryPolicy: 'allow_public',
    repoDir: repo,
    command: 'npm test',
    image,
    cacheDir,
    docker,
    egress: noEgress,
  })
  assert.equal(res.status, 'passed', res.reason ?? res.stderr)
  assert.equal(res.tier, 'registry_deps')
  assert.equal(res.cacheHit, false)
  assert.ok(
    testTree.includes('node_modules/winner/'),
    'the published winner tree reaches the test run',
  )
  assert.deepEqual(readdirSync(cacheDir), [key], 'the losing pending dir is removed')
})

test('SL3-07-07: host-side I/O errors are toolchain_unavailable host_error, never an inapplicable patch', async () => {
  // Phase-1 cache publish fails on the host (cacheDir is a regular file): no verdict on the patch.
  const cacheFile = join(tempDir('sl3-cache-'), 'not-a-dir')
  writeFileSync(cacheFile, '')
  const commands: string[] = []
  const res = await execInPatchedRepo({
    registryPolicy: 'allow_public',
    repoDir: makeRepo(NPM_FILES),
    command: 'npm test',
    image: 'kovo-worker:test',
    cacheDir: cacheFile,
    docker: async args => {
      commands.push(args.includes('ci') ? 'install' : 'other')
      if (args.includes('ci'))
        mkdirSync(join(mountSource(args), 'node_modules', 'left'), { recursive: true })
      return ok()
    },
    egress: noEgress,
  })
  assert.equal(res.status, 'toolchain_unavailable')
  assert.equal(res.tier, 'registry_deps')
  assert.equal(res.cacheHit, false)
  assert.match(res.reason ?? '', /^host_error: /)
  assert.deepEqual(commands, ['install'], 'no test container runs after the host error')

  // Through Gate 1: an unreadable installed-dependency file (EACCES on copy) keeps the patch applicable.
  if (process.getuid?.() === 0) return
  const repo = makeRepo({ ...NPM_FILES, 'node_modules/left/index.js': 'module.exports = 1\n' })
  chmodSync(join(repo, 'node_modules', 'left', 'index.js'), 0o000)
  try {
    const gate = await withDockerShim(async marker => {
      const out = await verifyPatchApplicability({
        registryPolicy: 'allow_public',
        repoRoot: repo,
        repo: 'app',
        diff: APP_DIFF,
        fixBefore: '  return true',
        fixAfter: '  return Boolean(user && user.isOwner)',
        codeLocations: [{ repo: 'app', file: 'src/app.js', startLine: 2, endLine: 2 }],
        backend,
        testCommand: 'npm test',
      })
      assert.equal(existsSync(marker), false, 'no container starts after the host copy error')
      return out
    })
    assert.equal(gate.applicable, true, gate.error ?? 'applicable')
    assert.equal(gate.repoExec?.status, 'toolchain_unavailable')
    assert.equal(gate.repoExec?.tier, 'none')
    assert.match(gate.repoExec?.reason ?? '', /^host_error: EACCES/)
  } finally {
    chmodSync(join(repo, 'node_modules', 'left', 'index.js'), 0o644)
  }
})
