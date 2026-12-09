/**
 * Filtered `:ro` repo mount primitives: the canonical `isSensitiveRepoPath` filter, the descriptor-based
 * `readRegularFile` reader (symlink / FIFO / empty / oversize / pre-read budget refusals kept distinct), the
 * `stageFilteredRepoMount` stager (secret + escaping-symlink exclusion, registered budgets, no partial tree), and the
 * seam repo port searching that staged tree and removing it on `dispose()`.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { subscribe, unsubscribe } from 'node:diagnostics_channel'
import {
  type Dirent,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, relative, sep } from 'node:path'
import { after, describe, test } from 'node:test'
import { readRegularFile } from '../src/server/core/fs/read-regular-file.ts'
import { liveStagedScratchDirRegistry } from '../src/server/core/scratch/live-staged-scratch-dirs.ts'
import { isSensitiveRepoPath } from '../src/server/core/repo-sensitive-filter.ts'
import { createSeamRepoPort } from '../src/server/engine/coding-swarm/seam-repo-port.ts'
import { stageFilteredRepoMount } from '../src/server/runtime/sandbox/repo-mount-stage.ts'
import { getSharedUntrustedComputePool } from '../src/server/runtime/sandbox/untrusted-compute-pool.ts'
import { RepoStagingQuotaExceededError } from '../src/server/runtime/sandbox/worker-backend-helpers.ts'
import { stageReadableReposTree } from '../src/server/runtime/sandbox/worker-backend.ts'

const tmpRoots: string[] = []
function tmp(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  tmpRoots.push(dir)
  return dir
}
after(async () => {
  for (const dir of tmpRoots) rmSync(dir, { recursive: true, force: true })
  await getSharedUntrustedComputePool().close()
})

/** A repo with source, secrets, a dependency tree, and in-tree / escaping / secret-targeting symlinks. */
function fixtureRepo(): { repo: string; outsideSecret: string } {
  const base = tmp('kovo-filtered-mount-')
  const outsideSecret = join(base, 'outside-secret.txt')
  writeFileSync(outsideSecret, 'needle OUTSIDE_SECRET\n')
  const repo = join(base, 'repo')
  for (const dir of ['src', 'certs', '.git', 'node_modules/dep', 'config']) {
    mkdirSync(join(repo, dir), { recursive: true })
  }
  writeFileSync(join(repo, 'src/app.ts'), 'export const needle = 1\n')
  writeFileSync(join(repo, 'src/empty.ts'), '')
  writeFileSync(join(repo, '.env'), 'needle ENV_SECRET\n')
  writeFileSync(join(repo, '.env.production'), 'needle ENV_PROD_SECRET\n')
  writeFileSync(join(repo, '.env.example'), 'needle=placeholder\n')
  writeFileSync(join(repo, 'certs/server.pem'), 'needle PEM_SECRET\n')
  writeFileSync(join(repo, 'certs/server.key'), 'needle KEY_SECRET\n')
  writeFileSync(join(repo, 'id_rsa'), 'needle SSH_SECRET\n')
  writeFileSync(join(repo, '.netrc'), 'needle NETRC_SECRET\n')
  writeFileSync(join(repo, 'config/credentials.json'), '{"needle":"CRED_SECRET"}\n')
  writeFileSync(join(repo, '.git/config'), '[remote] url = https://needle:GIT_SECRET@host\n')
  writeFileSync(join(repo, 'node_modules/dep/index.js'), 'needle\n')
  symlinkSync('app.ts', join(repo, 'src/alias.ts'))
  symlinkSync(outsideSecret, join(repo, 'src/escape.txt'))
  symlinkSync('../.env', join(repo, 'src/env-link'))
  symlinkSync('missing.ts', join(repo, 'src/dangling.ts'))
  return { repo, outsideSecret }
}

describe('isSensitiveRepoPath', () => {
  test('excludes env files, private keys, netrc, credential files and .git/config; keeps source', () => {
    for (const p of [
      '.env',
      'app/.env.production',
      'certs/root.pem',
      'certs/server.key',
      'id_rsa',
      'keys/id_ed25519.old',
      '.netrc',
      'config/credentials.json',
      '.git/config',
      'sub/.git/hooks/pre-commit',
      '.ssh/known_hosts',
      'vault.kdbx',
      '..',
      'src/../.env',
      'src/a\0b.ts',
    ]) {
      assert.equal(isSensitiveRepoPath(p), true, p)
    }
    for (const p of [
      '',
      'src/app.ts',
      'app/.env.example',
      'src/routes/credentials.ts',
      'README.md',
    ]) {
      assert.equal(isSensitiveRepoPath(p), false, p)
    }
    assert.equal(isSensitiveRepoPath('certs\\server.pem'), true, 'either separator')
  })
})

describe('readRegularFile', () => {
  test('caller-controlled empty-file policy', () => {
    const dir = tmp('kovo-rrf-')
    const empty = join(dir, 'empty.txt')
    writeFileSync(empty, '')
    const rejected = readRegularFile(empty, { emptyFile: 'reject' })
    assert.deepEqual(rejected, { ok: false, reason: 'empty', size: 0, bytesRead: 0 })
    const allowed = readRegularFile(empty, { emptyFile: 'allow' })
    assert.equal(allowed.ok, true)
    assert.equal(allowed.ok && allowed.bytes.length, 0)
  })

  test('denied pre-read budget reads 0 bytes and is distinct from too_large', () => {
    const dir = tmp('kovo-rrf-')
    const file = join(dir, 'data.txt')
    writeFileSync(file, 'x'.repeat(100))
    const seen: number[] = []
    const denied = readRegularFile(file, { admit: size => (seen.push(size), false) })
    assert.deepEqual(denied, { ok: false, reason: 'budget_denied', size: 100, bytesRead: 0 })
    assert.deepEqual(seen, [100], 'budget consulted once with the fstat size')
    const tooLarge = readRegularFile(file, {
      maxBytes: 99,
      admit: () => assert.fail('no budget call'),
    })
    assert.deepEqual(tooLarge, { ok: false, reason: 'too_large', size: 100, bytesRead: 0 })
    const ok = readRegularFile(file, { maxBytes: 100, admit: () => true })
    assert.equal(ok.ok && ok.bytesRead, 100)
  })

  test('symlinks, FIFOs, directories and missing paths are refused with distinct reasons', () => {
    const dir = tmp('kovo-rrf-')
    writeFileSync(join(dir, 'real.txt'), 'hi')
    symlinkSync(join(dir, 'real.txt'), join(dir, 'link.txt'))
    execFileSync('mkfifo', [join(dir, 'pipe')])
    const reason = (p: string) => {
      const r = readRegularFile(p)
      return r.ok ? 'ok' : r.reason
    }
    assert.equal(reason(join(dir, 'link.txt')), 'symlink')
    assert.equal(reason(join(dir, 'pipe')), 'not_regular', 'FIFO open never blocks (O_NONBLOCK)')
    assert.equal(reason(dir), 'not_regular')
    assert.equal(reason(join(dir, 'absent.txt')), 'not_found')
  })
})

describe('stageFilteredRepoMount', () => {
  test('stages a secret-free tree: no .env/.pem/.netrc/.git, no escaping symlink, in-tree links kept', async () => {
    const { repo } = fixtureRepo()
    const dest = join(tmp('kovo-stage-dest-'), 'repos')
    const events: unknown[] = []
    const onEvent = (msg: unknown) => events.push(msg)
    subscribe('sandbox.repo_mount.staged', onEvent)
    let stage
    try {
      stage = await stageFilteredRepoMount(repo, dest)
    } finally {
      unsubscribe('sandbox.repo_mount.staged', onEvent)
    }
    assert.deepEqual(readdirSync(stage.mountDir).sort(), ['.env.example', 'certs', 'config', 'src'])
    assert.deepEqual(readdirSync(join(stage.mountDir, 'certs')), [])
    assert.deepEqual(readdirSync(join(stage.mountDir, 'config')), [])
    assert.deepEqual(readdirSync(join(stage.mountDir, 'src')).sort(), [
      'alias.ts',
      'app.ts',
      'empty.ts',
    ])
    assert.equal(readlinkSync(join(stage.mountDir, 'src/alias.ts')), 'app.ts')
    assert.equal(
      readFileSync(join(stage.mountDir, 'src/alias.ts'), 'utf8'),
      'export const needle = 1\n',
    )
    assert.equal(
      readFileSync(join(stage.mountDir, 'src/empty.ts'), 'utf8'),
      '',
      'empty files are staged',
    )
    const stagedText = (
      readdirSync(stage.mountDir, { recursive: true, withFileTypes: true }) as Dirent[]
    )
      .filter(e => e.isFile())
      .map(e => readFileSync(join(e.parentPath, e.name), 'utf8'))
      .join('')
    assert.equal(stagedText.includes('SECRET'), false, 'no secret content is staged')
    assert.equal(stage.stagedFiles, 3)
    assert.equal(stage.stagedSymlinks, 1)
    assert.equal(stage.excludedSymlinks, 2, 'escaping + dangling')
    // .env, .env.production, .git, id_rsa, .netrc, server.key, server.pem, credentials.json, env-link
    assert.equal(stage.excludedSensitive, 9)
    assert.equal(stage.excludedOther, 1, 'node_modules')
    assert.deepEqual(events, [
      {
        stagedFiles: 3,
        stagedBytes: stage.stagedBytes,
        stagedSymlinks: 1,
        excludedSensitive: 9,
        excludedSymlinks: 2,
        excludedOther: 1,
      },
    ])
  })

  test('refuses a non-empty target and fails closed on the registered byte budget with no partial tree', async () => {
    const { repo } = fixtureRepo()
    const busy = tmp('kovo-stage-busy-')
    writeFileSync(join(busy, 'keep.txt'), 'x')
    await assert.rejects(stageFilteredRepoMount(repo, busy), /non-empty/)
    assert.deepEqual(readdirSync(busy), ['keep.txt'])

    const created = join(tmp('kovo-stage-quota-'), 'repos')
    await assert.rejects(
      stageFilteredRepoMount(repo, created, { maxBytes: 4 }),
      (err: unknown) => err instanceof RepoStagingQuotaExceededError && err.limitKind === 'bytes',
    )
    assert.equal(existsSync(created), false, 'a target this call created is removed')

    const emptyTarget = tmp('kovo-stage-empty-')
    await assert.rejects(
      stageFilteredRepoMount(repo, emptyTarget, { maxFiles: 1 }),
      RepoStagingQuotaExceededError,
    )
    assert.deepEqual(
      readdirSync(emptyTarget),
      [],
      'a pre-existing target keeps no partial children',
    )
  })
})

/** Every regular file under `root`, as sorted root-relative posix paths. */
function stagedFileList(root: string): string[] {
  return (readdirSync(root, { recursive: true, withFileTypes: true }) as Dirent[])
    .filter(e => e.isFile())
    .map(e => relative(root, join(e.parentPath, e.name)).split(sep).join('/'))
    .sort()
}

describe('dual-stager parity: container /repos tree vs host filtered mount', () => {
  test('both stagers stage the identical secret-free file list', async () => {
    const repo = tmp('kovo-stager-parity-')
    const secrets = [
      '.envrc',
      '.pgpass',
      'secrets.yaml',
      '.secrets/api.txt',
      '.my.cnf',
      'deploy/putty.ppk',
      'keys/id_rsa.old',
      'config/app.secret',
      '.azure/config',
      '.gcloud/credentials.db',
      '.terraform/terraform.tfstate',
      '.env.local',
      'certs/server.pem',
      'config/github-app.json',
      'config/service-account.json',
      'config/vault.json',
      'token.txt',
      '.git/config',
    ]
    const kept = ['src/app.ts', 'src/routes/credentials.ts', '.env.example', 'README.md']
    for (const rel of [...secrets, ...kept]) {
      mkdirSync(join(repo, dirname(rel)), { recursive: true })
      writeFileSync(join(repo, rel), `needle ${rel}\n`)
    }
    for (const rel of secrets) assert.equal(isSensitiveRepoPath(rel), true, rel)

    const host = await stageFilteredRepoMount(repo, join(tmp('kovo-parity-host-'), 'repos'))
    const container = stageReadableReposTree(repo, join(tmp('kovo-parity-container-'), 'repos'))
    const hostFiles = stagedFileList(host.mountDir)
    const containerFiles = stagedFileList(container.mountDir)
    assert.deepEqual(containerFiles, hostFiles)
    assert.deepEqual(containerFiles, [...kept].sort())
    assert.deepEqual(containerFiles.filter(isSensitiveRepoPath), [])
  })
})

describe('seam repo port over the filtered mount', () => {
  test('search never returns secret matches and dispose() removes the staged mount', async () => {
    const { repo } = fixtureRepo()
    const counters = new Map<string, number>()
    const port = createSeamRepoPort(
      repo,
      () => {},
      (name, delta = 1) => {
        counters.set(name, (counters.get(name) ?? 0) + delta)
      },
    )
    assert.ok(port?.search)
    const search = port.search.bind(port)
    const res = await search('needle')
    assert.deepEqual(res.matches.map(m => m.path).sort(), ['.env.example', 'src/app.ts'])
    assert.equal(counters.get('repo.mount.excluded_sensitive'), 9)
    await assert.rejects(search('needle', { glob: '.git/**' }), /outside the repository/)
    const live = [...liveStagedScratchDirRegistry()].filter(d =>
      d.startsWith(join(realpathSync(tmpdir()), 'kovo-repos-')),
    )
    assert.equal(live.length, 1, 'the staged mount is registered live while the port is in use')
    await port.dispose()
    assert.equal(existsSync(live[0]!), false, 'dispose() removes the staged mount')
    assert.equal(liveStagedScratchDirRegistry().has(live[0]!), false)
  })
})
