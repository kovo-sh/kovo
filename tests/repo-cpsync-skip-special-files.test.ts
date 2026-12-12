/**
 * Repository copies skip Unix domain sockets / FIFOs / device nodes instead of crashing Node's JS `cpSync`
 * (`ERR_INTERNAL_ASSERTION: Unreachable code`), while a missing copy root still fails with `ENOENT`.
 */
import assert from 'node:assert/strict'
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { mountLocalReposReadOnlyCopy } from '../scripts/lib/cli-repo-mount.ts'
import { composeSafeCpFilter, isCopyableFsEntry } from '../src/server/core/safe-cp-filter.ts'
import { copyRepoTreeWithoutSymlinks } from '../src/server/remediation/patch-workflow-git.ts'
import { listenDisposable } from '../src/server/runtime/disposable-handles.ts'
import { fromTest } from './helpers/disposable.ts'

/** Repo checkout holding a file, a nested dir, a symlink, and a live listening Unix domain socket `oob.sock`. */
async function socketRepo(t: TestContext): Promise<{ root: string; repo: string }> {
  const root = mkdtempSync(join(tmpdir(), 'kovo-cpsync-special-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'app')
  mkdirSync(join(repo, 'src', 'nested'), { recursive: true })
  writeFileSync(join(repo, 'package.json'), '{"name":"app"}\n')
  writeFileSync(join(repo, 'src', 'nested', 'index.ts'), 'export {}\n')
  symlinkSync('package.json', join(repo, 'link.json'))
  await listenDisposable(fromTest(t), (_req, res) => res.end(), {
    socketPath: join(repo, 'oob.sock'),
  })
  assert.ok(existsSync(join(repo, 'oob.sock')))
  return { root, repo }
}

test('isCopyableFsEntry admits files, dirs, symlinks; rejects sockets and vanished entries', async t => {
  const { repo } = await socketRepo(t)
  assert.equal(isCopyableFsEntry(join(repo, 'package.json')), true)
  assert.equal(isCopyableFsEntry(join(repo, 'src')), true)
  assert.equal(isCopyableFsEntry(join(repo, 'link.json')), true)
  assert.equal(isCopyableFsEntry(join(repo, 'oob.sock')), false)
  assert.equal(isCopyableFsEntry(join(repo, 'vanished.txt')), false)
})

test('composeSafeCpFilter skips the socket and keeps the inner exclusions', async t => {
  const { root, repo } = await socketRepo(t)
  const dest = join(root, 'copy')
  const seen: string[] = []
  cpSync(repo, dest, {
    recursive: true,
    verbatimSymlinks: true,
    filter: composeSafeCpFilter(repo, src => {
      seen.push(src)
      return !src.endsWith('link.json')
    }),
  })
  assert.equal(readFileSync(join(dest, 'src', 'nested', 'index.ts'), 'utf8'), 'export {}\n')
  assert.ok(existsSync(join(dest, 'package.json')))
  assert.equal(existsSync(join(dest, 'link.json')), false, 'inner filter exclusion kept')
  assert.equal(existsSync(join(dest, 'oob.sock')), false)
  assert.equal(
    seen.includes(join(repo, 'oob.sock')),
    false,
    'socket never reaches the inner filter',
  )
})

test('composeSafeCpFilter keeps a missing or special copy root loud (no silent empty copy)', async t => {
  const { root, repo } = await socketRepo(t)
  const missing = join(root, 'no-such-repo')
  assert.throws(
    () =>
      cpSync(missing, join(root, 'out-missing'), {
        recursive: true,
        filter: composeSafeCpFilter(missing),
      }),
    { code: 'ENOENT' },
  )
  const sock = join(repo, 'oob.sock')
  assert.throws(
    () =>
      cpSync(sock, join(root, 'out-sock'), { recursive: true, filter: composeSafeCpFilter(sock) }),
    /special filesystem entry/,
  )
})

test('--repo read-only mount copies a checkout containing a live Unix domain socket', async t => {
  const { root, repo } = await socketRepo(t)
  const reposDir = join(root, 'repos')
  const [mounted] = mountLocalReposReadOnlyCopy([repo], reposDir)
  assert.equal(mounted, 'local/app')
  const target = join(reposDir, 'local', 'app')
  assert.equal(readFileSync(join(target, 'package.json'), 'utf8'), '{"name":"app"}\n')
  assert.ok(existsSync(join(target, 'src', 'nested', 'index.ts')))
  assert.equal(existsSync(join(target, 'link.json')), false, 'symlinks still refused')
  assert.equal(existsSync(join(target, 'oob.sock')), false)
})

test('patch work copy skips a live Unix domain socket', async t => {
  const { root, repo } = await socketRepo(t)
  const dest = join(root, 'work')
  copyRepoTreeWithoutSymlinks(repo, dest, { excludeSensitive: true })
  assert.ok(existsSync(join(dest, 'src', 'nested', 'index.ts')))
  assert.equal(existsSync(join(dest, 'oob.sock')), false)
})
