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
import { createServer, type Server } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { mountLocalReposReadOnlyCopy } from '../scripts/lib/cli-repo-mount.ts'
import { composeSafeCpFilter, isCopyableFsEntry } from '../src/server/core/safe-cp-filter.ts'
import { copyRepoTreeWithoutSymlinks } from '../src/server/remediation/patch-workflow-git.ts'

/** Repo checkout holding a file, a nested dir, a symlink, and a live listening Unix domain socket. */
async function withSocketRepo(fn: (root: string, repo: string) => void): Promise<void> {
  const root = mkdtempSync(join(tmpdir(), 'kovo-cpsync-special-'))
  const repo = join(root, 'app')
  mkdirSync(join(repo, 'src', 'nested'), { recursive: true })
  writeFileSync(join(repo, 'package.json'), '{"name":"app"}\n')
  writeFileSync(join(repo, 'src', 'nested', 'index.ts'), 'export {}\n')
  symlinkSync('package.json', join(repo, 'link.json'))
  const server: Server = createServer()
  try {
    await new Promise<void>((resolveListen, rejectListen) => {
      server.once('error', rejectListen)
      server.listen(join(repo, 'oob.sock'), () => resolveListen())
    })
    assert.ok(existsSync(join(repo, 'oob.sock')))
    fn(root, repo)
  } finally {
    await new Promise<void>(resolveClose => server.close(() => resolveClose()))
    rmSync(root, { recursive: true, force: true })
  }
}

test('isCopyableFsEntry admits files, dirs, symlinks; rejects sockets and vanished entries', async () => {
  await withSocketRepo((_root, repo) => {
    assert.equal(isCopyableFsEntry(join(repo, 'package.json')), true)
    assert.equal(isCopyableFsEntry(join(repo, 'src')), true)
    assert.equal(isCopyableFsEntry(join(repo, 'link.json')), true)
    assert.equal(isCopyableFsEntry(join(repo, 'oob.sock')), false)
    assert.equal(isCopyableFsEntry(join(repo, 'vanished.txt')), false)
  })
})

test('composeSafeCpFilter skips the socket and keeps the inner exclusions', async () => {
  await withSocketRepo((root, repo) => {
    const dest = join(root, 'copy')
    const seen: string[] = []
    cpSync(repo, dest, {
      recursive: true,
      verbatimSymlinks: true,
      filter: composeSafeCpFilter(src => {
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
})

test('--repo read-only mount copies a checkout containing a live Unix domain socket', async () => {
  await withSocketRepo((root, repo) => {
    const reposDir = join(root, 'repos')
    const [mounted] = mountLocalReposReadOnlyCopy([repo], reposDir)
    assert.equal(mounted, 'local/app')
    const target = join(reposDir, 'local', 'app')
    assert.equal(readFileSync(join(target, 'package.json'), 'utf8'), '{"name":"app"}\n')
    assert.ok(existsSync(join(target, 'src', 'nested', 'index.ts')))
    assert.equal(existsSync(join(target, 'link.json')), false, 'symlinks still refused')
    assert.equal(existsSync(join(target, 'oob.sock')), false)
  })
})

test('patch work copy skips a live Unix domain socket', async () => {
  await withSocketRepo((root, repo) => {
    const dest = join(root, 'work')
    copyRepoTreeWithoutSymlinks(repo, dest, { excludeSensitive: true })
    assert.ok(existsSync(join(dest, 'src', 'nested', 'index.ts')))
    assert.equal(existsSync(join(dest, 'oob.sock')), false)
  })
})
