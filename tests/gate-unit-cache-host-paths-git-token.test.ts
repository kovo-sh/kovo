/**
 * QA ca421986d: `gitTokenOwned` rejects every git arg that can make git read outside the unit's own dirs, so a shadow
 * cache key never misses a real input: an scp-form remote (`git@host:org/repo.git`, `host:repo`) and a `..` step glued
 * to its option (`-O../orderfile`), plus the same glued form for absolute and `~` paths. The cacheable forms stay
 * admitted (fail toward a miss only where git could leave the unit).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { admitGit, gitTokenOwned } from '../scripts/lib/gate-unit-cache-host-paths.mts'

const own = mkdtempSync(join(tmpdir(), 'gate-git-token-'))
test.after(() => rmSync(own, { recursive: true, force: true }))

test('an scp-form remote is not host-local', () => {
  for (const token of [
    'git@host:org/repo.git',
    'host:repo',
    'host:/srv/repo.git',
    'remote.o.url=git@h:o/r',
  ])
    assert.equal(gitTokenOwned(token, [own]), false, token)
  assert.equal(admitGit(['ls-remote', 'git@host:org/repo.git'], own, {}, [own]), false)
})

test('a .. step glued to its option is rejected, a revision range is not', () => {
  for (const token of ['-O../orderfile', '-O..', '--orderfile=../x', 'a/../../b', 'HEAD..'])
    assert.equal(gitTokenOwned(token, [own]), false, token)
  assert.equal(admitGit(['diff', '-O../orderfile'], own, {}, [own]), false)
  for (const token of ['HEAD..HEAD', 'origin/main..HEAD', 'HEAD..origin/main'])
    assert.equal(gitTokenOwned(token, [own]), true, token)
})

test('absolute and ~ paths glued to an option or in a value are rejected unless owned', () => {
  for (const token of ['-O/etc/orderfile', '-O~/orderfile', 'core.hooksPath=~/hooks', '/a:~/b'])
    assert.equal(gitTokenOwned(token, [own]), false, token)
  for (const token of [`-O${own}/orderfile`, `--git-dir=${own}/.git`, 'core.hooksPath=/dev/null'])
    assert.equal(gitTokenOwned(token, [own]), true, token)
})

test('the cacheable own-repo forms stay admitted', () => {
  const args = [
    '-C',
    own,
    '-c',
    'core.hooksPath=/dev/null',
    '-c',
    'user.email=a@example.invalid',
    'commit',
    '-q',
  ]
  assert.equal(
    admitGit(args, own, { GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1' }, [own]),
    true,
  )
  assert.equal(admitGit(['log', '--oneline', 'HEAD~1', '--allow-empty'], own, {}, [own]), true)
  assert.equal(gitTokenOwned(`file://${own}/r.git`, [own]), true)
})
