// Setup asks once whether to commit the lab setup in `.kovo/`: only when the app is a git repo, and only when git has files there that
// are new to it. That setup asks at its end and not again: `windows-user-path-and-person-setup.test.mjs`.
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'

import { prepareLabRepo } from '../packages/cli/src/lab-repo-config.mjs'
import { commitOfferText, labCommitOffer } from '../packages/cli/src/lab-commit-offer.mjs'
import { keepTold } from '../packages/cli/src/told.mjs'
import { createContext } from '../packages/cli/src/util.mjs'

function tempDir(t) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-commit-offer-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}
const noGit = { runner: async () => assert.fail('git is not asked') }

test('only the files that are new to git are named, once, and a lab that is committed gets no question', async t => {
  const [home, repo] = [tempDir(t), tempDir(t)]
  const git = (...args) => {
    const who = ['-c', 'user.name=a', '-c', 'user.email=a@app-a.test', '-c', 'commit.gpgsign=false']
    execFileSync('git', ['-C', repo, ...who, ...args], { stdio: 'ignore' })
  }
  git('init')
  mkdirSync(join(repo, '.kovo'))
  const files = { '.env': 'KEY=1\n', 'lab.compose.yml': 'services: {}\n' }
  for (const [name, text] of Object.entries(files)) writeFileSync(join(repo, '.kovo', name), text)
  writeFileSync(join(repo, 'other.txt'), '')
  const ctx = createContext({ stdout: () => {} })
  // What every start of a lab does first. No scan has written a report yet.
  const prepared = await prepareLabRepo(repo, args => ctx.runner('git', args, {}))
  assert.equal(prepared.kind, 'prepared')
  const all = await labCommitOffer(ctx, home, repo)
  assert.deepEqual(all.files, ['.kovo/.gitignore', '.kovo/lab.compose.yml'])
  git('add', '.kovo/lab.compose.yml')
  git('commit', '-m', 'lab')
  const offer = await labCommitOffer(ctx, home, repo)
  assert.deepEqual(offer, { kind: 'new_files', repo, files: ['.kovo/.gitignore'] })
  const text = commitOfferText(ctx, home, offer)
  assert.equal(
    text,
    ' Ask the user (and never commit for them): "Git does not know these lab files yet: .kovo/.gitignore. Do you want to commit ' +
      'them, so that anyone can start the same lab? Secrets stay in `.kovo/.env`, which git ignores."',
  )
  // An answer that never went out has asked nothing.
  assert.equal((await labCommitOffer(ctx, home, repo)).kind, 'new_files')
  await keepTold(ctx)
  assert.deepEqual(await labCommitOffer(noGit, home, repo), { kind: 'nothing' })

  git('add', '.kovo')
  git('commit', '-m', 'the rest')
  assert.deepEqual(await labCommitOffer(ctx, tempDir(t), repo), { kind: 'nothing' })
})

test('a folder without git, an app without a lab, a running URL and a git that fails get no question', async t => {
  const [home, folder, bare] = [tempDir(t), tempDir(t), tempDir(t)]
  mkdirSync(join(folder, '.kovo'))
  mkdirSync(join(bare, '.git'))
  for (const repo of [folder, bare, null])
    assert.deepEqual(await labCommitOffer(noGit, home, repo), { kind: 'nothing' })
  mkdirSync(join(bare, '.kovo'))
  const fails = { runner: async () => ({ code: 128, stdout: '', stderr: 'fatal' }) }
  assert.deepEqual(await labCommitOffer(fails, home, bare), { kind: 'nothing' })
  assert.equal(commitOfferText({ namedEnds: [] }, home, { kind: 'nothing' }), '')
})

test('an unknown offer kind fails loudly instead of saying nothing', () => {
  assert.throws(
    () => commitOfferText({ namedEnds: [] }, '', /** @type {any} */ ({ kind: 'maybe' })),
    /Unexpected lab commit offer: maybe/,
  )
})
