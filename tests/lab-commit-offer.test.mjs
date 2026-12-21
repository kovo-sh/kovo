// The agent offers to commit the lab setup in `.kovo/` only when the app is a git repo: a folder or an archive
// download without `.git` has nothing to commit to.
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'

import { commitOfferText, labCommitOffer } from '../packages/cli/src/lab-commit-offer.mjs'

// The question the agent asks, word for word (the inventory pins it too: BT-14).
const QUESTION =
  "Kovo's lab setup is in `.kovo/`. Do you want to commit it so anyone can boot the same lab? " +
  'Secrets stay in `.kovo/.env`, which git ignores.'

function tempRepo(t, { git, lab }) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-commit-offer-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  if (git) mkdirSync(join(dir, '.git'))
  if (lab) mkdirSync(join(dir, '.kovo'))
  return dir
}

test('a git repo with a .kovo lab gets the commit question, word for word, and never a commit', t => {
  const offer = labCommitOffer(tempRepo(t, { git: true, lab: true }))
  assert.deepEqual(offer, { kind: 'git' })
  const text = commitOfferText(offer)
  assert.ok(text.startsWith(' '), 'appends to a message')
  assert.ok(text.includes(`"${QUESTION}"`), text)
  assert.match(text, /never commit for them/)
})

test('a folder without git, an app without a lab, and a running URL get no offer', t => {
  const folder = labCommitOffer(tempRepo(t, { git: false, lab: true }))
  assert.deepEqual(folder, { kind: 'no_git' })
  assert.equal(commitOfferText(folder), '')
  const noLab = labCommitOffer(tempRepo(t, { git: true, lab: false }))
  assert.deepEqual(noLab, { kind: 'no_lab' })
  assert.equal(commitOfferText(noLab), '')
  assert.deepEqual(labCommitOffer(null), { kind: 'no_lab' })
})

test('an unknown offer kind fails loudly instead of saying nothing', () => {
  assert.throws(
    () => commitOfferText(/** @type {any} */ ({ kind: 'maybe' })),
    /Unexpected lab commit offer: maybe/,
  )
})
