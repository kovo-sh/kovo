/**
 * expandRepoDir (scripts/lib/kovo-dispatch-repo.mts): bare known relay repo names resolve to `<home>/<name>`
 * regardless of the cwd, matching RELAY_REPO_NAMES in scripts/lib/dispatch-from-node.mts.
 */
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { homedir, tmpdir } from 'node:os'
import { join } from 'node:path'
import { expandRepoDir } from '../scripts/lib/kovo-dispatch-repo.mts'
import { RELAY_REPO_NAMES } from '../scripts/lib/dispatch-from-node.mts'

const CWDS = [process.cwd(), tmpdir(), '/']

describe('expandRepoDir', () => {
  it('maps bare foundry / guardian to the home checkout regardless of cwd', () => {
    for (const cwd of CWDS) {
      assert.equal(expandRepoDir('foundry', cwd), join(homedir(), 'foundry'))
      assert.equal(expandRepoDir('guardian', cwd), join(homedir(), 'guardian'))
    }
  })
  it('keeps ~/foundry resolving identically', () => {
    for (const cwd of CWDS)
      assert.equal(expandRepoDir('~/foundry', cwd), expandRepoDir('foundry', cwd))
    assert.equal(expandRepoDir('~', '/x', '/h'), '/h')
  })
  it('resolves every RELAY_REPO_NAMES entry against the given home', () => {
    for (const name of RELAY_REPO_NAMES)
      assert.equal(expandRepoDir(name, '/elsewhere', '/h'), join('/h', name))
  })
  it('keeps relative, dotted, absolute and unknown bare names cwd-relative', () => {
    assert.equal(expandRepoDir('other', '/w', '/h'), '/w/other')
    assert.equal(expandRepoDir('./foundry', '/w', '/h'), '/w/foundry')
    assert.equal(expandRepoDir('sub/foundry', '/w', '/h'), '/w/sub/foundry')
    assert.equal(expandRepoDir('/abs/foundry', '/w', '/h'), '/abs/foundry')
  })
})
