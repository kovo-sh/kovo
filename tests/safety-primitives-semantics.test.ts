/**
 * `src/server/safety-primitives.ts` strictest semantics: `isSensitiveRepoEntry`, `isSensitiveRepoRelativePath`
 * (fail closed on empty / null byte / traversal) and `constantTimeStringEqual`. Moved out of the deleted governance
 * tooling suite (TEST-DEL-CUT PR 3) because it pins product runtime behaviour.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  constantTimeStringEqual,
  isSensitiveRepoEntry,
  isSensitiveRepoRelativePath,
} from '../src/server/safety-primitives.ts'

test('safety-primitives.ts preserves strictest isSensitiveRepoEntry, isSensitiveRepoRelativePath, and constantTimeStringEqual semantics', () => {
  // isSensitiveRepoEntry: sensitive dot-dirs including .git (strictest from exec-recon-planner.ts).
  for (const dir of ['.ssh', '.aws', '.gnupg', '.kube', '.docker', '.git', '.SSH', '.GIT']) {
    assert.equal(isSensitiveRepoEntry(dir, dir, true), true, `dir ${dir} must be sensitive`)
  }
  assert.equal(isSensitiveRepoEntry('.git/hooks', 'hooks', true), true)
  assert.equal(isSensitiveRepoEntry('nested/.git/hooks', 'hooks', true), true)
  assert.equal(isSensitiveRepoEntry('.ssh/sub', 'sub', true), true)
  assert.equal(isSensitiveRepoEntry('src/components', 'components', true), false)

  // Sensitive files, keys, .env variants, backslash normalization, and credential dirs.
  assert.equal(isSensitiveRepoEntry('.env', '.env', false), true)
  assert.equal(isSensitiveRepoEntry('.env.production.js', '.env.production.js', false), true)
  assert.equal(isSensitiveRepoEntry('.env.local', '.env.local', false), true)
  assert.equal(isSensitiveRepoEntry('.env.example', '.env.example', false), false)
  assert.equal(isSensitiveRepoEntry('.env.sample', '.env.sample', false), false)
  assert.equal(isSensitiveRepoEntry('.env.template', '.env.template', false), false)
  assert.equal(isSensitiveRepoEntry('.git/config', 'config', false), true)
  assert.equal(isSensitiveRepoEntry('.git\\config', 'config', false), true)
  assert.equal(isSensitiveRepoEntry('.ssh/helper.ts', 'helper.ts', false), true)
  assert.equal(isSensitiveRepoEntry('server.pem', 'server.pem', false), true)
  assert.equal(isSensitiveRepoEntry('heldout.salt', 'heldout.salt', false), true)
  assert.equal(isSensitiveRepoEntry('github.pat', 'github.pat', false), true)
  assert.equal(isSensitiveRepoEntry('secrets.json', 'secrets.json', false), true)
  assert.equal(isSensitiveRepoEntry('credentials/prod.json', 'prod.json', false), true)
  assert.equal(isSensitiveRepoEntry('credentials/loader.ts', 'loader.ts', false), false)
  assert.equal(isSensitiveRepoEntry('src/sibling.ts', 'sibling.ts', false), false)

  // isSensitiveRepoRelativePath: fail-closed on empty, slash-only, null byte, and traversal (strictest).
  assert.equal(isSensitiveRepoRelativePath(''), true)
  assert.equal(isSensitiveRepoRelativePath('///'), true)
  assert.equal(isSensitiveRepoRelativePath('src/\0app.ts'), true)
  assert.equal(isSensitiveRepoRelativePath('../secrets.txt'), true)
  assert.equal(isSensitiveRepoRelativePath('src/../.env'), true)
  assert.equal(isSensitiveRepoRelativePath('.git/HEAD'), true)
  assert.equal(isSensitiveRepoRelativePath('.ssh/id_rsa'), true)
  assert.equal(isSensitiveRepoRelativePath('.env.production.js'), true)
  assert.equal(isSensitiveRepoRelativePath('src/sibling.ts'), false)
  assert.equal(isSensitiveRepoRelativePath('.env.example'), false)

  // constantTimeStringEqual: UTF-8 accuracy, length mismatch, empty strings, and non-string fail-closed.
  assert.equal(constantTimeStringEqual('', ''), true)
  assert.equal(constantTimeStringEqual('kovo_att_deadbeef', 'kovo_att_deadbeef'), true)
  assert.equal(constantTimeStringEqual('café', 'café'), true)
  assert.equal(constantTimeStringEqual('kovo_att_deadbeef', 'kovo_att_deadbeee'), false)
  assert.equal(constantTimeStringEqual('short', 'much-longer'), false)
  assert.equal(constantTimeStringEqual('é', 'e'), false)
  assert.equal(constantTimeStringEqual('é', 'ab'), false)
  assert.equal(constantTimeStringEqual('', 'a'), false)
  assert.equal(constantTimeStringEqual(null as unknown as string, 'a'), false)
  assert.equal(constantTimeStringEqual('a', undefined as unknown as string), false)
})
