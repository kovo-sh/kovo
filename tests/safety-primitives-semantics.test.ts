/**
 * Strictest safety-primitive semantics: `isSecretWorkspaceDir`, `isPatchWithheldPath` (fail closed on empty / null byte
 * / traversal) and `constantTimeStringEqual`. Moved out of the deleted governance
 * tooling suite (TEST-DEL-CUT PR 3) because it pins product runtime behaviour.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { isSecretWorkspaceDir } from '../src/server/core/fs/secret-workspace-path.ts'
import { isPatchWithheldPath } from '../src/server/remediation/patch-path-custody.ts'
import { constantTimeStringEqual } from '../src/server/safety-primitives.ts'

test('isSecretWorkspaceDir, isPatchWithheldPath and constantTimeStringEqual keep the strictest semantics', () => {
  // isSecretWorkspaceDir: sensitive dot-dirs including .git (strictest from exec-recon-planner.ts).
  for (const dir of ['.ssh', '.aws', '.gnupg', '.kube', '.docker', '.git', '.SSH', '.GIT']) {
    assert.equal(isSecretWorkspaceDir(dir), true, `dir ${dir} must be sensitive`)
  }
  assert.equal(isSecretWorkspaceDir('.git/hooks'), true)
  assert.equal(isSecretWorkspaceDir('nested/.git/hooks'), true)
  assert.equal(isSecretWorkspaceDir('.ssh/sub'), true)
  assert.equal(isSecretWorkspaceDir('src/components'), false)

  // Sensitive files, keys, .env variants, backslash normalization, and credential dirs.
  assert.equal(isPatchWithheldPath('.env'), true)
  assert.equal(isPatchWithheldPath('.env.production.js'), true)
  assert.equal(isPatchWithheldPath('.env.local'), true)
  assert.equal(isPatchWithheldPath('.env.example'), false)
  assert.equal(isPatchWithheldPath('.env.sample'), false)
  assert.equal(isPatchWithheldPath('.env.template'), false)
  assert.equal(isPatchWithheldPath('.git/config'), true)
  assert.equal(isPatchWithheldPath('.git\\config'), true)
  assert.equal(isPatchWithheldPath('.ssh/helper.ts'), true)
  assert.equal(isPatchWithheldPath('server.pem'), true)
  assert.equal(isPatchWithheldPath('heldout.salt'), true)
  assert.equal(isPatchWithheldPath('github.pat'), true)
  assert.equal(isPatchWithheldPath('secrets.json'), true)
  assert.equal(isPatchWithheldPath('credentials/prod.json'), true)
  assert.equal(isPatchWithheldPath('credentials/loader.ts'), false)
  assert.equal(isPatchWithheldPath('src/sibling.ts'), false)

  // isPatchWithheldPath: fail-closed on empty, slash-only, null byte, and traversal (strictest).
  assert.equal(isPatchWithheldPath(''), true)
  assert.equal(isPatchWithheldPath('///'), true)
  assert.equal(isPatchWithheldPath('src/\0app.ts'), true)
  assert.equal(isPatchWithheldPath('../secrets.txt'), true)
  assert.equal(isPatchWithheldPath('src/../.env'), true)
  assert.equal(isPatchWithheldPath('.git/HEAD'), true)
  assert.equal(isPatchWithheldPath('.ssh/id_rsa'), true)
  assert.equal(isPatchWithheldPath('.env.production.js'), true)
  assert.equal(isPatchWithheldPath('src/sibling.ts'), false)
  assert.equal(isPatchWithheldPath('.env.example'), false)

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
