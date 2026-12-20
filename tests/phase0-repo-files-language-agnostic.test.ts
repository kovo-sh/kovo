/**
 * The Phase-0 repo walk admits every non-secret text file whatever its stack (PHP, .NET, Rust, ...), never a
 * hardcoded language extension list; binary blobs and secret workspace files stay out.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, relative } from 'node:path'
import { after, it } from 'node:test'
import { walkRepoFiles } from '../src/server/discovery/providers/phase0/repo-files.ts'

const root = mkdtempSync(join(tmpdir(), 'phase0-walk-'))
after(() => rmSync(root, { recursive: true, force: true }))

const put = (rel: string, body: string | Buffer): void => {
  mkdirSync(dirname(join(root, rel)), { recursive: true })
  writeFileSync(join(root, rel), body)
}

it('admits text sources of any stack and drops binaries and secrets', () => {
  put('app-a/src/Controller.php', '<?php class C {}\n')
  put('app-a/Api/Handler.cs', 'public class H {}\n')
  put('app-a/src/lib.rs', 'fn main() {}\n')
  put('app-a/src/index.ts', 'export {}\n')
  put('app-a/schema.graphql', 'type Query { a: Int }\n')
  put('app-a/logo.png', Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00, 0x01]))
  put('app-a/.env', 'TOKEN=x\n')
  put('app-a/node_modules/dep/index.js', 'module.exports = 1\n')
  const rel = walkRepoFiles(root)
    .map(abs => relative(root, abs).split('\\').join('/'))
    .sort()
  assert.deepEqual(rel, [
    'app-a/Api/Handler.cs',
    'app-a/schema.graphql',
    'app-a/src/Controller.php',
    'app-a/src/index.ts',
    'app-a/src/lib.rs',
  ])
})
