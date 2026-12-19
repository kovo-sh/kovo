/**
 * Module-split pin: `signed-url-handler-witness.ts` is the sole definition site of the signed-URL handler
 * witness; the non-authz custody dispatcher no longer exports or defines it.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import * as dispatch from '../src/server/verify/inline/non-authz-dispatch.ts'
import { attestSignedUrlHandler } from '../src/server/verify/inline/signed-url-handler-witness.ts'

const SERVER_DIR = join(import.meta.dirname, '..', 'src', 'server')
const DEFINITION = 'function attestSignedUrlHandler('

function definitionSites(dir: string): string[] {
  const sites: string[] = []
  for (const entry of readdirSync(dir, { withFileTypes: true, recursive: true })) {
    if (!entry.isFile() || !entry.name.endsWith('.ts')) continue
    const abs = join(entry.parentPath, entry.name)
    if (readFileSync(abs, 'utf8').includes(DEFINITION)) sites.push(abs.slice(SERVER_DIR.length + 1))
  }
  return sites
}

test('signed-url-handler-witness.ts is the sole definition site of attestSignedUrlHandler', () => {
  assert.equal(typeof attestSignedUrlHandler, 'function')
  // `(repoRoot, handlerRef, mintedBucket)`: the host-derived minted bucket is a required witness input.
  assert.equal(attestSignedUrlHandler.length, 3)
  assert.ok(
    !('attestSignedUrlHandler' in dispatch),
    'non-authz-dispatch must not re-export the witness',
  )
  assert.deepEqual(definitionSites(SERVER_DIR), ['verify/inline/signed-url-handler-witness.ts'])
})
