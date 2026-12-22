/**
 * Proof (P1 candidate 3): the `readOnlyPrivileged` guard's static-asset exemption must not swallow session-end or
 * destructive routes that merely carry an asset-looking format suffix. Frameworks with optional format segments
 * (`/logout(.:format)`) or suffix-pattern matching route `GET /logout.js` to the same session-destroying handler as
 * `GET /logout`, so the persona jar dies mid-run. Clean twin: real asset reads keep passing.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { evaluateReadOnlyPrivilegedGuard } from '../src/server/core/scope/policy.ts'

const guard = (pathAndQuery: string) =>
  evaluateReadOnlyPrivilegedGuard({ method: 'GET', pathAndQuery, readOperation: false }).reason

const SUFFIXED_SIDE_EFFECT_GETS = [
  '/logout.css',
  '/logout.js',
  '/users/sign_out.js',
  '/api/keys/regenerate.js',
  '/logout;x.css',
]

const ASSET_READS = ['/assets/reset.css', '/static/app.js', '/static/app.js.map', '/img/logo.svg']

describe('readOnlyPrivileged guard: asset-suffixed side-effect GETs', () => {
  for (const path of SUFFIXED_SIDE_EFFECT_GETS) {
    test(`denies ${path}`, () => assert.equal(guard(path), 'privileged_side_effect_get'))
  }
  for (const path of ASSET_READS) {
    test(`clean twin: allows ${path}`, () => assert.equal(guard(path), null))
  }
})
