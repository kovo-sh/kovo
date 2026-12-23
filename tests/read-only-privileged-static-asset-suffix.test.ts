/**
 * Proof (P1 candidate 3): the `readOnlyPrivileged` guard's static-asset exemption must not swallow session-end or
 * destructive routes that merely carry an asset-looking format suffix. Frameworks with optional format segments
 * (`/logout(.:format)`) or suffix-pattern matching route `GET /logout.js` to the same session-destroying handler as
 * `GET /logout`; once the wire attested that exact route as a session end (the broker's session-end tripwire), the
 * asset-looking suffix never exempts it. Clean twin: real asset reads keep passing.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { evaluateReadOnlyPrivilegedGuard } from '../src/server/core/scope/policy.ts'

const ORIGIN = 'https://app-a.test'
const SESSION_END_PATHS = ['/logout.css', '/logout.js', '/users/sign_out.js', '/logout;x.css']
const guard = (pathAndQuery: string) =>
  evaluateReadOnlyPrivilegedGuard({
    method: 'GET',
    origin: ORIGIN,
    pathAndQuery,
    sessionEndRoutes: SESSION_END_PATHS.map(path => ({ origin: ORIGIN, method: 'GET', path })),
    readOperation: false,
  }).reason

const SUFFIXED_SIDE_EFFECT_GETS = [...SESSION_END_PATHS, '/api/keys/regenerate.js']

const ASSET_READS = ['/assets/reset.css', '/static/app.js', '/static/app.js.map', '/img/logo.svg']

describe('readOnlyPrivileged guard: asset-suffixed side-effect GETs', () => {
  for (const path of SUFFIXED_SIDE_EFFECT_GETS) {
    test(`denies ${path}`, () => assert.equal(guard(path), 'privileged_side_effect_get'))
  }
  for (const path of ASSET_READS) {
    test(`clean twin: allows ${path}`, () => assert.equal(guard(path), null))
  }
})
