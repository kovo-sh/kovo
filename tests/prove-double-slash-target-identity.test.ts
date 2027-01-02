/**
 * A target may start with two slashes (a path-normalisation probe): it is a path on the exchange's own origin, never
 * another host, and naming its operation after a confirmed proof must not throw the verdict away.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { dispatchIdentityOf } from '../src/server/verify/coding-prove/prove-request-targets.ts'

const ORIGIN = 'http://127.0.0.1:4000'
const identity = (pathAndQuery: string) =>
  dispatchIdentityOf({
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery,
    rawRequestUrl: ORIGIN + pathAndQuery,
    requestHeaders: {},
    requestBody: null,
  })

for (const path of ['//%2fadmin', '//', '//admin', '/a//b'])
  test(`${path} names an operation on its own origin`, () => {
    assert.deepEqual(identity(path), { method: 'GET', dispatch: '' })
  })
