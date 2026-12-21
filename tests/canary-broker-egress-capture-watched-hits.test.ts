/**
 * Sensor-side watched-secret matching (`watchedRunSecretHits`) shares the callback capture's custody matcher: a watched
 * secret carried inside a base64 blob (the sinkhole's raw-TCP `headBase64`, a Postgres binary Bind param) at any of
 * the 3 byte alignments, standard or URL alphabet, is a hit; foreign-run and clean twins are not.
 */
import assert from 'node:assert/strict'
import { createHash, randomBytes } from 'node:crypto'
import { describe, it } from 'node:test'
import {
  registerWatchedRunSecret,
  watchedRunSecretHits,
} from '../src/server/boundary/transport/canary-broker-egress-capture.ts'

const RUN = 'run-watched-hits'
const sha = (v: string): string => createHash('sha256').update(v).digest('hex')

describe('watchedRunSecretHits: one custody matcher with callback capture', () => {
  it('matches raw and embedded-base64 forms at every alignment; foreign run and clean twin stay empty', () => {
    const value = `canary-${randomBytes(9).toString('hex')}`
    const dispose = registerWatchedRunSecret(RUN, { secretKind: 'fs_sentinel', value })
    try {
      const expected = [{ secretKind: 'fs_sentinel', secretSha256: sha(value) }]
      assert.deepEqual(watchedRunSecretHits(RUN, [`SELECT '${value}'`]), expected)
      for (const prefix of ['', 'x', 'xy']) {
        for (const alphabet of ['base64', 'base64url'] as const) {
          const head = Buffer.from(`${prefix}POST /x HTTP/1.0\r\n\r\n${value}ÿþ`).toString(alphabet)
          assert.ok(!head.includes(value))
          assert.deepEqual(
            watchedRunSecretHits(RUN, [head]),
            expected,
            `${alphabet} prefix=${prefix.length}`,
          )
        }
      }
      const other = `canary-${randomBytes(9).toString('hex')}`
      const clean = Buffer.from(`POST /x HTTP/1.0\r\n\r\n${other}`).toString('base64')
      assert.deepEqual(watchedRunSecretHits(RUN, [clean]), [])
      const foreign = [value, Buffer.from(value).toString('base64')]
      assert.deepEqual(watchedRunSecretHits('run-foreign', foreign), [])
    } finally {
      dispose()
    }
    assert.deepEqual(watchedRunSecretHits(RUN, [value]), [])
  })
})
