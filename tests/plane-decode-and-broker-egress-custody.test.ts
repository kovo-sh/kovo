/**
 * Plane-2 encoded-secret custody of canary callback capture: a served / watched secret wrapped inside a larger base64
 * blob (at any of the 3 byte alignments, standard or URL alphabet) attests a same-run echo and is redacted from every
 * stored field, so decoding the stored display windows never yields the secret. Foreign-run and clean twins attest
 * nothing.
 */
import { SECRET_READBACK_REPLY } from '../src/server/boundary/transport/canary-broker-readback-reply.ts'
import assert from 'node:assert/strict'
import { createHash, randomBytes } from 'node:crypto'
import type { IncomingHttpHeaders } from 'node:http'
import { describe, it } from 'node:test'
import {
  CallbackBodyCapture,
  captureCallbackEvidence,
  registerWatchedRunSecret,
} from '../src/server/boundary/transport/canary-broker-egress-capture.ts'
import type { CanaryResponsePlan } from '../src/server/boundary/transport/canary-broker-internal-sentinel.ts'

const RUN = 'run-plane2-custody'
const sha = (v: string): string => createHash('sha256').update(v).digest('hex')
const freshSecret = (): string => `kovo-served-${randomBytes(16).toString('hex')}`

function capture(opts: {
  path?: string
  body?: string
  headers?: IncomingHttpHeaders
  plans: readonly (readonly [string, CanaryResponsePlan])[]
  runId: string | null
}): ReturnType<typeof captureCallbackEvidence> {
  const body = new CallbackBodyCapture()
  if (opts.body !== undefined) body.push(Buffer.from(opts.body))
  return captureCallbackEvidence({
    url: new URL(opts.path ?? '/cb', 'http://127.0.0.1'),
    headers: { 'content-type': 'text/plain', ...opts.headers },
    body,
    plans: opts.plans,
    runId: opts.runId,
  })
}

/** Every decoded view of `text` (raw, plus each base64 run decoded at every char alignment, both alphabets). */
function decodedViews(text: string): string[] {
  const runs = text.match(/[A-Za-z0-9+/_-]{8,}/g) ?? []
  return [
    text,
    ...runs.flatMap(r =>
      [0, 1, 2, 3].map(k => Buffer.from(r.slice(k), 'base64').toString('latin1')),
    ),
  ]
}

/** Base64 of a JSON blob carrying `secret` at byte offset `align` mod 3 (the 10-byte `{"exfil":"` lead counts). */
const wrapped = (secret: string, align: number, alphabet: 'base64' | 'base64url'): string =>
  Buffer.from(`${'x'.repeat((align + 2) % 3)}{"exfil":"${secret}","n":1}`).toString(alphabet)

describe('canary callback Plane-2 encoded-secret custody', () => {
  for (const align of [0, 1, 2]) {
    for (const alphabet of ['base64', 'base64url'] as const) {
      it(`attests and redacts a same-run secret embedded at byte alignment ${align} (${alphabet})`, () => {
        const secret = freshSecret()
        const blob = wrapped(secret, align, alphabet)
        const hit = capture({
          path: `/cb/${blob}`,
          body: `data=${blob}`,
          plans: [
            [
              'tok-a',
              { mode: 'secret_readback', runId: RUN, secret, reply: SECRET_READBACK_REPLY },
            ],
          ],
          runId: RUN,
        })
        const planes = new Set((hit.servedSecretEchoes ?? []).map(e => e.plane))
        assert.deepEqual([...planes].sort(), ['body', 'path'])
        for (const echo of hit.servedSecretEchoes ?? []) {
          assert.equal(echo.token, 'tok-a')
          assert.equal(echo.servedSecretSha256, sha(secret))
        }
        for (const stored of [hit.path, hit.bodyPreview ?? '']) {
          assert.match(stored, /\[kovo-canary-served-secret\]/)
          for (const view of decodedViews(stored)) assert.ok(!view.includes(secret))
        }
      })
    }
  }

  it('redacts a foreign-run encoded secret without attesting an echo', () => {
    const secret = freshSecret()
    const hit = capture({
      body: wrapped(secret, 1, 'base64'),
      plans: [
        [
          'tok-b',
          { mode: 'secret_readback', runId: 'other-run', secret, reply: SECRET_READBACK_REPLY },
        ],
      ],
      runId: RUN,
    })
    assert.equal(hit.servedSecretEchoes, undefined)
    for (const view of decodedViews(hit.bodyPreview ?? '')) assert.ok(!view.includes(secret))
  })

  it('clean twin: an unrelated base64 blob attests nothing and is stored verbatim', () => {
    const secret = freshSecret()
    const blob = wrapped(freshSecret(), 2, 'base64')
    const hit = capture({
      body: blob,
      plans: [
        ['tok-c', { mode: 'secret_readback', runId: RUN, secret, reply: SECRET_READBACK_REPLY }],
      ],
      runId: RUN,
    })
    assert.equal(hit.servedSecretEchoes, undefined)
    assert.equal(hit.bodyPreview, blob)
  })

  it('redacts the minted IMDS key id (raw and encoded) but never attests an echo from it', () => {
    const keyId = `KOVOKEYID${randomBytes(6).toString('hex').toUpperCase()}`
    const plan: CanaryResponsePlan = {
      mode: 'imds_json',
      runId: RUN,
      secret: freshSecret(),
      imds: { accessKeyId: keyId, secretAccessKey: freshSecret(), issuedAt: 0 },
    }
    const hit = capture({
      body: `${keyId} ${wrapped(keyId, 2, 'base64')}`,
      plans: [['tok-d', plan]],
      runId: RUN,
    })
    assert.equal(hit.servedSecretEchoes, undefined)
    for (const view of decodedViews(hit.bodyPreview ?? '')) assert.ok(!view.includes(keyId))
  })

  it('attests and redacts a watched run secret embedded in an encoded header', () => {
    const value = freshSecret()
    const dispose = registerWatchedRunSecret(RUN, { secretKind: 'fs_sentinel', value })
    try {
      const hit = capture({
        headers: { 'x-carrier': wrapped(value, 1, 'base64url') },
        plans: [],
        runId: RUN,
      })
      assert.deepEqual(hit.watchedSecretEchoes, [
        { secretKind: 'fs_sentinel', secretSha256: sha(value), plane: 'header' },
      ])
      for (const view of decodedViews(hit.headers['x-carrier'] ?? ''))
        assert.ok(!view.includes(value))
    } finally {
      dispose()
    }
  })
})
