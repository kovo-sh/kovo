// Proof: the Finding inspector's object-key redactor (`isSensitiveHeader`, used by `redactForClipboard`'s object
// branch and `redactHeaders`) must mask every credential-named key the canonical text redactor
// (`redactCredentialText`'s `"key": "…"` rule) masks: camelCase, plural and `access_key`-shaped names included.
// Driven through `finding-redaction.ts` directly (the clipboard helper's TSX
// module is not importable under plain `node --test`) for an opaque, non-prefixed token.
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  isSensitiveHeader,
  REDACTED,
  redactSecretText,
} from '../src/components/run/views/finding-redaction.ts'

const OPAQUE = 'a1b2c3d4e5f6a7b8c9d0'
const KEYS = [
  'refreshToken',
  'accessToken',
  'idToken',
  'clientSecret',
  'authToken',
  'userPassword',
  'access_key',
  'credentials',
]

/** Mirror of `redactForClipboard`'s object branch for one scalar-string entry. */
const clipboardValue = (k: string, v: string): string =>
  isSensitiveHeader(k) ? REDACTED : redactSecretText(v)

describe('finding-redaction object-key parity with the canonical text redactor', () => {
  for (const k of KEYS) {
    it(`canonical text path masks "${k}"`, () => {
      const text = redactSecretText(JSON.stringify({ [k]: OPAQUE }))
      assert.ok(!text.includes(OPAQUE), `canonical redactor leaked ${k}: ${text}`)
    })
    it(`object-walk (clipboard) path masks "${k}"`, () => {
      assert.equal(
        clipboardValue(k, OPAQUE),
        REDACTED,
        `isSensitiveHeader('${k}') is false; value copied raw`,
      )
    })
  }
  it('clean twin: non-credential keys stay verbatim', () => {
    for (const k of ['status', 'tokenizerVersion', 'userId'])
      assert.equal(clipboardValue(k, OPAQUE), OPAQUE)
  })
})
