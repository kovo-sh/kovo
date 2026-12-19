import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  createBrowserSessionPersonaSchema,
  updateBrowserSessionPersonaSchema,
} from '../src/actions-auth-capture.ts'

// verifyOrigin / idpOrigins must survive action validation so the browser-session persona save is a
// single atomic request (a stripped field previously forced a second, non-atomic meta request).
const base = {
  requestId: '00000000-0000-4000-8000-000000000001',
  projectId: '00000000-0000-4000-8000-000000000002',
  roleLabel: 'Test user',
  originAllowlist: ['https://app.example.com'],
  storageState: { cookies: [], origins: [] },
}

describe('browser-session persona action schemas carry verification metadata', () => {
  test('create keeps verifyOrigin and idpOrigins', () => {
    const parsed = createBrowserSessionPersonaSchema.parse({
      ...base,
      handle: 'test_user',
      verifyOrigin: 'https://app.example.com',
      idpOrigins: ['https://idp.example.com'],
    })
    assert.equal(parsed.verifyOrigin, 'https://app.example.com')
    assert.deepEqual(parsed.idpOrigins, ['https://idp.example.com'])
  })

  test('update keeps explicit values and null clears', () => {
    const withValues = updateBrowserSessionPersonaSchema.parse({
      ...base,
      personaId: '00000000-0000-4000-8000-000000000003',
      verifyOrigin: 'https://app.example.com',
      idpOrigins: ['https://idp.example.com'],
    })
    assert.equal(withValues.verifyOrigin, 'https://app.example.com')
    assert.deepEqual(withValues.idpOrigins, ['https://idp.example.com'])

    const cleared = updateBrowserSessionPersonaSchema.parse({
      ...base,
      personaId: '00000000-0000-4000-8000-000000000003',
      verifyOrigin: null,
      idpOrigins: null,
    })
    assert.equal(cleared.verifyOrigin, null)
    assert.equal(cleared.idpOrigins, null)
  })

  test('rejects non-origin idpOrigins instead of silently dropping them', () => {
    const result = createBrowserSessionPersonaSchema.safeParse({
      ...base,
      handle: 'test_user',
      idpOrigins: ['not an origin'],
    })
    assert.equal(result.success, false)
  })
})
