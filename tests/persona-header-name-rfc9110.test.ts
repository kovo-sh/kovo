import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  createBrowserSessionPersonaSchema,
  updateBrowserSessionPersonaSchema,
} from '../src/actions-auth-capture.ts'
import {
  createPersona,
  HTTP_HEADER_NAME_PATTERN,
  personaLoginConfigSchema,
  updatePersona,
} from '../src/domain/persona.ts'

const persona = {
  requestId: '00000000-0000-4000-8000-000000000001',
  projectId: '00000000-0000-4000-8000-000000000002',
  personaId: '00000000-0000-4000-8000-000000000003',
  handle: 'test_user',
  roleLabel: 'Test user',
  originAllowlist: ['https://example.test'],
  authKind: 'header',
  secret: 'fixture-value',
  storageState: { cookies: [], origins: [] },
}

const validNames = [
  'api_access_token',
  'X-Api-Key',
  'x_custom.header~1',
  'Authorization',
  "!#$%&'*+-.^_`|~",
  'x',
  'x'.repeat(64),
]
const invalidNames = [
  'bad header',
  'bad:name',
  'bad\r\nInjected',
  'bad\0name',
  'bad\\name',
  ' x',
  'x\t',
  'x\r',
  'x\n',
  '',
  'x'.repeat(65),
  'café',
]

const browserPattern = new RegExp(`^(?:${HTTP_HEADER_NAME_PATTERN})$`, 'v')
const unicodePattern = new RegExp(`^(?:${HTTP_HEADER_NAME_PATTERN})$`, 'u')
const validators = {
  'persona create': (headerName: string) =>
    createPersona.safeParse({ ...persona, headerName }).success,
  'persona update': (headerName: string) =>
    updatePersona.safeParse({ ...persona, headerName }).success,
  'login config headers': (headerName: string) =>
    personaLoginConfigSchema.safeParse({
      adapter: 'imported',
      headers: { [headerName]: 'fixture-value' },
    }).success,
  'browser session create': (headerName: string) =>
    createBrowserSessionPersonaSchema.safeParse({
      ...persona,
      observedHeaders: { [headerName]: 'fixture-value' },
    }).success,
  'browser session update': (headerName: string) =>
    updateBrowserSessionPersonaSchema.safeParse({
      ...persona,
      observedHeaders: { [headerName]: 'fixture-value' },
    }).success,
  'HTML pattern (v flag)': (headerName: string) => browserPattern.test(headerName),
  'Unicode pattern (u flag)': (headerName: string) => unicodePattern.test(headerName),
}

for (const [label, accepts] of Object.entries(validators)) {
  test(`${label} accepts only RFC 9110 header names of 1 to 64 characters`, () => {
    for (const name of validNames) {
      assert.equal(accepts(name), true, `Expected to accept ${JSON.stringify(name)}`)
    }
    for (const name of invalidNames) {
      assert.equal(accepts(name), false, `Expected to reject ${JSON.stringify(name)}`)
    }
  })
}
