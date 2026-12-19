/**
 * Static persona bundle entries may declare a seeded `email`; `plantPersonaOf` uses it as the planting identity when
 * no `--whoami-path` readback attests one (absent or 401), and the readback still wins when it succeeds.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import { plantPersonaOf } from '../scripts/lib/db-plant-whoami.mts'
import {
  loadPersonaBundleFile,
  PersonaBundleError,
} from '../src/server/runtime/lab/persona-bundle.ts'

const root = mkdtempSync(join(tmpdir(), 'kovo-seeded-email-'))
after(() => rmSync(root, { recursive: true, force: true }))

function bundle(name: string, personas: unknown[]): string {
  const file = join(root, name)
  writeFileSync(file, JSON.stringify({ version: 1, personas }))
  chmodSync(file, 0o600)
  return file
}

const base = (handle: string, authKind: string, extra: Record<string, unknown> = {}) => ({
  handle,
  authKind,
  secret: `s-${handle}`,
  originAllowlist: ['https://lab.example.com'],
  ...extra,
})

describe('seeded persona email', () => {
  const entries = loadPersonaBundleFile(
    bundle('ok.json', [
      base('cookie_a', 'cookie', { email: '  ana@lab.test ' }),
      base('bearer_b', 'bearer', { email: 'ben@lab.test' }),
      base('header_c', 'header', { headerName: 'x-api-key', email: 'cy@lab.test' }),
      base('cookie_d', 'cookie'),
    ]),
  )

  test('static cookie/bearer/header entries accept a trimmed email', () => {
    assert.deepEqual(
      entries.map(e => (e.authKind === 'login' ? null : e.email)),
      ['ana@lab.test', 'ben@lab.test', 'cy@lab.test', null],
    )
  })

  test('blank email rejects the bundle without echoing the secret', () => {
    const file = bundle('bad.json', [base('cookie_x', 'cookie', { email: '   ' })])
    assert.throws(
      () => loadPersonaBundleFile(file),
      (err: unknown) =>
        err instanceof PersonaBundleError &&
        err.code === 'invalid_entry' &&
        !err.message.includes('s-cookie_x'),
    )
  })

  test('whoami readback wins, then declared email, then handle', () => {
    const [a, , , d] = entries
    assert.ok(a && d)
    const attested = {
      handle: a.handle,
      kind: 'attested',
      identity: 'ana',
      credential: { kind: 'none' },
    } as const
    assert.deepEqual(plantPersonaOf(a, attested).identities, ['ana'])
    assert.deepEqual(plantPersonaOf(a, null).identities, ['ana@lab.test'])
    const unauth = { handle: a.handle, kind: 'failed', reason: 'status_401' } as const
    assert.deepEqual(plantPersonaOf(a, unauth).identities, ['ana@lab.test'])
    assert.deepEqual(plantPersonaOf(d, null).identities, ['cookie_d'])
    assert.deepEqual(plantPersonaOf(d, { ...unauth, handle: d.handle }).identities, ['cookie_d'])
  })
})
