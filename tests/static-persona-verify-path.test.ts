/**
 * A cookie, bearer or header persona's `verifyPath` survives both CLI loaders (`--persona <handle>:<file>` and
 * `--persona @<bundle>`) into `personas.verify_path`, so the run's signed-out comparison asks the page the operator named.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'

import { cliPersonaCreateInput, loadPersonaSpecs } from '../scripts/lib/cli-persona-file.ts'
import { createPersona } from '../src/domain.ts'
import { personaVerifyPathOn } from '../src/server/boundary/custody/persona-verify-path.ts'
import { createProjectPersona, resolveRunPersonas } from '../src/server/boundary/custody/vault.ts'
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { Store } from '../src/server/store.ts'

const ORIGIN = requireCanonicalOrigin('https://app-a.example')

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-static-verify-path-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function writeJson(dir: string, name: string, body: unknown): string {
  const path = join(dir, name)
  writeFileSync(path, JSON.stringify(body), { mode: 0o600 })
  return path
}

const STATIC_KINDS = [
  { authKind: 'cookie', secret: 'sid=static-cookie-value' },
  { authKind: 'bearer', secret: 'static-bearer-value' },
  { authKind: 'header', secret: 'static-header-value', headerName: 'X-Api-Key' },
] as const

test('persona files and @bundle entries store verifyPath for every static auth kind', t => {
  const dir = tempDir(t)
  const storage = new Store(join(dir, 'data'))
  t.after(() => storage.close())
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'StaticVerifyPath',
    seeds: [ORIGIN],
    environment: 'public',
  })
  const bundle = writeJson(dir, 'bundle.json', {
    version: 1,
    personas: [
      ...STATIC_KINDS.map(k => ({
        ...k,
        handle: `bundle_${k.authKind}`,
        originAllowlist: [ORIGIN],
        verifyPath: `/account?from=${k.authKind}`,
      })),
      { ...STATIC_KINDS[0], handle: 'bundle_undeclared', originAllowlist: [ORIGIN] },
    ],
  })
  const parsed = [
    ...STATIC_KINDS.flatMap(k => {
      const file = writeJson(dir, `${k.authKind}.json`, {
        ...k,
        verifyPath: ` /account?from=${k.authKind} `,
      })
      return loadPersonaSpecs(`file_${k.authKind}:${file}`, [ORIGIN])
    }),
    ...loadPersonaSpecs(`file_undeclared:${writeJson(dir, 'none.json', STATIC_KINDS[0])}`, [
      ORIGIN,
    ]),
    ...loadPersonaSpecs(`@${bundle}`, [ORIGIN]),
  ]
  const ids = parsed.map(
    p => createProjectPersona(storage, createPersona.parse(cliPersonaCreateInput(p, projectId))).id,
  )
  const resolved = resolveRunPersonas(storage, projectId, ids)
  const stored = parsed.map(p => [p.handle, personaVerifyPathOn(resolved.get(p.handle), ORIGIN)])
  assert.deepEqual(stored, [
    ['file_cookie', '/account?from=cookie'],
    ['file_bearer', '/account?from=bearer'],
    ['file_header', '/account?from=header'],
    ['file_undeclared', null],
    ['bundle_cookie', '/account?from=cookie'],
    ['bundle_bearer', '/account?from=bearer'],
    ['bundle_header', '/account?from=header'],
    ['bundle_undeclared', null],
  ])
})

test('a malformed or misplaced verifyPath fails closed in both loaders', t => {
  const dir = tempDir(t)
  const login = {
    authKind: 'login',
    secret: 'pw',
    loginConfig: { adapter: 'json', email: 'alice@example.test' },
    verifyPath: '/account',
  }
  const cases = [
    ['absolute', { ...STATIC_KINDS[0], verifyPath: 'https://other.example/me' }],
    ['protocol_relative', { ...STATIC_KINDS[1], verifyPath: '//other.example/me' }],
    ['number', { ...STATIC_KINDS[2], verifyPath: 7 }],
    ['login', login],
  ] as const
  for (const [handle, body] of cases) {
    const file = writeJson(dir, `${handle}.json`, body)
    assert.throws(() => loadPersonaSpecs(`${handle}:${file}`, [ORIGIN]), /"verifyPath"/, handle)
    const bundle = writeJson(dir, `${handle}.bundle.json`, [
      { ...body, handle, originAllowlist: [ORIGIN] },
    ])
    assert.throws(() => loadPersonaSpecs(`@${bundle}`, [ORIGIN]), /verifyPath/, handle)
  }
})
