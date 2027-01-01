/**
 * Persona sidecars: a declared header sidecar that cannot be read stops the persona (it never runs without its
 * headers), a rotation keeps or drops each file as `PERSONA_SIDECARS` says, and every deletion path leaves nothing.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { chmodSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, join } from 'node:path'
import { test, type TestContext } from 'node:test'

import { createPersona, updatePersona } from '../src/domain.ts'
import {
  PersonaHeaderSidecarError,
  readPersonaExtraHeadersFile,
  writePersonaExtraHeadersFile,
} from '../src/server/boundary/custody/persona-extra-headers.ts'
import { readPersonaRoutingHeadersFile } from '../src/server/boundary/custody/persona-routing-headers.ts'
import {
  createProjectPersona,
  deleteProjectPersona,
  resolveRunPersonas,
  updateProjectPersona,
} from '../src/server/boundary/custody/vault.ts'
import { PERSONA_SIDECARS } from '../src/server/core/ports/persona-sidecars.ts'
import { deletePersonaCredentialFiles } from '../src/server/core/ports/storage-upward.ts'
import { Store } from '../src/server/store.ts'

const ORIGIN = 'https://app.sidecars.example'
const SUFFIXES = Object.values(PERSONA_SIDECARS).map(spec => spec.suffix)

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-sidecars-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

const READERS = [
  ['.headers', (path: string) => readPersonaExtraHeadersFile(path)],
  ['.routing', (path: string) => readPersonaRoutingHeadersFile(path, { authKind: 'bearer' })],
] as const

for (const [suffix, read] of READERS) {
  test(`a declared ${suffix} sidecar is read whole or refused; only a missing file is undeclared`, t => {
    const credential = join(tempDir(t), 'persona-a')
    const path = credential + suffix
    assert.deepEqual(read(credential), { kind: 'undeclared' })

    for (const body of [
      '',
      '{"v":1,"headers":{"X-Workspace":"canary-va',
      'null',
      '{"v":1}',
      '{"v":1,"headers":{}}',
      '{"v":1,"headers":["canary-value"]}',
      '{"v":1,"headers":{"X-Workspace":7}}',
      '{"v":2,"headers":{"X-Workspace":"canary-value"}}',
      '{"headers":{"X-Workspace":"canary-value"}}',
      '{"v":1,"headers":{"X-Workspace":"canary-value"},"extra":1}',
    ]) {
      writeFileSync(path, body, { mode: 0o600 })
      assert.throws(
        () => read(credential),
        (err: unknown) =>
          err instanceof PersonaHeaderSidecarError && !err.message.includes('canary'),
        body,
      )
    }

    writeFileSync(path, '{"v":1,"headers":{"X-Workspace":"w","__proto__":"p"}}')
    const declared = read(credential)
    assert.ok(declared.kind === 'declared')
    assert.deepEqual(Object.entries(declared.headers), [
      ['X-Workspace', 'w'],
      ['__proto__', 'p'],
    ])

    chmodSync(path, 0o644)
    assert.throws(() => read(credential), /owner-only permissions/)
    rmSync(path)
    mkdirSync(path, { mode: 0o700 })
    assert.throws(() => read(credential), /not a regular file/)
  })
}

function setup(t: TestContext) {
  const dir = tempDir(t)
  const storage = new Store(dir)
  t.after(() => storage.close())
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'Sidecars',
    seeds: [ORIGIN],
    environment: 'public',
  })
  const input = {
    projectId,
    roleLabel: 'Member',
    originAllowlist: [ORIGIN],
    authKind: 'bearer' as const,
  }
  const create = (handle = 'member') =>
    createProjectPersona(
      storage,
      createPersona.parse({
        ...input,
        requestId: randomUUID(),
        handle,
        secret: 'fixture-first-bearer-value',
        principalIdentifier: 'user-1',
        lifecycle: 'round_owned_disposable',
        canaryMarkers: ['fixture-planted-marker'],
      }),
      { 'X-Partner-Pin': '1234' },
      { 'Platform-TenantId': 'default' },
      [{ plaintext: 'fixture-planted-marker', table: 'notes', pk: '1' }],
    ).id
  const rotate = (personaId: string) =>
    updateProjectPersona(
      storage,
      updatePersona.parse({
        ...input,
        requestId: randomUUID(),
        personaId,
        secret: 'fixture-second-bearer-value',
      }),
    )
  const persona = (id: string) => {
    const [resolved] = resolveRunPersonas(storage, projectId, [id]).values()
    assert.ok(resolved?.secretPath)
    return { ...resolved, path: resolved.secretPath }
  }
  const files = () => readdirSync(join(dir, 'credentials')).sort()
  return { dir, storage, projectId, create, rotate, persona, files }
}

const beside = (path: string, suffixes: readonly string[]) =>
  ['', ...suffixes].map(suffix => basename(path) + suffix).sort()

test('a rotation keeps headers, routing, planted rows and lifecycle, and drops the declared principal', t => {
  const { create, rotate, persona, files } = setup(t)
  const id = create()
  const before = persona(id)
  assert.deepEqual(
    files(),
    beside(before.path, ['.headers', '.routing', '.planted-rows', '.lifecycle', '.principal']),
  )
  rotate(id)
  const after = persona(id)
  assert.notEqual(after.path, before.path)
  assert.deepEqual(
    files(),
    beside(after.path, ['.headers', '.routing', '.planted-rows', '.lifecycle']),
  )
  assert.deepEqual(after.extraHeaders, before.extraHeaders)
  assert.deepEqual(after.routingHeaders, before.routingHeaders)
  assert.deepEqual(after.plantedRows, before.plantedRows)
  assert.equal(after.lifecycle, 'round_owned_disposable')
})

test('a rotation that cannot keep a sidecar fails and leaves the old persona whole', t => {
  const { create, rotate, persona, files } = setup(t)
  const id = create()
  const { path } = persona(id)
  // A directory in the sidecar's place: the copy fails with an error that is not ENOENT, for any uid.
  rmSync(`${path}.planted-rows`)
  mkdirSync(`${path}.planted-rows`)
  const before = files()
  assert.throws(() => rotate(id))
  assert.deepEqual(files(), before)
  rmSync(`${path}.planted-rows`, { recursive: true })
  const kept = persona(id)
  assert.equal(kept.path, path)
  assert.equal(kept.secret, 'fixture-first-bearer-value')
  assert.deepEqual({ ...kept.extraHeaders }, { 'X-Partner-Pin': '1234' })
})

test('deleting a persona, or failing to create one, leaves no file behind', t => {
  const { create, storage, projectId, persona, files } = setup(t)
  const id = create()
  const before = files()
  assert.throws(() => create(), 'the handle is taken')
  assert.deepEqual(files(), before)
  const { path } = persona(id)
  for (const suffix of SUFFIXES) writeFileSync(path + suffix, 'x', { mode: 0o600 })
  deleteProjectPersona(storage, { requestId: randomUUID(), projectId, personaId: id })
  assert.deepEqual(files(), [])
})

test('project cleanup removes every sidecar, and reports a file it could not remove', t => {
  const dir = tempDir(t)
  const credentials = join(dir, 'credentials')
  mkdirSync(credentials)
  for (const suffix of ['', ...SUFFIXES]) writeFileSync(join(credentials, `a${suffix}`), 'x')
  mkdirSync(join(credentials, 'b.headers'))
  writeFileSync(join(credentials, 'b.routing'), 'x')
  const warn = t.mock.method(console, 'warn', () => {})
  assert.deepEqual(deletePersonaCredentialFiles(dir, ['b', 'a']), [join(credentials, 'b.headers')])
  assert.deepEqual(readdirSync(credentials), ['b.headers'])
  assert.equal(warn.mock.callCount(), 1)
  assert.match(String(warn.mock.calls[0]?.arguments[0]), /left_on_disk.*b\.headers/)
})
