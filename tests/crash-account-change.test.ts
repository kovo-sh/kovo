/**
 * Kovo is killed while it creates, edits or deletes one test account. These change files and rows one after the other, so after every
 * stop and the next start each file in `credentials/` has to belong to an account that is there: no row names any other file, and
 * nobody would ever remove it.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { cpSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { after, before, describe, test } from 'node:test'
import { createPersona, updatePersona } from '../src/domain.ts'
import {
  createProjectPersona,
  deleteProjectPersona,
  resolveRunPersonas,
  updateProjectPersona,
} from '../src/server/boundary/custody/vault.ts'
import { PERSONA_SIDECARS } from '../src/server/core/ports/persona-sidecars.ts'
import { Store } from '../src/server/store.ts'
import { KillSwitch } from './helpers/kill-switch.ts'
import { storeScratchDir } from './helpers/store-scratch-root.ts'
import { openPrimedStore } from './helpers/store-template.ts'

const APP = 'https://app-a.example.test'
const OLD_SECRET = 'token-a-11111111'
const NEW_SECRET = 'token-a-22222222'

let scratch = ''
let projectId = ''
let personaId = ''
const seed = () => join(scratch, 'seed')
const account = () => ({
  ...{ requestId: randomUUID(), projectId, roleLabel: 'member' },
  ...{ originAllowlist: [APP], authKind: 'bearer' as const },
})
const create = (store: Store, handle: string) =>
  createProjectPersona(
    store,
    createPersona.parse({
      ...account(),
      ...{ handle, secret: OLD_SECRET, canaryMarkers: ['planted-a'] },
      ...{ lifecycle: 'round_owned_disposable', principalIdentifier: 'user-1' },
    }),
    { 'X-Pin': '1234' },
    { 'X-Tenant': 'default' },
    [{ plaintext: 'planted-a', table: 'notes', pk: '1' }],
  )
const edit = (store: Store, secret?: string) =>
  updateProjectPersona(store, updatePersona.parse({ ...account(), personaId, secret }))
const remove = (store: Store) =>
  deleteProjectPersona(store, { requestId: randomUUID(), projectId, personaId })

const CHANGES = {
  'creates an account': (store: Store) => create(store, 'user-b'),
  'gives an account a new secret': (store: Store) => edit(store, NEW_SECRET),
  'edits an account': (store: Store) => edit(store),
  'deletes an account': remove,
} as const

before(() => {
  scratch = storeScratchDir('kovo-crash-account-')
  const store = openPrimedStore(seed(), { autoRecover: false })
  projectId = store.createProject({ requestId: randomUUID(), name: 'App A', seeds: [APP] }).id
  personaId = create(store, 'user-a').id
  const { id } = store.client.prepare('SELECT credential_id AS id FROM personas').get() as {
    id: string
  }
  for (const { suffix } of [PERSONA_SIDECARS.session_legacy, PERSONA_SIDECARS.session_v3])
    writeFileSync(join(seed(), 'credentials', id + suffix), 'x', { mode: 0o600 })
  store.close()
})
after(() => rmSync(scratch, { recursive: true, force: true }))

/** Files in `credentials/` that belong to no account. */
function strays(store: Store): string[] {
  const rows = store.client.prepare('SELECT credential_id AS id FROM personas').all()
  const ids = rows.map(({ id }) => String(id))
  return readdirSync(join(store.directory, 'credentials')).filter(
    file => !ids.some(id => file === id || file.startsWith(`${id}.`)),
  )
}

describe('Kovo is killed while it', () => {
  for (const [what, change] of Object.entries(CHANGES))
    test(what, async t => {
      t.mock.method(console, 'warn', () => {})
      const kill = new KillSwitch(t)
      const left: string[] = []
      for (let at = 0; ; at++) {
        const dir = join(scratch, `${what.replaceAll(' ', '-')}-${at}`)
        cpSync(seed(), dir, { recursive: true })
        const store = new Store(dir, { autoRecover: false })
        const { wasKilled, after } = await kill.run(dir, at, () => change(store))
        store.close()

        const next = new Store(dir)
        const found = strays(next)
        if (found.length > 0) left.push(`after ${after}: ${found.join(', ')}`)
        if (what !== 'deletes an account') {
          const [kept] = resolveRunPersonas(next, projectId, [personaId]).values()
          assert.ok(kept, `the account still signs in after ${after}`)
          assert.ok([OLD_SECRET, NEW_SECRET].includes(kept.secret))
          assert.deepEqual({ ...kept.extraHeaders }, { 'X-Pin': '1234' })
        }
        // An account that is edited while Kovo is killed may hold a half-written file: it goes with the account.
        if (next.boundaryRows.findProjectPersona(projectId, personaId)) remove(next)
        const later = strays(next).filter(file => !found.includes(file))
        if (later.length > 0) left.push(`after ${after}, and a delete: ${later.join(', ')}`)
        next.close()
        rmSync(dir, { recursive: true, force: true })
        if (!wasKilled) {
          assert.ok(at > 0, 'some step can be stopped')
          t.diagnostic(`${at} stops`)
          break
        }
      }
      assert.equal(left.length, 0, `${left.length} stops leave a file:\n${left.join('\n')}`)
    })
})
