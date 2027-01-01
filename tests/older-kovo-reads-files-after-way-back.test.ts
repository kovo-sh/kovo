/**
 * After the way back from an update, the version before reads every file that this one left beside the database. The readers are those of
 * the published versions, as their code is in git, and a file has every field that its schema has now: who adds one that an older version
 * refuses, and that the way back (`storage/files-for-older-kovo.ts`) keeps, sees this fail.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { inspect } from 'node:util'
import { personaPlantedRow } from '../src/domain.ts'
import { personaCustodyRecordOf } from '../src/server/boundary/custody/persona-lifecycle-sidecar.ts'
import {
  captureDocumentOf,
  parseStoredSessionFile,
  sessionOfSnapshot,
  STORED_FILE,
  type StoredSessionFile,
} from '../src/server/boundary/custody/session-snapshot-codec.ts'
import * as vault from '../src/server/boundary/custody/vault.ts'
import { kovoCredentialsDir } from '../src/server/core/config/kovo-paths.ts'
import { writeFileDurable } from '../src/server/core/fs/durable-file.ts'
import { type PersonaSidecar, PERSONA_SIDECARS } from '../src/server/core/ports/persona-sidecars.ts'
import { filesForOlder, goBack, lookAtStore } from '../src/server/storage/store-before-migration.ts'
import { Store } from '../src/server/store.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { rotateModelProviderKey } from '../src/server/runtime/llm/model-providers.ts'
import { type PublishedKovo, publishedVersions } from './helpers/published-kovo.ts'
import { samplesOf } from './helpers/zod-samples.ts'

const ORIGIN = 'https://app-a.test'
const CUSTODY = 'src/server/boundary/custody'
const PASSWORD = 'login-pass-51c9-0123'
const published = publishedVersions()

let secrets = 0
const secret = (): string => `needle-${String((secrets += 1)).padStart(4, '0')}-Zk4vQ9sLw2Xn7Rb1`

/** Session files with every field that this version knows. What has a rule beyond its schema gets its address. */
function fullFiles(): StoredSessionFile[] {
  return samplesOf(STORED_FILE, secret).map(raw => {
    const { session, capture } = raw as any
    for (const attachment of session.attachments) attachment.origin = ORIGIN
    capture.targetOrigin = ORIGIN
    capture.livenessCalibration.url = `${ORIGIN}/me`
    return parseStoredSessionFile(raw)
  })
}

function dataFolder(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-files-back-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  mkdirSync(kovoCredentialsDir(dir), { mode: 0o700 })
  return dir
}

const contents = (dir: string) =>
  Object.fromEntries(
    readdirSync(kovoCredentialsDir(dir)).map(name => {
      const path = join(kovoCredentialsDir(dir), name)
      return [name, [readFileSync(path, 'utf8'), statSync(path).mtimeMs, statSync(path).mode]]
    }),
  )

type Json = Record<string, unknown>
const isObject = (value: unknown): value is Json => typeof value === 'object' && value !== null

/** `left` once for each field that it has no more of `whole`, each time with that one field in it again. */
function* eachPutBack(whole: Json, left: Json): Generator<Json> {
  for (const [name, value] of Object.entries(whole)) {
    const now = left[name]
    if (!Object.hasOwn(left, name)) yield { ...left, [name]: value }
    else if (!isObject(value) || !isObject(now)) assert.deepEqual(now, value, name)
    else
      for (const inner of eachPutBack(value, now))
        yield Array.isArray(left)
          ? (left.with(Number(name), inner) as unknown as Json)
          : { ...left, [name]: inner }
  }
}

test('a session file and a captured account with every field of this version are read by each published version after the way back', async t => {
  const dir = dataFolder(t)
  const files = fullFiles()
  assert.ok(files.length > 3, 'one for each kind of session')
  for (const [i, file] of files.entries()) {
    const path = join(kovoCredentialsDir(dir), `persona-${i}`)
    writeFileDurable(path, JSON.stringify(captureDocumentOf(file.capture!)))
    writeFileDurable(`${path}.v3.session`, JSON.stringify(file))
  }
  const before = contents(dir)
  assert.deepEqual(filesForOlder(dir), { kind: 'readable' })
  const after = contents(dir)
  const names = Object.keys(before)
  const json = (of: typeof before, name: string): Json => JSON.parse(String(of[name]![0]))

  const here = { name: 'this one', load: (path: string) => import(`../${path}`) }
  for (const { name: version, load } of [...published, here]) {
    const { parseStoredSessionFile: session, decodeCapture } = await load(
      `${CUSTODY}/session-snapshot-codec.ts`,
    )
    const readerOf = (name: string) => (name.endsWith('.v3.session') ? session : decodeCapture)
    for (const name of names)
      assert.doesNotThrow(() => readerOf(name)(json(after, name)), `${version}: ${name}`)
    if (version !== published[0]!.name) continue
    // The first one knows every field that is still there, and none that was left out.
    let leftOut = 0
    for (const name of names)
      for (const more of eachPutBack(json(before, name), json(after, name))) {
        assert.throws(() => readerOf(name)(more), /corrupted|Invalid browser session custody/)
        leftOut += 1
      }
    assert.ok(leftOut >= names.length, 'else this tests nothing')
  }
  for (const name of names) {
    const [[, time, mode], [, timeNow, modeNow]] = [before[name]!, after[name]!]
    // Which of a credential and its session files was written last decides; the clock of a file goes to the microsecond.
    assert.ok(Math.abs(Number(timeNow) - Number(time)) < 0.001, `${name} keeps its time`)
    assert.equal(modeNow, mode)
  }
  filesForOlder(dir)
  assert.deepEqual(contents(dir), after, 'once more does nothing')
})

/** An account as the published version adds it, and its session with every field, as this one saves it. */
const LOGIN = {
  ...{ handle: 'ada', roleLabel: 'Member', originAllowlist: [ORIGIN], canaryMarkers: [] },
  ...{ authKind: 'login', secret: PASSWORD },
  loginConfig: { adapter: 'json', email: 'ada@app-a.test', loginUrl: `${ORIGIN}/login` },
} as const
const CAPTURED = {
  ...{ handle: 'bo', roleLabel: 'Member', originAllowlist: [ORIGIN] },
  storageState: { cookies: [], origins: [{ origin: ORIGIN, localStorage: [] }] },
}

for (const version of published)
  test(`${version.name}: accounts that were signed in again since the update work after the way back, and each secret stays hidden`, async t => {
    const dir = dataFolder(t)
    const old = {
      ...(await version.load('src/server/store.ts')),
      ...(await version.load(`${CUSTODY}/vault.ts`)),
    }
    const first = new old.Store(dir)
    const named = { requestId: randomUUID(), name: 'App A', seeds: [ORIGIN] }
    const { id: projectId } = first.createProject({ ...named, environment: 'local-lab' })
    const on = () => ({ requestId: randomUUID(), projectId })
    const ids = [
      old.createProjectPersona(first, { ...on(), ...LOGIN }).id,
      old.createBrowserSessionPersona(first, { ...on(), ...CAPTURED }).id,
    ]
    first.close()

    // The update. Its first session is replaced by the next one, so some secrets are only among the retired ones.
    const store = new Store(dir)
    const accounts = () => vault.resolveRunPersonas(store, projectId, ids)
    const [ada, bo] = ['ada', 'bo'].map(handle => accounts().get(handle)!)
    const sessions = fullFiles()
    for (const { session, capture } of sessions) {
      const minted = sessionOfSnapshot(session!)
      vault.commitPersonaSessionSnapshot(ada!.sessionPath!, minted)
      vault.commitCapturedSession(bo!.secretPath!, { capture: capture!, session: minted })
    }
    const needles = (
      secretsOf: typeof vault.personaSecrets,
      personas: ReturnType<typeof accounts>,
    ) => [...new Set(secretsOf(personas).map(({ value }) => value))].toSorted()
    const before = needles(vault.personaSecrets, accounts())
    assert.ok(before.length > sessions.length && before.includes(PASSWORD))
    store.close()
    const look = lookAtStore(dir)
    assert.equal(look.kind === 'database' && look.files, 'newer')

    // A published version can have the form of the database that this one has.
    if (goBack(dir).kind === 'nothing_to_put_back') filesForOlder(dir)
    const back = new old.Store(dir)
    t.after(() => back.close())
    const personas = old.resolveRunPersonas(back, projectId, ids)
    assert.deepEqual(needles(old.personaSecrets, personas), before)
    assert.equal(personas.get('ada').secret, PASSWORD, 'it signs in again by itself')
    const last = sessionOfSnapshot(sessions.at(-1)!.session!).value
    for (const handle of ['ada', 'bo']) assert.equal(personas.get(handle).session.value, last)
  })

const MODEL = {
  name: 'OpenRouter',
  endpoint: 'https://openrouter.ai/api/v1',
  protocol: 'responses',
  model: 'deepseek/deepseek-v4.1-flash-1017',
  enabled: true,
} as const
const setupState: any = await import('../packages/cli/src/setup-state.mjs' as string)

/** When the key was saved: by the published version, by this one, or by the one and then replaced by the other. */
for (const version of [published[0]!, published.at(-1)!])
  for (const given of ['before', 'since', 'before and since'] as const)
    test(`${version.name}: a model key given ${given} the update: the setup of that version saves a new one when its server has none`, async t => {
      const dir = dataFolder(t)
      const old = {
        ...(await version.load('src/server/store.ts')),
        ...(await version.load('src/server/runtime/llm/model-settings.ts')),
      }
      const skip = { skipConnectionCheck: true }
      const first = new old.Store(dir)
      if (given !== 'since') await old.saveModelProfile({ ...MODEL, key: secret() }, first, skip)
      first.close()
      const store = new Store(dir)
      if (given === 'since') await saveModelProfile({ ...MODEL, key: secret() }, store, skip)
      const [provider] = store.modelProviderRows.list()
      const replacing = { requestId: randomUUID(), providerId: provider!.id, key: secret() }
      if (given === 'before and since') rotateModelProviderKey(replacing, store)
      store.close()

      const isGone = given !== 'before'
      const kind = isGone ? 'missing' : 'there'
      const look = lookAtStore(dir)
      assert.ok(look.kind === 'database')
      const [copy, here] = [look.copy?.modelKey, look.modelKey]
      assert.deepEqual([copy, here], [look.copy ? kind : undefined, 'there'])
      const went = goBack(dir)
      // With no newer form there is no older database, and the key that this version has is there.
      if (went.kind === 'nothing_to_put_back') return
      const now = lookAtStore(dir)
      assert.ok(now.kind === 'database')
      assert.deepEqual([now.modelKey, now.newer?.file], [kind, went.kept])
      assert.equal(now.newer?.modelKey, 'there', 'the newer one still tells of its key')
      const back = new old.Store(dir)
      t.after(() => back.close())
      assert.equal(old.inspectModelProfileLoad(back).profiles.length, isGone ? 0 : 1)

      // Setup had finished, and a sign-in for another key failed since.
      const { harness } = await version.load('tests/helpers/cli-setup-harness.ts')
      const h = harness(t)
      const at = '2026-12-31T00:00:00.000Z'
      const steps = Object.keys(setupState.initialSetupState(0).steps)
      const notes = {
        ...{ ...setupState.initialSetupState(0), app: { kind: 'repo', path: h.repo } },
        steps: Object.fromEntries(steps.map(step => [step, { status: 'done', at, details: {} }])),
        signInFailure: { stage: 'key_check', reason: 'refused', at, provider: 'deepinfra' },
      }
      setupState.saveSetupState(h.home, notes)
      assert.equal(setupState.leaveNotesToEarlier(h.home, isGone), isGone)
      h.calls.length = 0
      const { envelope } = await h.cli(['setup', '--json', '--key-stdin'])
      assert.equal(envelope.status, 'ok', JSON.stringify(envelope))
      // A later version saves a key whenever it is given one.
      if (isGone) assert.ok(h.calls.includes('model_key_direct'), h.calls.join(' '))
      else if (version === published[0]) assert.ok(!h.calls.includes('model_key_direct'))
    })

interface OtherFile {
  readonly module: string
  readonly write: string
  readonly read: string
  /** What goes to the writer after the path of the credential, and to the reader. */
  readonly with: readonly unknown[]
  readonly reads?: readonly unknown[]
}
const PLANTED = samplesOf(personaPlantedRow, secret) as { plaintext: string }[]
/** Every other file beside a credential, and the one with the pins of the model keys. Only this server's own writers make them. */
const OTHERS = {
  headers: {
    ...{ module: `${CUSTODY}/persona-extra-headers.ts`, with: [{ 'X-Extra': 'extra' }] },
    ...{ write: 'writePersonaExtraHeadersFile', read: 'readPersonaExtraHeadersFile' },
  },
  routing: {
    ...{ module: `${CUSTODY}/persona-routing-headers.ts`, with: [{ 'X-Tenant': 'tenant-a' }] },
    ...{ write: 'writePersonaRoutingHeadersFile', read: 'readPersonaRoutingHeadersFile' },
    reads: [{ authKind: 'bearer' }],
  },
  planted_rows: {
    ...{ module: `${CUSTODY}/persona-planted-rows.ts`, with: [PLANTED] },
    ...{ write: 'writePersonaPlantedRowsFile', read: 'readPersonaPlantedRowsFile' },
    reads: [PLANTED.map(({ plaintext }) => plaintext)],
  },
  lifecycle: {
    module: `${CUSTODY}/persona-lifecycle-sidecar.ts`,
    with: [personaCustodyRecordOf('round_owned_disposable')],
    ...{ write: 'writePersonaLifecycleFile', read: 'readPersonaLifecycleFile' },
  },
  principal: {
    ...{ module: `${CUSTODY}/persona-principal-sidecar.ts`, with: ['ada-1'] },
    ...{ write: 'writePersonaPrincipalFile', read: 'readPersonaPrincipalFile' },
  },
  retired: {
    ...{ module: `${CUSTODY}/vault-retired-needles.ts`, with: [[secret(), secret()]] },
    ...{ write: 'writeRetiredPersonaNeedles', read: 'readRetiredPersonaNeedles' },
  },
} satisfies Record<Exclude<PersonaSidecar, 'session_v3' | 'session_legacy'>, OtherFile>

test('each published version reads every other file beside a credential, and the pins of the model keys, as this one wrote it', async t => {
  const dir = dataFolder(t)
  const credentials = kovoCredentialsDir(dir)
  const path = join(credentials, 'persona-0')
  const here = (module: string): Promise<any> => import(`../${module}`)
  const PINS = 'src/server/runtime/llm/model-settings-credentials.ts'
  ;(await here(PINS)).writeCredentialPin(dir, 'model-0', `${ORIGIN}/v1`, 'responses')
  for (const file of Object.values<OtherFile>(OTHERS))
    (await here(file.module))[file.write](path, ...file.with)
  const written = contents(dir)
  for (const name of Object.keys(OTHERS) as (keyof typeof OTHERS)[])
    assert.ok(`persona-0${PERSONA_SIDECARS[name].suffix}` in written, `${name} is written`)
  filesForOlder(dir)
  assert.deepEqual(contents(dir), written, 'the way back leaves them alone')

  for (const { name, load } of published) {
    for (const [file, { module, read, reads = [] }] of Object.entries<OtherFile>(OTHERS)) {
      const now = (await here(module))[read](path, ...reads)
      assert.deepEqual((await load(module))[read](path, ...reads), now, `${name}: ${file}`)
    }
    for (const read of ['readPinLedgerFromDir', 'readCredentialPinFromDir']) {
      const pins = (await load(PINS))[read](credentials, 'model-0')
      assert.match(inspect(pins), /[0-9a-f]{64}/, `${name}: ${read}`)
    }
  }
})
