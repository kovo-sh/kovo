// A finished `kovo setup` whose Kovo server keeps models for real: the setup harness, and behind its requests the real store and the real
// save, test call and refusal record of the server, over the real way out to a stand-in for the providers on this machine. Every key is
// made up, and at the end of the test none of them is in what the CLI said.
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { TestContext } from 'node:test'
import './openrouter-stand-in-preload.mjs'
import { listModelProviders } from '../../src/server/runtime/llm/model-providers.ts'
import {
  checkModelConnection,
  listModelProfiles,
  privateModelProfiles,
  recordProfileFailure,
  saveModelProfile,
  setModelProfileEnabled,
} from '../../src/server/runtime/llm/model-settings.ts'
import { testProvider } from '../../src/server/runtime/llm/provider.ts'
import { Store } from '../../src/server/store.ts'
import { harness, waitingSignIn } from './cli-setup-harness.ts'
import { startNamedProviderStandIn, type StandInRefusal } from './named-provider-stand-in.ts'
import { withEnv } from './with-env.ts'
import { isErr } from '../../src/server/core/fx/result.ts'

const authModule = '../../packages/cli/src/openrouter-auth.mjs'
const { prepareOpenRouter } = await import(authModule)
const wireModule = '../../packages/cli/src/wire.mjs'
const { decodePayload, encodePayload, SERVER_FNS, serverFnId } = await import(wireModule)

export const KEY = 'made-up-model-key-0123456789-same'
export const OTHER = 'made-up-model-key-0123456789-next'
const NAMES = new Map(Object.keys(SERVER_FNS).map(name => [serverFnId(name), name]))

/** What a provider answers to a call of a model, in place of serving it. */
export const refusal = (status: number, error: string): StandInRefusal => ({
  status,
  body: { detail: { error } },
  on: 'calls',
})
export const NO_SCOPE = refusal(403, 'no scope')

/** Setup is finished with one DeepInfra key. */
export async function finishedWithRealModels(t: TestContext) {
  const refusals: Record<string, StandInRefusal> = {}
  const standIn = await startNamedProviderStandIn(refusals)
  const env = withEnv({
    KOVO_OFFLINE: undefined,
    KOVO_TEST_NAMED_PROVIDERS_PORT: String(standIn.port),
  })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-real-models-'))
  const storage = new Store(dir, { autoRecover: false })
  const said: string[] = []
  t.after(async () => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
    env[Symbol.dispose]()
    await standIn.close()
    for (const text of said) for (const key of [KEY, OTHER]) assert.ok(!text.includes(key), text)
  })
  const h = harness(t)
  Object.assign(h.setup, {
    browserSignIn: waitingSignIn,
    prepareOpenRouter: undefined,
    saveOpenRouter: undefined,
    listSavedModels: undefined,
    listSavedKeys: undefined,
  })
  /** The test calls the CLI has asked the server for. */
  const tests: string[] = []
  const answers: Record<string, (data: any) => unknown> = {
    listModels: () => listModelProfiles(storage),
    listProviders: () => listModelProviders(storage),
    saveModel: data => saveModelProfile(data, storage),
    testModel: data => {
      tests.push(data.id)
      return checkModelConnection(data, storage)
    },
    toggleModelProfile: ({ profileId, enabled }) =>
      setModelProfileEnabled(profileId, enabled, storage),
  }
  const request = async (url: string, { body }: { body?: string }) => {
    const { pathname, searchParams } = new URL(url)
    const name = NAMES.get(pathname.replace('/_serverFn/', ''))
    // The CLI's own look at a key, before the server gets it.
    if (name === undefined) return { status: 200, headers: {}, text: '{"data":[]}' }
    const { data } = decodePayload(JSON.parse(body ?? searchParams.get('payload')!)) as {
      data: unknown
    }
    let answer: object
    try {
      answer = { result: JSON.parse(JSON.stringify(await answers[name]!(data))) }
    } catch (error) {
      answer = { error: { message: (error as Error).message } }
    }
    return { status: 200, headers: {}, text: JSON.stringify(encodePayload(answer).t) }
  }
  const run = async (args: string[], setup = {}) => {
    const out = (await h.cli([...args, '--json'], { request, setup })) as any
    said.push(out.stdout, out.stderr)
    return out
  }
  const pipe = (key: string, ...args: string[]) =>
    run(['setup', '--key-stdin', ...args], {
      prepareOpenRouter: (ctx: object, options: object) =>
        prepareOpenRouter(ctx, { ...options, readStdin: async () => key }),
    })
  const healthOf = (profileId: string) => {
    const { providerId } = listModelProfiles(storage).find(({ id }) => id === profileId)!
    return listModelProviders(storage).find(({ id }) => id === providerId)!.keyHealth.state
  }
  /** One call of a scan with the key of this model is refused with `how`, and every later one, until `works`. */
  const refuse = async (profileId: string, how: StandInRefusal) => {
    const profile = privateModelProfiles(storage).find(({ id }) => id === profileId)!
    refusals[profile.key] = how
    const refused = await testProvider(profile)
    assert.ok(isErr(refused), 'the stand-in refuses the key')
    assert.ok(refused.error.kind === 'provider_failed', refused.error.kind)
    recordProfileFailure(profileId, refused.error.failure, true, storage)
    assert.equal(healthOf(profileId), 'rejected')
  }
  const works = (key: string) => void delete refusals[key]

  const done = await pipe(KEY, '--app-current', '--model-provider', 'deepinfra')
  assert.equal(done.data.complete, true, done.stdout)
  const { id } = listModelProfiles(storage)[0]!
  /** How often a provider was asked to run a model. */
  const calls = () => standIn.calls.filter(({ route }) => route.startsWith('POST')).length
  return { h, id, storage, run, pipe, refuse, works, refusals, tests, calls, healthOf }
}
