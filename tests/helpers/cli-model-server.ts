// The real `kovo setup` on the hermetic harness, and behind its requests the real model functions of the server on a real store: what
// setup saves, and what the server then says of it, is no stand-in's guess. No provider is ever called; every key is made up.
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { TestContext } from 'node:test'
import type { PublicModelProfile } from '../../src/domain.ts'
import {
  listModelProviders,
  recordProviderKeyFailureOn,
} from '../../src/server/runtime/llm/model-providers.ts'
import {
  deleteModelProfile,
  listModelProfiles,
  saveModelProfile,
  setModelProfileEnabled,
} from '../../src/server/runtime/llm/model-settings.ts'
import { readProviderAccountId } from '../../src/server/core/ids/provider-account-id.ts'
import { Store } from '../../src/server/store.ts'
import { harness, waitingSignIn } from './cli-setup-harness.ts'

const load = (name: string): Promise<any> => import(`../../packages/cli/src/${name}.mjs`)
const { prepareOpenRouter } = await load('openrouter-auth')
const { runSignInListener, giveSignInCode, readSignInState } = await load('openrouter-signin')
const { createContext } = await load('util')
const { decodePayload, encodePayload, SERVER_FNS, serverFnId } = await load('wire')

export const FIRST = 'made-up-model-key-0123456789-first'
export const SECOND = 'made-up-model-key-0123456789-second'
export const THIRD = 'made-up-model-key-0123456789-third'
const NO_SUCH_KEY = 'HTTP 401: no such key'
const NAMES = new Map(Object.keys(SERVER_FNS).map(name => [serverFnId(name), name]))

type Limits = Partial<Pick<PublicModelProfile, 'region' | 'retention' | 'providerRouting'>>
type Answers = Record<string, (data: any) => unknown>

/** Setup is finished with `first`, and `own` is the model it has saved for that. */
export async function withModelServer(t: TestContext, first: string[] = []) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-model-server-'))
  const store = new Store(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const h = harness(t)
  const real = ['prepareOpenRouter', 'saveOpenRouter', 'listSavedModels', 'listSavedKeys']
  Object.assign(h.setup, { browserSignIn: waitingSignIn })
  for (const port of real) Object.assign(h.setup, { [port]: undefined })
  // A clock that moves, so that "changed last" has a meaning.
  let at = Date.now()
  const now = () => (at += 1000)
  const offline = { skipConnectionCheck: true }
  const answers: Answers = {
    listModels: () => listModelProfiles(store, now),
    listProviders: () => listModelProviders(store),
    saveModel: data => saveModelProfile(data, store, offline, now),
    toggleModelProfile: ({ profileId, enabled }) =>
      setModelProfileEnabled(profileId, enabled, store, now),
    // A key that was refused is refused again.
    testModel: ({ id }) => {
      const { providerId } = find(id)
      const { keyHealth } = listModelProviders(store).find(one => one.id === providerId)!
      if (keyHealth.state !== 'rejected') return { ok: true }
      loseKey(id)
      throw new Error(NO_SUCH_KEY)
    },
  }
  /** What setup asked the server for and what it told the user, in that order. */
  const events: string[] = []
  const printed: string[] = []
  const request = async (url: string, { body }: { body?: string } = {}) => {
    const { pathname, searchParams } = new URL(url)
    const name = NAMES.get(pathname.replace('/_serverFn/', ''))
    if (name === undefined) {
      const text = pathname.endsWith('/auth/keys') ? { key: SECOND } : { data: {} }
      return { status: 200, headers: {}, text: JSON.stringify(text) }
    }
    events.push(name)
    const { data } = decodePayload(JSON.parse(body ?? searchParams.get('payload')!))
    let said: object
    try {
      said = { result: await answers[name]!(data) }
    } catch (error) {
      // The connection is lost after the server has done its work.
      if ((error as Error).message === 'socket hang up') throw error
      said = { error: { message: (error as Error).message } }
    }
    return { status: 200, headers: {}, text: JSON.stringify(encodePayload(said).t) }
  }
  const run = async (args: string[], more: { env?: object; setup?: object } = {}) => {
    const stderr = (chunk: string) => void events.push(chunk)
    const out = await h.cli(['setup', '--json', ...args], { request, stderr, ...more })
    printed.push(out.stdout)
    return out
  }
  const pipe = (key: string, ...args: string[]) => {
    const readStdin = async () => key
    const piped = (ctx: unknown, options: object) =>
      prepareOpenRouter(ctx, { ...options, readStdin })
    return run(['--key-stdin', ...args], { setup: { prepareOpenRouter: piped } })
  }
  /** The user signs in at OpenRouter with the background listener, which saves the key `SECOND`. */
  const signIn = async () => {
    const silent = { stdout: () => {}, stderr: () => {} }
    const ctx = createContext({ env: {}, platform: 'linux', ...silent })
    Object.assign(ctx, { request, sleep: () => new Promise(setImmediate) })
    const conn = { url: h.localUrl, origin: h.localUrl }
    const config = { sink: 'save', way: 'code', home: h.home, conn, timeoutMs: 60_000, madeAt: 1 }
    const ended = runSignInListener(ctx, config)
    while (readSignInState(h.home)?.kind !== 'waiting') await new Promise(setImmediate)
    giveSignInCode(h.home, process.pid, 'c-1')
    await ended
    return readSignInState(h.home)
  }
  t.after(() => {
    for (const key of [FIRST, SECOND, THIRD])
      for (const text of [...printed, ...events]) assert.ok(!text.includes(key), text)
  })

  const all = () => listModelProfiles(store, now)
  const on = () => all().filter(({ enabled }) => enabled)
  const find = (id: string) => all().find(model => model.id === id)!
  /** What the sheet of the dashboard sends for a model that is there. */
  const edit = (id: string, change: Limits & { name?: string; model?: string }) => {
    const { providerId, name, model, priority, enabled } = find(id)
    const kept = { id, providerId, name, model, priority, enabled }
    return saveModelProfile({ ...kept, ...change }, store, offline, now)
  }
  /** What the sheet "Add model profile" sends; by default the same model as `like`, with its key unless there is another. */
  const add = async (like: string, change: Limits & { name: string } & Record<string, unknown>) => {
    const { providerId, endpoint, protocol, model } = find(like)
    const at = 'key' in change ? { endpoint, protocol } : { providerId }
    const data = { ...at, model, priority: 50, enabled: true, ...change }
    return (await saveModelProfile(data, store, offline, now)).id
  }
  const toggle = (id: string, enabled: boolean) => setModelProfileEnabled(id, enabled, store, now)
  const remove = (id: string) => deleteModelProfile(id, store)
  /** The provider refuses the key of this model. */
  const loseKey = (id: string) =>
    recordProviderKeyFailureOn(
      store,
      readProviderAccountId(find(id).providerId),
      'auth',
      NO_SUCH_KEY,
    )

  const done = await pipe(FIRST, '--app-current', ...first)
  assert.equal(done.data.complete, true, done.stdout)
  const own = all()[0]!.id
  const state = () => JSON.parse(readFileSync(h.stateFile, 'utf8'))
  const edits = { edit, add, toggle, remove, loseKey }
  return { ...h, run, pipe, signIn, state, all, on, find, own, ...edits, answers, events, store }
}

export const limitsOf = ({ region, retention, providerRouting }: PublicModelProfile) => ({
  region,
  retention,
  providerRouting,
})
