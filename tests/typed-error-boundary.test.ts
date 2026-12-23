/**
 * Typed errors keep their type between the two copies of `src/` one server process loads (native: `scripts/serve.ts` and
 * the services it composes; the SSR bundle: RPC handlers and the run engine). This test loads a real second copy of the
 * module graph and matches its errors with this copy's classes. The static invariant
 * `typed-errors-across-module-copies` finds the classes that need it; every class that carries a tag is checked here.
 */
import assert from 'node:assert/strict'
import { globSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { registerHooks } from 'node:module'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { isSessionLivenessError } from '../src/server/boundary/auth/session-liveness-refusal.ts'
import { isDeletedRunRaceError } from '../src/server/core/ports/oob-drain.ts'
import { workerSandboxStartupFailureOf } from '../src/server/runtime/sandbox/worker-sandbox-startup-error.ts'
import { Store } from '../src/server/store.ts'
import { brandAcrossModuleCopies } from '../src/server/core/js/module-copy-brand.ts'

const ROOT = resolve(import.meta.dirname, '..')
type ErrorClass = { readonly prototype: Error } & (new (...args: never[]) => Error)
type Module = Record<string, ErrorClass>

/** Import repo modules as a second copy: every `src/` module they import is loaded again too. */
async function secondCopy<T>(files: readonly string[]): Promise<T[]> {
  const hooks = registerHooks({
    resolve(specifier, context, next) {
      const found = next(specifier, context)
      const copied = context.parentURL?.endsWith('?copy') && found.url.includes('/src/')
      return copied ? { ...found, url: `${found.url}?copy` } : found
    },
  })
  try {
    const out: T[] = []
    for (const file of files)
      out.push((await import(`${pathToFileURL(join(ROOT, file)).href}?copy`)) as T)
    return out
  } finally {
    hooks.deregister()
  }
}

/** Every class tagged in `src/`, read from its static block. */
const TAGGED = globSync('src/**/*.ts', { cwd: ROOT }).flatMap(file =>
  [
    ...readFileSync(join(ROOT, file), 'utf8').matchAll(/brandAcrossModuleCopies\(this, '(\w+)'\)/g),
  ].map(m => ({ file: file.replaceAll('\\', '/'), name: m[1]! })),
)

test('every tagged error class matches an error of the other module copy, and nothing else', async () => {
  const names = TAGGED.map(t => t.name)
  assert.ok(names.includes('PersonaAuthError') && names.includes('KillSwitchTrippedError'))
  assert.equal(new Set(names).size, names.length, 'one class per tag')
  const copies = await secondCopy<Module>(TAGGED.map(t => t.file))
  for (const [i, { file, name }] of TAGGED.entries()) {
    const here = ((await import(pathToFileURL(join(ROOT, file)).href)) as Module)[name]!
    const other = copies[i]![name]!
    assert.notEqual(here, other, `${name}: two copies`)
    assert.ok(Object.create(other.prototype) instanceof here, `${name} of the other copy`)
    assert.ok(Object.create(here.prototype) instanceof other, `${name} the other way round`)
    assert.ok(!(new Error(name) instanceof here), `${name}: a plain error is not one`)
  }
})

test('a tag matches its own class and subclasses only, and an object cannot claim one', () => {
  class Base extends Error {
    static {
      brandAcrossModuleCopies(this, 'typed-error-boundary.test.Base')
    }
  }
  class Tagged extends Base {
    static {
      brandAcrossModuleCopies(this, 'typed-error-boundary.test.Tagged')
    }
  }
  class Untagged extends Base {}
  assert.ok(new Tagged() instanceof Base && new Untagged() instanceof Base)
  assert.ok(!(new Base() instanceof Tagged) && !(new Base() instanceof Untagged))
  assert.ok(new Untagged() instanceof Untagged)
  const claim = { name: 'Base', constructor: Base, [Symbol.for('kovo.typedErrorPrototypes')]: true }
  for (const value of [claim, null, undefined, 'Base', Object.create(null)])
    assert.ok(!(value instanceof Base))
})

test('a missing run, a sandbox that cannot start and a dead session read as themselves when the other copy throws them', async t => {
  const [store, sandbox, liveness] = await secondCopy<Record<string, never>>([
    'src/server/store.ts',
    'src/server/runtime/sandbox/worker-sandbox-startup-error.ts',
    'src/server/boundary/auth/session-liveness.ts',
  ])
  const OtherStore = store!.Store as unknown as typeof Store
  assert.notEqual(OtherStore, Store)
  const dir = mkdtempSync(join(tmpdir(), 'kovo-typed-error-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const storage = new OtherStore(dir)
  t.after(() => storage.close())
  assert.throws(() => storage.run('no-such-run'), isDeletedRunRaceError)

  const Startup = sandbox!.WorkerSandboxStartupError as unknown as ErrorClass
  const refusal = Reflect.construct(Startup, ['WORKER_IMAGE_MISSING', 'no image'])
  const found = workerSandboxStartupFailureOf(new Error('worker failed', { cause: refusal }))
  assert.equal(found?.code, 'WORKER_IMAGE_MISSING')

  const Dead = liveness!.SessionLivenessError as unknown as ErrorClass
  assert.ok(isSessionLivenessError(Reflect.construct(Dead, [{ status: 'dead', reason: 'x' }])))
})
