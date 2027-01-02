/**
 * One `kovo serve` process holds two copies of every machine: the native one that owns the store (`scripts/serve.ts`) and the one
 * in the SSR bundle, which makes the events of a scan. Each copy must take the states and events of the other, and still refuse
 * those of another machine and anything made by hand.
 *
 * `?copy=` on a module URL loads another copy, as `tests/factor-custody-cross-copy-ledger.test.ts` does. Here the hook below also
 * hands it on to what that module imports, so that each copy has an `interlock/machine.ts` of its own.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { registerHooks } from 'node:module'
import { test } from 'node:test'
import type { Kind } from '../src/server/interlock/machine.ts'

type Library = typeof import('../src/server/interlock/machine.ts')
type Assignment = typeof import('../src/server/storage/assignment-machine.ts')
type Makers = Readonly<Record<string, (data?: object) => Kind>>
interface Made {
  readonly states: Makers
  readonly events: Makers
  readonly machine: { readonly decide: (now: Kind, event: Kind) => unknown }
}

const SERVER = new URL('../src/server/', import.meta.url)
const SOURCE = new URL('../src/', import.meta.url).href
const LIBRARY = new URL('interlock/machine.ts', SERVER).href
const RECORDED = '&recorded'

/** Every machine made by a module under test, by the URL of that module. Some modules keep their tables to themselves. */
const made = new Map<string, Made[]>()
const record = (by: string, one: Made): void => void made.set(by, [...(made.get(by) ?? []), one])
Object.assign(globalThis, { recordMachineOfTest: record })

registerHooks({
  resolve(specifier, context, next) {
    const found = next(specifier, context)
    const by = context.parentURL ?? ''
    const copy = /\?copy=\w+/.exec(by)?.[0]
    if (copy === undefined || !found.url.startsWith(SOURCE) || found.url.includes('?')) return found
    const isRecorded = found.url === LIBRARY && by.includes('-machine.ts') && !by.includes(RECORDED)
    const url = `${found.url}${copy}`
    return {
      ...found,
      url: isRecorded ? `${url}${RECORDED}&by=${encodeURIComponent(by)}` : url,
    }
  },
  load(url, context, next) {
    if (!url.startsWith(LIBRARY) || !url.includes(RECORDED)) return next(url, context)
    const by = new URL(url).searchParams.get('by')
    const real = JSON.stringify(url.slice(0, url.indexOf(RECORDED)))
    const source = `
      import * as real from ${real}
      export * from ${real}
      const recorded = make => (states, events, rules) => {
        const machine = make(states, events, rules)
        globalThis.recordMachineOfTest(${JSON.stringify(by)}, { states, events, machine })
        return machine
      }
      export const machine = recorded(real.machine)
      export const liveMachine = recorded(real.liveMachine)`
    return { format: 'module', source, shortCircuit: true }
  },
})

const urlOf = (rel: string, copy: string): string => `${new URL(rel, SERVER).href}?copy=${copy}`
const libraryOf = async (copy: string) =>
  (await import(urlOf('interlock/machine.ts', copy))) as Library
const assignmentOf = async (copy: string) =>
  (await import(urlOf('storage/assignment-machine.ts', copy))) as Assignment

const NO_EVENT = { message: 'Not an event of this machine' }
const NO_STATE = { message: 'A rule returned no state of this machine' }

/** Calls a maker with data that its fields accept: each refused field gets the next guess. */
function sample(maker: (data?: object) => Kind): Kind {
  const objects = [[], new Map(), new Set(), { kind: 'none' }, {}, () => {}]
  const guesses = [1, 'x', 'verified', ...objects, true, null, undefined]
  const data: Record<string, unknown> = {}
  const tried = new Map<string, number>()
  for (;;) {
    let last = ''
    const reader = new Proxy(data, {
      get: (_, name) => {
        last = String(name)
        return data[last]
      },
    })
    try {
      return maker(reader)
    } catch (error) {
      const said = String(error)
      const word = /Not one of (\w+)/.exec(said)?.[1]
      const part = /Not an object with (\w+)/.exec(said)?.[1]
      const at = tried.get(last) ?? 0
      assert.ok(at <= guesses.length, `no sample for ${last}: ${said}`)
      tried.set(last, at + 1)
      data[last] = word ?? (part === undefined ? guesses[at] : { [part]: () => {} })
    }
  }
}
/** What a machine says to an event, or what its rule throws at made-up data. */
function answer({ machine }: Made, now: Kind, event: Kind): string {
  try {
    const step = machine.decide(now, event)
    if (typeof step === 'string') return step
    const { to, no } = step as { to?: Kind; no?: string }
    return to === undefined ? `no: ${no}` : `to: ${to.kind}`
  } catch (error) {
    return `throws: ${String(error)}`
  }
}

test('a start made in one copy is taken by the worker machine of the other, both ways', async () => {
  const [native, bundled] = [await assignmentOf('native'), await assignmentOf('bundled')]
  assert.notEqual(native.OnWorker, bundled.OnWorker, 'two copies are loaded')
  assert.notEqual(await libraryOf('native'), await libraryOf('bundled'))
  for (const [owner, sender] of [
    [native, bundled],
    [bundled, native],
  ] as const) {
    const now = owner.Worker.Queued({ job: owner.Job.threat_model })
    const step = owner.worker.decide(now, sender.OnWorker.Start({ lease: 'l', until: 1 }))
    assert.ok(typeof step === 'object' && 'to' in step)
    assert.deepEqual({ ...step.to }, { kind: 'Running', job: 'threat_model', lease: 'l', until: 1 })
  }
})

test('every machine of the server answers the events of another copy as its own', async () => {
  const files = readdirSync(SERVER, { recursive: true, encoding: 'utf8' })
    .filter(rel => rel.endsWith('.ts') && !rel.startsWith('interlock/'))
    .filter(rel =>
      /= (machine|liveMachine)(<|\()/.test(readFileSync(new URL(rel, SERVER), 'utf8')),
    )
    .sort()
  assert.ok(files.length >= 16, files.join('\n'))
  for (const rel of files) {
    const [native, bundled] = await Promise.all(
      ['native', 'bundled'].map(async copy => {
        await import(urlOf(rel, copy))
        return made.get(urlOf(rel, copy)) ?? []
      }),
    )
    assert.ok(native!.length > 0, `${rel} makes a machine`)
    assert.equal(native!.length, bundled!.length, rel)
    for (const [i, a] of native!.entries())
      for (const [owner, sender] of [
        [a, bundled![i]!],
        [bundled![i]!, a],
      ] as const) {
        assert.notEqual(owner.events, sender.events, rel)
        for (const state of Object.keys(owner.states))
          for (const event of Object.keys(owner.events)) {
            const now = sample(owner.states[state]!)
            const own = answer(owner, now, sample(owner.events[event]!))
            const foreign = answer(owner, now, sample(sender.events[event]!))
            assert.equal(foreign, own, `${rel}: ${state} on ${event}`)
            assert.doesNotMatch(foreign, /of this machine/, `${rel}: ${state} on ${event}`)
          }
      }
  }
})

/** A light in one copy of the library; its rule for `Start` returns whatever the test gives it. */
function light({ states, events, machine, liveMachine, ignore, nothing }: Library, name: string) {
  const Light = states(`test.${name}.Light`, { Off: {}, On: {} })
  const On = events(`test.${name}.On`, { Start: {}, Stop: {} })
  let next: unknown = Light.On()
  const on = { Start: () => next as ReturnType<typeof Light.On>, Stop: ignore } as const
  const stored = machine<typeof Light, typeof On, never>(Light, On, {
    Off: { restarted: ignore, on },
    On: { restarted: ignore, on },
  })
  const live = liveMachine<typeof Light, typeof On, never, object>(Light, On, {
    Off: { work: nothing, on },
    On: { work: nothing, on },
  })
  return {
    Light,
    On,
    deciders: [stored, live].map(
      m => (event: unknown) => m.decide(Light.Off(), event as ReturnType<typeof On.Start>),
    ),
    returns: (state: unknown) => {
      next = state
    },
  }
}

test('a rule may return a state that another copy made, but no state of another machine', async () => {
  const [a, b] = [await libraryOf('native'), await libraryOf('bundled')]
  const [mine, same, other] = [light(a, 'rule'), light(b, 'rule'), light(b, 'rule-other')]
  const foreign = same.Light.On()
  for (const decide of mine.deciders) {
    mine.returns(foreign)
    assert.deepEqual(decide(mine.On.Start()), { to: foreign })
    for (const wrong of [other.Light.On(), same.On.Start(), { ...foreign }, { kind: 'On' }]) {
      mine.returns(wrong)
      assert.throws(() => decide(mine.On.Start()), NO_STATE)
    }
  }
})

test('an event of another machine is refused, in one copy and across two', async () => {
  const [a, b] = [await libraryOf('native'), await libraryOf('bundled')]
  const mine = light(a, 'event')
  for (const other of [light(a, 'event-other'), light(b, 'event-other')])
    for (const decide of mine.deciders) {
      assert.throws(() => decide(other.On.Start()), NO_EVENT)
      assert.throws(() => decide(other.On.Stop()), NO_EVENT)
      assert.throws(() => decide(mine.Light.On()), NO_EVENT, 'a state is no event')
    }
})

test('an event made by hand is refused, whatever it carries', async () => {
  const [{ worker, Worker, Job }, { OnWorker }] = [
    await assignmentOf('native'),
    await assignmentOf('bundled'),
  ]
  const real = OnWorker.Start({ lease: 'l', until: 1 })
  const plain = { kind: 'Start', lease: 'l', until: 1 }
  const brand = Symbol.for('kovo.interlockBrands')
  assert.deepEqual(Object.getOwnPropertySymbols(real), [], 'an event shows no mark to copy')
  const forged: readonly unknown[] = [
    plain,
    { ...real },
    { ...plain, [brand]: 'events:storage.assignment.OnWorker' },
    { ...plain, [brand]: Reflect.get(globalThis, brand) },
    Object.assign(Object.create(Object.getPrototypeOf(real) as object), plain),
    Object.create(real),
    null,
    'Start',
  ]
  const now = Worker.Queued({ job: Job.threat_model })
  for (const event of forged)
    assert.throws(() => worker.decide(now, event as typeof real), NO_EVENT)
})

test('one copy refuses a second family of the same name, and a family without one', async () => {
  const [a, b] = [await libraryOf('native'), await libraryOf('bundled')]
  for (const role of ['states', 'events', 'failures'] as const) {
    a[role]('dup.test', { Start: {} })
    assert.throws(() => a[role]('dup.test', { Start: {} }), {
      message: `Two families have the same name: ${role}:dup.test`,
    })
    b[role]('dup.test', { Start: {} })
    for (const blank of ['', ' \t']) assert.throws(() => a[role](blank, { Start: {} }), /need a name/)
  }
})
