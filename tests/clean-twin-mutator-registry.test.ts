/**
 * Auto-discovery of clean-twin mutator families (`scripts/lib/clean-twin-mutator-registry.mts`): every family file on
 * disk is registered, a new file registers with no hub edit, and a malformed or colliding family fails closed at load.
 */
import assert from 'node:assert/strict'
import {
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, test } from 'node:test'
import { pathToFileURL } from 'node:url'

import {
  CLEAN_TWIN_MUTATORS,
  mutatorCategoryOf,
  mutatorLabel,
  NOISE_PRESERVE_MUTATORS,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import {
  buildMutatorRegistry,
  discoverMutatorFamilies,
} from '../scripts/lib/clean-twin-mutator-registry.mts'

const REPO = resolve(import.meta.dirname, '..')
const LIB = join(REPO, 'scripts/lib')
const scratch = mkdtempSync(join(tmpdir(), 'clean-twin-registry-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

const SKIP = `() => ({ applied: false, reason: 'synthetic' })`
const plain = (name: string, order = 100): string =>
  `export const MUTATOR_FAMILY_MODULE = { kind: 'plain', order: ${order}, category: 'synthetic',
  mutators: [{ name: '${name}', mutate: ${SKIP} }] }\n`
const parameterized = (over = ''): string =>
  `export const MUTATOR_FAMILY_MODULE = { kind: 'parameterized', order: 100,
  variants: { synth: ['one', 'two'] }, factories: { synth: () => ${SKIP} },
  families: { synth: 'r305_z_synthetic' }, ${over} }\n`

let dirs = 0
/** A fresh directory holding `files` (`<family>` -> source of `clean-twin-mutators-<family>.mts`). */
function familyDir(files: Readonly<Record<string, string>>): string {
  const dir = join(scratch, `d${dirs++}`)
  mkdirSync(dir)
  for (const [family, source] of Object.entries(files))
    writeFileSync(join(dir, `clean-twin-mutators-${family}.mts`), source)
  return dir
}
const load = async (files: Readonly<Record<string, string>>) =>
  buildMutatorRegistry(await discoverMutatorFamilies(familyDir(files)))

test('every family file on disk is discovered and contributes uniquely labelled, categorized mutators', async () => {
  const onDisk = readdirSync(LIB).filter(
    f => f.startsWith('clean-twin-mutators-') && f.endsWith('.mts'),
  )
  const sources = await discoverMutatorFamilies(LIB)
  assert.deepEqual(sources.map(s => s.file).sort(), onDisk.sort())

  const registered = new Set<string>(
    [...CLEAN_TWIN_MUTATORS, ...NOISE_PRESERVE_MUTATORS].map(m => m.name),
  )
  const claimed = new Map<string, string>()
  for (const source of sources) {
    const own = buildMutatorRegistry([source])
    assert.ok(own.entries.length > 0, `${source.file} contributes no mutator`)
    for (const [name, category] of own.categories) {
      assert.ok(registered.has(name), `${source.file}: ${name} is not registered`)
      assert.equal(claimed.get(name), undefined, `${name}: ${source.file} and ${claimed.get(name)}`)
      claimed.set(name, source.file)
      assert.match(category, /^[a-z][a-z0-9_]*$/)
    }
  }
  assert.equal(new Set(CLEAN_TWIN_MUTATORS.map(mutatorLabel)).size, CLEAN_TWIN_MUTATORS.length)
  // Only the hub's own base mutators come from no family file.
  for (const m of CLEAN_TWIN_MUTATORS)
    assert.equal(mutatorCategoryOf(m.name) === 'base', !claimed.has(m.name), m.name)
  for (const v of PARAMETERIZED_MUTATOR_VARIANTS)
    assert.ok(mutatorCategoryOf(v.name).startsWith('r305_'), v.name)
})

test('a new family file registers through the unedited hub, after every existing mutator', async () => {
  const lib = join(scratch, 'repo/scripts/lib')
  mkdirSync(lib, { recursive: true })
  symlinkSync(join(REPO, 'src'), join(scratch, 'repo/src'))
  for (const f of readdirSync(LIB))
    if (/^clean-twin-(?:mutator|subject).*\.mts$/.test(f)) copyFileSync(join(LIB, f), join(lib, f))
  // Real families may hold the documented new-family order 100 too, and ties sort by file name: `zz` stays last.
  writeFileSync(join(lib, 'clean-twin-mutators-zz-new-family.mts'), parameterized())

  const hub = (await import(
    pathToFileURL(join(lib, 'clean-twin-mutator.mts')).href
  )) as typeof import('../scripts/lib/clean-twin-mutator.mts')
  assert.deepEqual(hub.CLEAN_TWIN_MUTATORS.map(mutatorLabel), [
    ...CLEAN_TWIN_MUTATORS.map(mutatorLabel),
    'synth(one)',
    'synth(two)',
  ])
  assert.deepEqual(hub.PARAMETERIZED_MUTATOR_VARIANTS.map(mutatorLabel).slice(-2), [
    'synth(one)',
    'synth(two)',
  ])
  assert.equal(hub.mutatorCategoryOf('synth' as never), 'r305_z_synthetic')
  assert.throws(() => hub.mutatorCategoryOf('toString' as never), /unregistered clean-twin mutator/)
})

test('families sort by order, then by file name', async () => {
  const { entries } = await load({ c: plain('third'), a: plain('second'), z: plain('first', 1) })
  assert.deepEqual(
    entries.map(e => e.name),
    ['first', 'second', 'third'],
  )
})

const noise = (over: string, category = 'noise_synthetic'): string =>
  `export const MUTATOR_FAMILY_MODULE = { kind: 'noise_preserve', order: 1, ${over} category: '${category}',
  mutators: [{ name: 'hum', mutate: ${SKIP} }] }\n`

test('the family kind alone decides the polarity: only noise_preserve mutants must keep a verdict', async () => {
  const { entries } = await load({
    a: plain('p'),
    b: parameterized(),
    c: noise(`over: 'any',`),
  })
  assert.deepEqual(Object.fromEntries(entries.map(e => [e.name, e.polarity])), {
    p: { kind: 'must_reject' },
    synth: { kind: 'must_reject' },
    hum: { kind: 'must_preserve', over: 'any' },
  })
  const mustReject = new Set<string>(CLEAN_TWIN_MUTATORS.map(m => m.name))
  assert.ok(NOISE_PRESERVE_MUTATORS.length > 0)
  for (const m of NOISE_PRESERVE_MUTATORS) assert.ok(!mustReject.has(m.name), m.name)
})

test('a mutator name registered twice fails closed, across modules and within one', async () => {
  await assert.rejects(
    load({ a: plain('same'), b: plain('same') }),
    /duplicate clean-twin mutator "same": clean-twin-mutators-a\.mts and clean-twin-mutators-b\.mts/,
  )
  await assert.rejects(load({ a: plain('synth'), b: parameterized() }), /duplicate .*"synth"/)
  const twice = `{ name: 'same', mutate: ${SKIP} }`
  await assert.rejects(
    load({
      a: `export const MUTATOR_FAMILY_MODULE = { kind: 'plain', order: 1, category: 'x',
        mutators: [${twice}, ${twice}] }`,
    }),
    /duplicate .*"same"/,
  )
})

test('a family module without a well-formed registration fails closed, naming the file', async () => {
  for (const [source, why] of [
    ['export const OTHER = 1\n', /is not exported/],
    [`export const MUTATOR_FAMILY_MODULE = { kind: 'plain' }`, /no finite `order`/],
    [`export const MUTATOR_FAMILY_MODULE = { kind: 'other', order: 1 }`, /unknown kind "other"/],
    [
      `export const MUTATOR_FAMILY_MODULE = { kind: 'plain', order: 1, category: 'x', mutators: [] }`,
      /registers no mutator/,
    ],
    [noise(''), /invalid `over` undefined/],
    [noise(`over: 'any',`, 'synthetic'), /category "synthetic" under kind "noise_preserve"/],
    [plain('x').replace(`'synthetic',`, `'noise_x',`), /category "noise_x" under kind "plain"/],
    [plain('x').replace(`'synthetic',`, `'Not Valid',`), /invalid category/],
    [parameterized('variants: {}, factories: {}, families: {}'), /registers no mutator/],
    [parameterized('variants: { synth: [] }'), /no variant of synth/],
    [parameterized(`variants: { synth: ['one', 'one'] }`), /duplicate variant of synth/],
    [parameterized('factories: {}'), /no factory for synth/],
    [parameterized('families: {}'), /invalid family undefined for synth/],
    [parameterized(`families: { synth: 'base' }`), /invalid family "base" for synth/],
    [
      parameterized(`families: { synth: 'r305_z', orphan: 'r305_z' }`),
      /declares no variants for orphan/,
    ],
  ] as const)
    await assert.rejects(load({ bad: source }), (err: Error) => {
      assert.match(err.message, /^clean-twin-mutators-bad\.mts: /)
      assert.match(err.message, why)
      return true
    })
  await assert.rejects(load({}), /no clean-twin mutator family module/)
})
