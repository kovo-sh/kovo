/**
 * C79-W0D2-IDENTITY-PRIMITIVE-RATCHET: the shrink-only kernel identity-primitive ratchet
 * (`scripts/check-kernel-identity-primitives.ts`). Pins each site kind against its fail-closed twin, the structural
 * alias-vocabulary read from `src/server/core/ports/kernel-host-ports.ts`, and the script's in-process `main` on the
 * live repo plus fixture roots (growth, stale pin, shrink-only `--write-baseline`, config fail-closed).
 */
import assert from 'node:assert/strict'
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  BASELINE_FILE,
  MANIFEST_FILE,
  OUTCOME_FILE,
  PRIMITIVE_FILE,
  findIdentitySites,
  readAliasVocabulary,
  type SiteKind,
  main,
} from '../scripts/check-kernel-identity-primitives.ts'
import { runCliInProcess } from './helpers/run-cli-in-process.ts'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const ALIASES = readAliasVocabulary(REPO)
const kinds = (src: string): SiteKind[] => findIdentitySites('k.ts', src, ALIASES).map(s => s.kind)

describe('alias vocabulary is read from the primitive, never duplicated', () => {
  it('holds the canonical id and its aliases, minus the typed-outcome denial kind', () => {
    assert.ok(ALIASES.has('anonymous'))
    assert.ok(ALIASES.has('anon'))
    assert.equal(ALIASES.has('unauthenticated'), false) // also a TypedOutcome kind: ambiguous, never counted
    assert.equal(ALIASES.has('guest'), false) // a configured persona per the primitive
  })
})

describe('anonLabelTable / anonLabelCompare', () => {
  it('counts ad-hoc alias arrays, Sets and regexes', () => {
    assert.deepEqual(kinds(`const A = new Set(['anon', 'anonymous'])`), ['anonLabelTable'])
    assert.deepEqual(kinds(`const R = /^(?:anon(?:ymous)?|guest)$/i`), ['anonLabelTable'])
    assert.deepEqual(kinds(`const L = [' Anonymous ']`), ['anonLabelTable'])
  })
  it('counts ad-hoc alias compares and case clauses', () => {
    assert.deepEqual(kinds(`if (p === 'anon') f()`), ['anonLabelCompare'])
    assert.deepEqual(kinds(`if ('anonymous' != p) f()`), ['anonLabelCompare'])
    assert.deepEqual(kinds(`switch (p) { case 'anonymous': f() }`), ['anonLabelCompare'])
  })
  it('ignores discriminated-union kind tags but still fails closed on raw identity compares', () => {
    assert.deepEqual(kinds(`if (binding.kind === 'anonymous') f()`), [])
    assert.deepEqual(kinds(`if (a.kind === 'anonymous' || 'anonymous' !== b.kind) f()`), [])
    assert.deepEqual(kinds(`if (actor === 'anonymous') f()`), ['anonLabelCompare'])
    assert.deepEqual(kinds(`if (persona === 'anon' || handle !== 'anonymous') f()`), [
      'anonLabelCompare',
      'anonLabelCompare',
    ])
  })
  it('ignores primitive calls, non-alias labels and denial outcome kinds', () => {
    assert.deepEqual(kinds(`if (isUnauthenticatedPersonaId(p)) f()`), [])
    assert.deepEqual(kinds(`if (p === ANONYMOUS_PERSONA) f()`), [])
    assert.deepEqual(kinds(`const R = /^(?:guest|public)$/; const K = ['forbidden']`), [])
    assert.deepEqual(
      kinds(`if (o.kind === 'unauthenticated') f(); const D = new Set(['unauthenticated'])`),
      [],
    )
    assert.deepEqual(kinds(`const R = /anonymize/; const s = 'anon'`), []) // token, not substring; bare literal
  })
})

describe('tolerantIdentity', () => {
  it('counts the guarded inequality a && b && a !== b (either side guarded)', () => {
    assert.deepEqual(kinds(`ok = a.tenantId && b.tenantId && a.tenantId !== b.tenantId`), [
      'tolerantIdentity',
    ])
    assert.deepEqual(kinds(`ok = victimActor !== '' && (victimActor !== probe.actor)`), [
      'tolerantIdentity',
    ])
    assert.deepEqual(kinds(`ok = x?.ownerId && x.ownerId != y.ownerId`), ['tolerantIdentity'])
  })
  it('counts the De Morgan twin !a || !b || a === b', () => {
    assert.deepEqual(
      kinds(`if (!lowActor || !p.canonicalActor || p.canonicalActor === lowActor) return`),
      ['tolerantIdentity'],
    )
  })
  it('counts empty-string fallthrough that lets two blanks match', () => {
    assert.deepEqual(kinds(`same = (a.handle ?? '') === (b.handle ?? '')`), ['tolerantIdentity'])
    assert.deepEqual(kinds(`same = (a.ownerId || '').trim() === b.ownerId`), ['tolerantIdentity'])
    assert.deepEqual(kinds(`diff = (a.handle ?? '') !== (b.handle ?? '')`), ['tolerantIdentity'])
  })
  it('ignores fail-closed twins', () => {
    assert.deepEqual(kinds(`diff = a.tenantId !== b.tenantId`), []) // unguarded: blank vs value is "different"
    assert.deepEqual(kinds(`if ((a.handle ?? '').trim() !== probe) return false`), []) // blank side rejects
    assert.deepEqual(kinds(`ok = a.status && a.status !== b.status`), []) // not an identity field
    assert.deepEqual(kinds(`ok = other && a.tenantId !== b.tenantId`), []) // guard is not a compared operand
  })
})

const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})

/** A fixture repo root carrying the REAL primitive + outcome files, one kernel file and its baseline. */
function fixture(
  kernelSrc: string,
  pins: Partial<Record<SiteKind, Record<string, number>>>,
): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-kip-'))
  roots.push(root)
  for (const rel of [PRIMITIVE_FILE, OUTCOME_FILE]) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    copyFileSync(join(REPO, rel), join(root, rel))
  }
  mkdirSync(join(root, 'scripts'), { recursive: true })
  mkdirSync(join(root, 'src/server/kernel'), { recursive: true })
  writeFileSync(join(root, 'src/server/kernel/k.ts'), kernelSrc)
  writeFileSync(
    join(root, MANIFEST_FILE),
    JSON.stringify({ version: 1, files: ['src/server/kernel/k.ts'] }),
  )
  writeBaseline(root, pins)
  return root
}

function writeBaseline(
  root: string,
  pins: Partial<Record<SiteKind, Record<string, number>>>,
): void {
  const full = { anonLabelTable: {}, anonLabelCompare: {}, tolerantIdentity: {}, ...pins }
  writeFileSync(
    join(root, BASELINE_FILE),
    JSON.stringify(
      { version: 1, description: 'fixture', primitive: PRIMITIVE_FILE, pins: full },
      null,
      2,
    ),
  )
}

const run = (...args: string[]) => runCliInProcess(main, args)
const K = 'src/server/kernel/k.ts'
const TWO_SITES = `export const T = new Set(['anon'])\nexport const g = (a: X, b: X) => a.tenantId && a.tenantId !== b.tenantId\n`

describe('in-process main', () => {
  it('passes on the live repo against the checked-in baseline', async () => {
    const r = await run()
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /check-kernel-identity-primitives PASS/)
  })

  it('teeth: a new site in a pinned file fails with its file:line', async () => {
    const root = fixture(TWO_SITES, { anonLabelTable: { [K]: 1 } })
    const r = await run('--root', root)
    assert.equal(r.status, 1)
    assert.match(r.stderr, /1 tolerantIdentity site\(s\) > baseline 0/)
    assert.match(r.stderr, /src\/server\/kernel\/k\.ts:2 blank-tolerant guarded 'tenantId'/)
  })

  it('teeth: growth above a pin fails; an exact pin passes', async () => {
    const grown = fixture(`${TWO_SITES}export const U = ['anonymous']\n`, {
      anonLabelTable: { [K]: 1 },
      tolerantIdentity: { [K]: 1 },
    })
    const bad = await run('--root', grown, '--json')
    assert.equal(bad.status, 1)
    const report = JSON.parse(bad.stdout) as {
      ok: boolean
      counts: Record<SiteKind, Record<string, number>>
    }
    assert.equal(report.ok, false)
    assert.equal(report.counts.anonLabelTable[K], 2)
    const exact = fixture(TWO_SITES, { anonLabelTable: { [K]: 1 }, tolerantIdentity: { [K]: 1 } })
    assert.equal((await run('--root', exact)).status, 0)
  })

  it('stale pins fail until --write-baseline prunes them (shrink-only)', async () => {
    const root = fixture(`export const T = new Set(['anon'])\n`, {
      anonLabelTable: { [K]: 3 },
      tolerantIdentity: { [K]: 1 },
    })
    const stale = await run('--root', root)
    assert.equal(stale.status, 1)
    assert.match(stale.stderr, /pins\.anonLabelTable 3 is stale \(now 1\)/)
    assert.equal((await run('--root', root, '--write-baseline')).status, 0)
    const pins = JSON.parse(readFileSync(join(root, BASELINE_FILE), 'utf8')).pins
    assert.deepEqual(pins, {
      anonLabelTable: { [K]: 1 },
      anonLabelCompare: {},
      tolerantIdentity: {},
    })
    assert.equal((await run('--root', root)).status, 0)
  })

  it('--write-baseline never pins a new site', async () => {
    const root = fixture(TWO_SITES, {})
    const w = await run('--root', root, '--write-baseline')
    assert.equal(w.status, 1)
    assert.match(w.stderr, /NOT pinned \(new sites\): .*k\.ts \(anonLabelTable\)/)
    const pins = JSON.parse(readFileSync(join(root, BASELINE_FILE), 'utf8')).pins
    assert.deepEqual(pins, { anonLabelTable: {}, anonLabelCompare: {}, tolerantIdentity: {} })
    assert.equal((await run('--root', root)).status, 1)
  })

  it('fails closed (exit 2) on a moved primitive table, a bad baseline or an unknown argument', async () => {
    const moved = fixture('export {}\n', {})
    writeFileSync(join(moved, PRIMITIVE_FILE), `export const X = 1\n`)
    const m = await run('--root', moved)
    assert.equal(m.status, 2)
    assert.match(m.stderr, /FAIL \[config\].*UNAUTHENTICATED_PERSONA_ALIASES/)

    const bad = fixture('export {}\n', {})
    writeBaseline(bad, { tolerantIdentity: { [K]: 0 } })
    assert.equal((await run('--root', bad)).status, 2)

    const unsorted = fixture('export {}\n', {})
    writeBaseline(unsorted, { anonLabelTable: { 'z.ts': 1, 'a.ts': 1 } })
    assert.match((await run('--root', unsorted)).stderr, /pins\.anonLabelTable are not sorted/)

    assert.equal((await run('--bogus')).status, 2)
  })
})
