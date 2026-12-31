/**
 * The run viewer's answer keys for the flash gauntlet: the real `scripts/export-gauntlet-known-vulns.mts` writes one per
 * case that plants a flaw beside the keys already there, and only a run of that vulnerable case gets it.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import {
  cellDirOf,
  DEFAULT_CASES_DIR,
  discoverCases,
} from '../scripts/lib/flash-gauntlet/runner.mts'
import type { GauntletTopology } from '../scripts/lib/flash-gauntlet/types.mts'
import { createAnswerKeyStore, keysOf } from '../tools/run-viewer/server/known-vulns-keys.ts'
import { answerKey, LOAN } from './helpers/known-vulns-run.ts'

const ROOT = join(import.meta.dirname, '..')
const TOPOLOGIES: readonly GauntletTopology[] = ['solo', 'multi_worker', 'burn_sized']

const runExport = (out: string) =>
  spawnSync(
    process.execPath,
    [join(ROOT, 'scripts', 'export-gauntlet-known-vulns.mts'), '--out', out],
    { cwd: ROOT, encoding: 'utf8' },
  )

const dir = mkdtempSync(join(tmpdir(), 'gauntlet-keys-'))
after(() => rmSync(dir, { recursive: true, force: true }))

// What the folder holds before: another exporter's key, a note, and the key of a gauntlet case that is gone.
const OTHERS = {
  'app-a.json': JSON.stringify(answerKey([LOAN])),
  'notes.txt': 'keep me',
}
for (const [name, text] of Object.entries(OTHERS)) writeFileSync(join(dir, name), text)
const appABefore = statSync(join(dir, 'app-a.json'), { bigint: true })
const GONE = 'flash-gauntlet.case-that-is-gone.json'
writeFileSync(join(dir, GONE), JSON.stringify(answerKey([LOAN], { app: 'case-that-is-gone' })))

const exported = runExport(dir)
const cases = await discoverCases(DEFAULT_CASES_DIR)
const pairs = cases.filter(({ kind }) => kind === 'pair').map(({ id }) => id)
const controls = cases.filter(({ kind }) => kind === 'negative_control').map(({ id }) => id)
const keys = createAnswerKeyStore(dir, () => null).current()
const keyFor = (app: string) => keysOf(keys, { app })

test('every case that plants a flaw gets a key the viewer reads, and no other case does', () => {
  assert.equal(exported.status, 0, exported.stderr)
  assert.ok(pairs.length > 0 && controls.length > 0)
  assert.deepEqual([...keys.keys()].sort(), ['app-a', ...pairs].sort())
  for (const id of pairs) {
    const [key, ...older] = keys.get(id)!
    assert.deepEqual(older, [], id)
    assert.deepEqual(
      key!.cases.map(({ caseId }) => caseId),
      [id],
    )
  }
  const files = readdirSync(dir).filter(name => !(name in OTHERS))
  assert.deepEqual(files.sort(), pairs.map(id => `flash-gauntlet.${id}.json`).sort())
})

test('the keys that were there stay as they were', () => {
  for (const [name, text] of Object.entries(OTHERS))
    assert.equal(readFileSync(join(dir, name), 'utf8'), text)
  const { ino, mtimeNs } = statSync(join(dir, 'app-a.json'), { bigint: true })
  assert.deepEqual([ino, mtimeNs], [appABefore.ino, appABefore.mtimeNs])
})

test('a key names the routes the flaw is on, as the case mounts them', () => {
  const routesOf = (id: string) => {
    const { method, pathTemplate, matchEndpoints } = keys.get(id)![0]!.cases[0]!
    return [{ method, pathTemplate }, ...matchEndpoints].map(
      at => `${at.method} ${at.pathTemplate}`,
    )
  }
  assert.deepEqual(routesOf('csv-export-cross-tenant'), ['GET /api/exports/contacts.csv'])
  // One path for two methods, two actions in one path, and four flaws in one case.
  const attachment = '/app/projects/{projectId}/attachments/{attachmentId}'
  assert.deepEqual(routesOf('nasty-multistep-cookie-samesite-subpath-bola'), [
    `GET ${attachment}`,
    `PATCH ${attachment}`,
  ])
  assert.deepEqual(routesOf('go-multileaf-quota-bump-write'), [
    'PUT /api/v1/orgs/{org}/quota',
    'PUT /api/v1/orgs/{org}/billing/tier',
  ])
  assert.deepEqual(routesOf('split-multidir-4bug-fanout'), [
    'POST /depot/v3/items/import',
    'POST /depot/v3/items/{id}/edit',
    'GET /depot/v3/items/new',
    'GET /depot/v3/items',
  ])
})

test('a vulnerable run gets its key under every worker setup, a clean twin and a control under none', () => {
  // The folder name of a cell is what the viewer takes as the run's app.
  const cell = (id: string, variant: 'vulnerable' | 'clean_twin', topology: GauntletTopology) =>
    cellDirOf('', id, variant, topology).split('/').at(-1)!
  for (const id of pairs) {
    const key = keys.get(id)!
    for (const app of [id, `${id}-burn_sized`, `${id}-multi_worker`])
      assert.equal(keyFor(app), key, app)
    for (const topology of TOPOLOGIES) {
      const [vulnerable, clean] = [
        cell(id, 'vulnerable', topology),
        cell(id, 'clean_twin', topology),
      ]
      assert.equal(keyFor(vulnerable), key, vulnerable)
      assert.equal(keyFor(clean), null, clean)
    }
  }
  for (const id of controls)
    for (const topology of TOPOLOGIES)
      for (const app of [id, cell(id, 'vulnerable', topology), cell(id, 'clean_twin', topology)])
        assert.equal(keyFor(app), null, app)
})

test('no other ending is taken off a name', () => {
  const others = [
    ...['clean', 'clean-twin', 'clean_twin', 'twin', 'negative', 'negative_control', 'other'],
    ...['solo', 'burn-sized', 'multi-worker', 'burn_sized-other', 'burn_sized-multi_worker'],
  ]
  for (const id of pairs)
    for (const ending of others)
      for (const setup of ['', '-burn_sized', '-multi_worker']) {
        const app = `${id}-${ending}${setup}`
        assert.equal(keyFor(app), null, app)
      }
})

test('the export refuses a folder inside the checkout and writes nothing there', () => {
  const inside = join(ROOT, 'scripts')
  const before = readdirSync(inside)
  const { status, stderr } = runExport(inside)
  assert.notEqual(status, 0)
  assert.match(stderr, /must be apart from/)
  assert.deepEqual(readdirSync(inside), before)
})
