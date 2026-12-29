/**
 * `notCovered` in `.kovo/lab.json`: a service of the app that the lab does not have, with one word why. The ready result, the ready
 * message and the scan's report in the repo name it as untested, where they named only what Kovo runs itself before. Real boot,
 * restart, message and export on a fake engine and temp dirs.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { readLabManifest } from '../packages/cli/src/lab-repo-config.mjs'
import { exportRunToRepo } from '../packages/cli/src/run-export.mjs'
import { booted, MANIFEST } from './helpers/lab-supabase-booted.mjs'

const NOT_COVERED = [
  { name: 'WhatsApp', why: 'off' },
  { name: 'Algolia search', why: 'unsupported' },
]
const RUN = '33333333-3333-4333-8333-333333333333'
const PROJECT = '11111111-1111-4111-8111-111111111111'

test('a boot and a restart both name each service the lab leaves out, and why', async t => {
  const { ready, restore } = await booted(t, { ...MANIFEST, notCovered: NOT_COVERED })
  for (const result of [ready, await restore()]) {
    assert.equal(result.kind, 'ready', JSON.stringify(result))
    const named = result.vendors.filter(v => v.use === 'not_covered')
    assert.deepEqual(
      named.map(v => [v.vendor, v.untested, v.note]),
      [
        ['WhatsApp', ['WhatsApp'], 'WhatsApp is not in the lab (off), so untested'],
        [
          'Algolia search',
          ['Algolia search'],
          'Algolia search is not in the lab (unsupported), so untested',
        ],
      ],
    )
  }
})

function repo(t, manifest) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-uncovered-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const path = join(root, 'app-a')
  mkdirSync(join(path, '.kovo'), { recursive: true })
  writeFileSync(join(path, '.kovo', 'lab.json'), manifest)
  return { home: join(root, 'home'), path }
}

test('an entry without a name or with more than one word is refused, naming it', t => {
  for (const [notCovered, why] of [
    ['WhatsApp', /`notCovered` to be an array/],
    [[{ why: 'off' }], /notCovered\[0\] needs a `name`/],
    [[NOT_COVERED[0], { name: 'Algolia' }], /notCovered\[1\]\.why must be one word/],
    [[{ name: 'Algolia', why: 'no stand-in' }], /notCovered\[0\]\.why must be one word/],
    [[NOT_COVERED[0], NOT_COVERED[0]], /notCovered lists WhatsApp twice/],
  ]) {
    const read = readLabManifest(repo(t, JSON.stringify({ notCovered })).path)
    assert.equal(read.kind, 'invalid')
    assert.match(read.reason, why)
  }
  assert.deepEqual(readLabManifest(repo(t, '{}').path).notCovered, [])
})

/** The readable report of a scan of `projectId`, for a repo whose lab is `PROJECT`. */
async function report(t, manifest, projectId = PROJECT) {
  const { home, path } = repo(t, manifest)
  mkdirSync(join(home, 'labs'), { recursive: true })
  const record = {
    projectId: PROJECT,
    origin: 'http://app-a-web:3000',
    restore: null,
    hostPorts: [],
  }
  writeFileSync(join(home, 'labs', `${labProjectName(path)}.json`), JSON.stringify(record), {
    mode: 0o600,
  })
  const written = await exportRunToRepo({
    live: { kind: 'given', findings: [], sourceOnly: 0 },
    reproductions: { kind: 'given', found: [] },
    ...{ home, cwd: path, nowMs: 0, endedAt: null, reportable: [], sarifContent: '{}' },
    ...{ repo: { kind: 'flag', repo: path }, dashboardUrl: 'http://127.0.0.1:8000' },
    runData: { run: { id: RUN, projectId }, findings: [] },
  })
  assert.equal(written.kind, 'written', JSON.stringify(written))
  const read = name => readFileSync(join(written.dir, name), 'utf8')
  return { text: read('report.md'), run: JSON.parse(read('run.json')) }
}

test("the scan's report names them as not tested", async t => {
  const { text, run } = await report(t, JSON.stringify({ notCovered: NOT_COVERED }))
  assert.match(
    text,
    /## Not tested\n\n.*\n\n- WhatsApp \(off\)\n- Algolia search \(unsupported\)\n/,
  )
  assert.deepEqual(run.notCovered, NOT_COVERED)
})

test('the report says when it cannot tell, and says nothing of an app that this lab is not', async t => {
  const broken = await report(t, '{')
  assert.match(
    broken.text,
    /could not read which services the lab leaves out: \.kovo\/lab\.json is not valid JSON/,
  )
  assert.equal(broken.run.notCovered, null)
  const listed = JSON.stringify({ notCovered: NOT_COVERED })
  const other = await report(t, listed, PROJECT.replaceAll('1', '2'))
  assert.doesNotMatch(other.text, /Not tested|WhatsApp/)
  assert.doesNotMatch((await report(t, '{}')).text, /Not tested/)
})
