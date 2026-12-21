/**
 * Emulate compatibility probe: result typing and the generated table (`scripts/emulate-compat/table.mts`), plus the
 * runner's `--render` mode spawned as a real process. Recorded fixture results only: no Docker, no network.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import {
  cell,
  countsByService,
  describeResult,
  parseResult,
  parseRun,
  renderMarkdown,
} from '../scripts/emulate-compat/table.mts'

const ROOT = resolve(import.meta.dirname, '..')
const RUNNER = join(ROOT, 'scripts', 'emulate-compat', 'run.mts')
const FIXTURE = join(ROOT, 'tests', 'fixtures', 'emulate-compat', 'recorded-results.json')
const readJson = path => JSON.parse(readFileSync(path, 'utf8'))
const recorded = () => readJson(FIXTURE)

test('recorded probe results parse into the result union and count per service', () => {
  const run = parseRun(recorded())
  assert.equal(run.emulate, '0.15.0')
  assert.deepEqual(Object.fromEntries(countsByService(run)), {
    github: { works: 1, differs: 1, missing: 0, unsafe: 0 },
    stripe: { works: 0, differs: 2, missing: 2, unsafe: 0 },
    clerk: { works: 1, differs: 0, missing: 1, unsafe: 1 },
  })
})

test('each result kind carries exactly its own fields', () => {
  assert.deepEqual(parseResult({ kind: 'works' }, 'r'), { kind: 'works' })
  assert.deepEqual(parseResult({ kind: 'missing', route: 'GET /v1/x', fixable: 'no' }, 'r'), {
    kind: 'missing',
    route: 'GET /v1/x',
    fixable: 'no',
  })
  assert.throws(
    () => parseResult({ kind: 'works', detail: 'stray' }, 'r'),
    /has fields \{detail,kind\}, expected \{kind\}/,
  )
  assert.throws(
    () => parseResult({ kind: 'differs', detail: 'x' }, 'r'),
    /expected \{detail,fixable,kind\}/,
  )
  assert.throws(
    () => parseResult({ kind: 'unsafe', detail: 'x', fixable: 'maybe' }, 'r'),
    /yes, no or unknown/,
  )
  assert.throws(
    () => parseResult({ kind: 'missing', route: ' ', fixable: 'no' }, 'r'),
    /route must be a non-empty string/,
  )
  assert.throws(
    () => parseResult({ kind: 'broken' }, 'r'),
    /kind must be one of works, differs, missing, unsafe/,
  )
})

test('a malformed run fails closed instead of producing a partial table', () => {
  const run = recorded()
  assert.throws(() => parseRun({ ...run, records: [] }), /records must be a non-empty array/)
  assert.throws(
    () => parseRun({ ...run, records: [run.records[0], run.records[0]] }),
    /duplicates github/,
  )
  assert.throws(() => parseRun({ ...run, emulate: '' }), /emulate must be a non-empty string/)
  const bad = structuredClone(run)
  bad.records[3].result.kind = 'skipped'
  assert.throws(() => parseRun(bad), /records\[3\]\.result\.kind/)
})

/** A rendered table with its column padding stripped (`| a | b |`, empty cells as `|  |`). */
const unpadded = md =>
  md
    .replace(/(\S) +\|/g, '$1 |')
    .replace(/\| +(\S)/g, '| $1')
    .replace(/\| +(?=\|)/g, '|  ')

test('the table lists the three known pressure-test gaps as differs, missing or unsafe', () => {
  const md = unpadded(renderMarkdown(parseRun(recorded())))
  const row = (service, call) =>
    md.split('\n').find(line => line.startsWith(`| ${service} | ${cell(call)} |`))
  assert.match(
    row('github', 'oauth code exchange (client_secret_basic)'),
    /\| differs \| .*answered 401.* \| yes \|$/,
  )
  assert.match(row('github', 'oauth code exchange (client_secret_post)'), /\| works \|  \|  \|$/)
  assert.match(
    row('stripe', 'expand[] on retrieve (prices.retrieve expand product)'),
    /\| differs \| expand: \['product'\] ignored/,
  )
  assert.match(
    row('stripe', 'seeded recurring price keeps recurring'),
    /\| differs \| .*type=one_time/,
  )
  assert.match(
    row('stripe', 'subscriptions.create'),
    /\| missing \| no POST \/v1\/subscriptions \| no \|$/,
  )
  assert.match(
    row('stripe', 'billingPortal.sessions.create'),
    /\| missing \| no POST \/v1\/billing_portal\/sessions \|/,
  )
  assert.match(
    row('clerk', 'Frontend API /v1/client (browser widgets)'),
    /\| missing \| no GET \/v1\/client \(Frontend API\) \|/,
  )
  assert.match(
    row('clerk', 'auth: made-up secret key refused'),
    /\| unsafe \| GET \/v1\/users accepted a credential/,
  )
  assert.match(md, /\| clerk \| 1 \| 0 \| 1 \| 1 \|/)
  assert.match(md, /\| \*\*total\*\* \| 2 \| 3 \| 3 \| 1 \|/)
})

test('table cells stay on one line and never break the column layout', () => {
  assert.equal(cell('a | b\nc'), 'a \\| b c')
  const run = parseRun({
    emulate: '0.15.0',
    clients: { emulate: '0.15.0' },
    records: [
      {
        service: 'x',
        call: 'a|b',
        result: { kind: 'differs', detail: 'p | q\nr', fixable: 'unknown' },
      },
    ],
  })
  const row = renderMarkdown(run)
    .split('\n')
    .find(line => /^\| x +\| a/.test(line))
  assert.equal(row?.replace(/ +/g, ' '), '| x | a\\|b | differs | p \\| q r | unknown |')
  assert.deepEqual(describeResult({ kind: 'works' }), { detail: '', fixable: '' })
})

test('run.mts --render regenerates the table from recorded results as a real process', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-emulate-compat-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const out = join(dir, 'table.md')
  const ok = spawnSync(process.execPath, [RUNNER, '--render', FIXTURE, '--out', out], {
    encoding: 'utf8',
  })
  assert.equal(ok.status, 0, ok.stderr)
  assert.equal(readFileSync(out, 'utf8'), renderMarkdown(parseRun(recorded())))
  assert.match(ok.stdout, /^clerk +works 1 {2}differs 0 {2}missing 1 {2}unsafe 1$/m)

  const broken = join(dir, 'broken.json')
  writeFileSync(
    broken,
    JSON.stringify({
      ...recorded(),
      records: [{ service: 's', call: 'c', result: { kind: 'nope' } }],
    }),
  )
  const failed = spawnSync(
    process.execPath,
    [RUNNER, '--render', broken, '--out', join(dir, 'never.md')],
    { encoding: 'utf8' },
  )
  assert.equal(failed.status, 1)
  assert.match(failed.stderr, /records\[0\]\.result\.kind must be one of/)

  const usage = spawnSync(process.execPath, [RUNNER, '--render'], { encoding: 'utf8' })
  assert.equal(usage.status, 8)
  assert.match(usage.stderr, /^usage: node scripts\/emulate-compat\/run\.mts/)
})

test('the committed docs/emulate-compat.md is generated from the committed results.json', () => {
  const run = parseRun(readJson(join(ROOT, 'scripts', 'emulate-compat', 'results.json')))
  assert.equal(readFileSync(join(ROOT, 'docs', 'emulate-compat.md'), 'utf8'), renderMarkdown(run))
})
