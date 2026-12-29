/**
 * The databases page of the guide (`kovo guide databases`): each example is a Compose file that Kovo's own check of a lab file
 * accepts, its health check asks over the network, its data is in a named volume, and the app's address names the service.
 * Nothing is started here.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { load } from 'js-yaml'
import { validateLabCompose } from '../packages/cli/src/lab-compose-validate.mjs'

const PAGES = join(import.meta.dirname, '..', 'docs', 'llms-install')
const page = readFileSync(join(PAGES, 'databases.md'), 'utf8')
const labFile = readFileSync(join(PAGES, 'lab-file.md'), 'utf8')
const PROJECT = 'kovo-lab-app-a-0123abcd'

const [intro, ...sections] = page.split(/^## /m)
const examples = new Map(
  sections.map(section => {
    const blocks = [...section.matchAll(/^```yaml\n([\s\S]*?)^```$/gm)].map(m => m[1])
    const name = section.slice(0, section.indexOf('\n'))
    assert.equal(blocks.length, 1, `${name} has one example`)
    return [name, { text: blocks[0], app: /^The app gets (.+)\.$/m.exec(section)?.[1] ?? '' }]
  }),
)

/** Where the image keeps its data; null for the one database that has no folder to keep. */
const DATA_FOLDERS = {
  MySQL: '/var/lib/mysql',
  MariaDB: '/var/lib/mysql',
  MongoDB: '/data/db',
  'SQL Server': '/var/opt/mssql',
  Oracle: '/opt/oracle/oradata',
  'Redis as the only store': '/data',
  Elasticsearch: '/usr/share/elasticsearch/data',
  OpenSearch: '/usr/share/opensearch/data',
  'DynamoDB Local': '/home/dynamodblocal/data',
  'Firestore emulator': null,
  Cassandra: '/var/lib/cassandra',
  Neo4j: '/data',
  CockroachDB: '/cockroach/cockroach-data',
}

/** Kovo's check, on what `docker compose config` makes of the example. */
function check(t, text, extra = {}) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-guide-databases-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const model = load(text)
  model.name = PROJECT
  model.networks = { default: { name: `${PROJECT}_default`, ipam: {} } }
  for (const name of Object.keys(model.volumes ?? {}))
    model.volumes[name] = { name: `${PROJECT}_${name}` }
  for (const service of Object.values(model.services)) {
    service.networks = { default: null }
    service.volumes = (service.volumes ?? []).map(volume => {
      const [source, target] = volume.split(':')
      return { type: 'volume', source, target }
    })
    Object.assign(service, extra)
  }
  const shown = '.kovo/lab.compose.yml'
  return validateLabCompose(model, { root, hostRoot: root, project: PROJECT, text, shown })
}

test('the page has one example for each database', () => {
  assert.deepEqual([...examples.keys()], Object.keys(DATA_FOLDERS))
})

for (const [name, { text, app }] of examples) {
  test(`${name}: Kovo accepts the example, and it keeps its data`, t => {
    const verdict = check(t, text)
    assert.equal(verdict.kind, 'allowed', verdict.hint)
    assert.equal(check(t, text, { privileged: true }).kind, 'refused', 'the check looks at it')

    const { services, volumes = {} } = load(text)
    assert.deepEqual(Object.keys(services), ['db'])
    const folder = DATA_FOLDERS[name]
    assert.deepEqual(services.db.volumes ?? [], folder === null ? [] : [`db-data:${folder}`])
    assert.deepEqual(Object.keys(volumes), folder === null ? [] : ['db-data'])
  })

  test(`${name}: the health check asks over the network, and the app gets the address`, () => {
    const { test: command, interval, retries } = load(text).services.db.healthcheck
    assert.deepEqual([command.length, command[0]], [2, 'CMD-SHELL'])
    assert.ok(interval && retries)
    assert.match(command[1], /127\.0\.0\.1|\$\$HOSTNAME/)
    assert.doesNotMatch(command[1], /localhost/)
    // Compose fills in a single `$` itself, so the container would never see it.
    const inContainer = command[1].replaceAll('$$', '')
    assert.doesNotMatch(inContainer, /\$/)
    const parsed = spawnSync('sh', ['-n', '-c', command[1].replaceAll('$$', '$')])
    assert.equal(parsed.status, 0, String(parsed.stderr))
    assert.match(app, /^`[A-Z0-9_]+=[^`]+`(?:, `[A-Z0-9_]+=[^`]+`)*$/)
    assert.match(app, /=db\b|\bdb[:,]/)
    assert.doesNotMatch(app, /localhost|127\.0\.0\.1/)
  })
}

test('only SQL Server asks to accept terms, and the page leaves that to the user', () => {
  const asks = [...examples].filter(([, { text }]) => /EULA|LICEN[CS]E/.test(text))
  assert.deepEqual(
    asks.map(([name]) => name),
    ['SQL Server'],
  )
  assert.match(intro.replace(/\s+/g, ' '), /only the user can decide that, so ask before you write/)
})

test('the lab-file page leads to this page and holds none of its examples', () => {
  assert.match(labFile, /`kovo guide databases`/)
  const images = [...labFile.matchAll(/^\s+image: (\S+)/gm)].map(m => m[1])
  for (const { text } of examples.values())
    assert.ok(!images.includes(load(text).services.db.image), text)
})
