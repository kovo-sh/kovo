/**
 * Real-process E2E for the content-addressed per-file findings cache (`scripts/lib/static-check-file-cache.mts`):
 * spawns the actual `node scripts/run-static-checks.ts` over a fixture tree running two checks, the real
 * `scripts/check-run-scoped-state.ts --root <fixture>` and a fixture ratchet whose pure per-file scan is cached while
 * its baseline (`baseline.json`) is cross-file state read fresh. Pins: warm output is byte-identical to `--no-cache`
 * (clean and violating files), a file edit or a rule-closure edit misses and catches the new violation, a tightened
 * baseline fails behind 100% hits, a torn entry is recomputed, and an unknown mode / unpinnable rule fails closed.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const scratch = mkdtempSync(join(tmpdir(), 'kovo-static-check-file-cache-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

const VIOLATING =
  'const runLeases = new Map<string, number>()\nexport function put(id: string) { runLeases.set(id, 1) }\n'
const CLEAN = 'export const answer = 42\n'
const FIXTURE_CHECK = `import { readdirSync, readFileSync } from 'node:fs'
import { perFileFindingsCache } from './lib/static-check-file-cache.mts'
import { FLAGGED } from './helper.mts'

const cache = perFileFindingsCache(import.meta.url)
const scan = (rel: string, text: string): string[] =>
  text.split('\\n').flatMap((line, i) => (line.includes(FLAGGED) ? [\`\${rel}:\${i + 1}\`] : []))

export function main(): number {
  const allowed = JSON.parse(readFileSync('baseline.json', 'utf8')) as Record<string, number>
  let failed = 0
  for (const name of readdirSync('lib').sort()) {
    const rel = \`lib/\${name}\`
    const hits = cache.findings('fixture', rel, readFileSync(rel, 'utf8'), scan)
    console.log(\`\${rel}: \${JSON.stringify(hits)}\`)
    if (hits.length > (allowed[rel] ?? 0)) {
      failed += 1
      console.log(\`FAIL \${rel}: \${hits.length} > \${allowed[rel] ?? 0}\`)
    }
  }
  return failed === 0 ? 0 : 1
}
`

let seq = 0
function fixture(): string {
  const root = join(scratch, `t${(seq += 1)}`)
  const files: Record<string, string> = {
    'src/server/leases.ts': VIOLATING,
    'src/server/clean.ts': CLEAN,
    'lib/a.ts': 'const x = 1 // FORBIDDEN\n',
    'lib/b.ts': CLEAN,
    'baseline.json': '{ "lib/a.ts": 1 }\n',
    'scripts/helper.mts': "export const FLAGGED = 'FORBIDDEN'\n",
    'scripts/check-fixture-cached.mts': FIXTURE_CHECK,
    'specs.tsv':
      `rss\tnode\t${join(REPO, 'scripts/check-run-scoped-state.ts')}\t--root\t.\n` +
      'fixture\tnode\tscripts/check-fixture-cached.mts\n',
  }
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  mkdirSync(join(root, 'scripts/lib'))
  for (const lib of ['static-check-file-cache.mts', 'atomic-json.mts'])
    symlinkSync(join(REPO, 'scripts/lib', lib), join(root, 'scripts/lib', lib))
  return root
}

interface Run {
  readonly status: number | null
  /** Per-check output (`--log-dir`), durations normalized. */
  readonly logs: readonly [string, string]
  readonly hits: number
  readonly misses: number
  readonly corrupt: number
  readonly bypassed: number
}

function run(
  root: string,
  store: string,
  env: Readonly<Record<string, string>>,
  ...args: string[]
): Run {
  rmSync(join(root, 'logs'), { recursive: true, force: true })
  const res = spawnSync(
    process.execPath,
    [
      join(REPO, 'scripts/run-static-checks.ts'),
      '--specs',
      'specs.tsv',
      '--log-dir',
      'logs',
      ...args,
    ],
    {
      cwd: root,
      encoding: 'utf8',
      env: {
        ...process.env,
        KOVO_STATIC_CHECK_CACHE_DIR: store,
        KOVO_STATIC_CHECK_CACHE: '',
        ...env,
      },
      timeout: 60_000,
    },
  )
  const tele =
    /STATIC_CHECK_CACHE hits=(\d+) misses=(\d+) corrupt=(\d+) bypassed=(\d+) elapsed_ms=\d+\n/.exec(
      res.stderr,
    )
  assert.ok(tele, `no telemetry line:\n${res.stdout}\n${res.stderr}`)
  const log = (i: number): string =>
    readFileSync(join(root, `logs/static-${i}.log`), 'utf8').replace(/ in \d+ms/g, ' in Nms')
  const [hits, misses, corrupt, bypassed] = tele.slice(1).map(Number) as [
    number,
    number,
    number,
    number,
  ]
  return { status: res.status, logs: [log(0), log(1)], hits, misses, corrupt, bypassed }
}

test('warm hits reproduce the --no-cache report byte for byte; file and rule-closure edits re-scan and fail closed', () => {
  const root = fixture()
  const store = join(scratch, `store-${seq}`)
  const cold = run(root, store, {}, '--no-cache')
  assert.deepEqual([cold.hits, cold.misses, cold.bypassed], [0, 0, 4])
  assert.equal(
    cold.status,
    1,
    'the unregistered per-run Map in src/server/leases.ts is a new run-scoped-state violation',
  )
  assert.match(cold.logs[0], /src\/server\/leases\.ts::runLeases/)
  assert.match(cold.logs[1], /lib\/a\.ts: \["lib\/a\.ts:1"\]\nlib\/b\.ts: \[\]\n/)
  const fill = run(root, store, {})
  assert.deepEqual([fill.hits, fill.misses, fill.bypassed], [0, 4, 0])
  const warm = run(root, store, {})
  assert.deepEqual([warm.hits, warm.misses], [4, 0])
  assert.deepEqual([warm.status, warm.logs], [cold.status, cold.logs])
  assert.deepEqual(fill.logs, cold.logs)

  // File edit: only the edited files miss; their new violations are caught exactly as a cold run catches them.
  writeFileSync(join(root, 'lib/b.ts'), 'export const y = 2 // FORBIDDEN\n')
  writeFileSync(join(root, 'src/server/clean.ts'), VIOLATING.replaceAll('runLeases', 'runSlots'))
  const edited = run(root, store, {})
  assert.deepEqual([edited.hits, edited.misses], [2, 2])
  assert.match(edited.logs[0], /src\/server\/clean\.ts::runSlots/)
  assert.match(edited.logs[1], /FAIL lib\/b\.ts: 1 > 0/)
  assert.deepEqual(edited.logs, run(root, store, {}, '--no-cache').logs)

  // Rule edit: a helper the fixture check imports changes its digest, so all its entries miss (the real check hits).
  writeFileSync(join(root, 'scripts/helper.mts'), "export const FLAGGED = 'answer'\n")
  const ruleEdit = run(root, store, {})
  assert.deepEqual([ruleEdit.hits, ruleEdit.misses], [2, 2])
  assert.match(ruleEdit.logs[1], /lib\/a\.ts: \[\]\nlib\/b\.ts: \[\]\n/)
})

test('cross-file baseline stays fresh behind 100% hits; a torn entry is recomputed', () => {
  const root = fixture()
  const store = join(scratch, `store-${seq}`)
  assert.equal(run(root, store, {}).misses, 4)
  writeFileSync(join(root, 'baseline.json'), '{}\n')
  const tightened = run(root, store, {})
  assert.deepEqual([tightened.hits, tightened.misses], [4, 0])
  assert.match(tightened.logs[1], /FAIL lib\/a\.ts: 1 > 0/)
  assert.equal(tightened.status, 1)

  const entries = readdirSync(store, { recursive: true, withFileTypes: true }).filter(e =>
    e.isFile(),
  )
  assert.equal(entries.length, 4)
  for (const e of entries) writeFileSync(join(e.parentPath, e.name), '{"key":')
  const torn = run(root, store, {})
  assert.deepEqual([torn.hits, torn.misses, torn.corrupt], [0, 4, 4])
  assert.deepEqual(torn.logs, tightened.logs)
})

test('an unknown KOVO_STATIC_CHECK_CACHE mode or a non-literal dynamic import in the rule closure fails the check closed', () => {
  const root = fixture()
  const store = join(scratch, `store-${seq}`)
  const bad = run(root, store, { KOVO_STATIC_CHECK_CACHE: 'maybe' })
  assert.equal(bad.status, 1)
  assert.match(bad.logs[1], /KOVO_STATIC_CHECK_CACHE must be 'on' or 'off' \(got 'maybe'\)/)

  writeFileSync(
    join(root, 'scripts/helper.mts'),
    "export const FLAGGED = 'x'\nexport const load = (p: string) => import(p)\n",
  )
  const dynamic = run(root, store, {})
  assert.equal(dynamic.status, 1)
  assert.match(dynamic.logs[1], /non-literal dynamic import the rule digest cannot follow/)
})
