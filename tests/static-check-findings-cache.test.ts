/**
 * Real-process E2E for `StaticCheckContext.findings` (the per-file findings cache on the shared static-check context):
 * spawns the actual `node scripts/run-static-checks.ts` over a fixture tree running the real
 * `scripts/check-no-arbitrary-caps.ts` and `scripts/check-no-semantic-regex.ts`. Pins: cold, warm and `--no-cache`
 * reports are byte-identical; a one-file edit misses only that file's entries; the cross-file facts each scan reads
 * (another file's exported `string` functions, a ratchet tombstone) re-key exactly the files that mention them, so a
 * warm cache never hides the verdict change. Also runs the `static-check-findings-cache` repo invariant.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const scratch = mkdtempSync(join(tmpdir(), 'kovo-static-check-findings-cache-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

const LABELS = 'export function label(id: string): string {\n  return id\n}\n'
const FILES: Readonly<Record<string, string>> = {
  'src/server/labels.ts': LABELS,
  // `label(..)` is a string (cross-file fact), so its `.slice(0, 8)` is not an ARBITRARY-SLICE hit.
  'src/server/use.ts':
    "import { label } from './labels.ts'\nexport const short = (id: string) => label(id).slice(0, 8)\n" +
    'const MAX_ROWS = 50\nexport const rows = MAX_ROWS\n',
  'src/server/engine/roles.ts': 'export const ROLE_RE = /admin|owner/\n',
  'src/server/legacy.ts': 'export const legacyHook = 1\n',
  'scripts/tool.ts': 'const RETRY_LIMIT = 3\nexport const n = RETRY_LIMIT\n',
  'scripts/arbitrary-caps-baseline.json': '{ "version": 1, "files": {} }\n',
  'scripts/semantic-regex-ratchet.json': '{ "version": 1, "tombstones": [], "files": {} }\n',
  'specs.tsv':
    `caps\tnode\t${join(REPO, 'scripts/check-no-arbitrary-caps.ts')}\t--root\t.\n` +
    `semantic\tnode\t${join(REPO, 'scripts/check-no-semantic-regex.ts')}\t--root\t.\n`,
}

let seq = 0
function fixture(): { root: string; store: string } {
  const root = join(scratch, `t${(seq += 1)}`)
  for (const [rel, text] of Object.entries(FILES)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return { root, store: join(scratch, `store-${seq}`) }
}

interface Run {
  readonly status: number | null
  /** Per-check output (`--log-dir`), durations normalized. */
  readonly logs: readonly [string, string]
  readonly hits: number
  readonly misses: number
}

function run(root: string, store: string, ...args: string[]): Run {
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
        KOVO_GATE_BASE_REF: '',
      },
      timeout: 60_000,
    },
  )
  const tele =
    /STATIC_CHECK_CACHE hits=(\d+) misses=(\d+) corrupt=\d+ bypassed=\d+ elapsed_ms=\d+\n/.exec(
      res.stderr,
    )
  assert.ok(tele, `no telemetry line:\n${res.stdout}\n${res.stderr}`)
  const log = (i: number): string =>
    readFileSync(join(root, `logs/static-${i}.log`), 'utf8').replace(/\d+ms/g, 'Nms')
  return {
    status: res.status,
    logs: [log(0), log(1)],
    hits: Number(tele[1]),
    misses: Number(tele[2]),
  }
}

// Store entries per full run: 4 string-function scans (src/server) + 5 rule scans (4 src/server + 1 scripts) + 4 semantic.
const ENTRIES = 13

test('cold, warm and --no-cache reports are byte-identical; a one-file edit misses only that file', () => {
  const { root, store } = fixture()
  const off = run(root, store, '--no-cache')
  assert.equal(off.status, 1, 'empty baselines: every hit is a ratchet violation')
  assert.match(off.logs[0], /src\/server\/use\.ts:3 \[COUNT-CAP-CONST\]/)
  assert.match(off.logs[0], /scripts\/tool\.ts:1 \[COUNT-CAP-CONST\]/)
  assert.doesNotMatch(off.logs[0], /ARBITRARY-SLICE/)
  assert.match(off.logs[1], /src\/server\/engine\/roles\.ts:1 \[NO-SEMANTIC-REGEX\]/)

  const cold = run(root, store)
  assert.deepEqual([cold.hits, cold.misses], [0, ENTRIES])
  const warm = run(root, store)
  assert.deepEqual([warm.hits, warm.misses], [ENTRIES, 0])
  assert.deepEqual([cold.status, cold.logs], [off.status, off.logs])
  assert.deepEqual([warm.status, warm.logs], [off.status, off.logs])

  writeFileSync(
    join(root, 'src/server/legacy.ts'),
    'export const legacyHook = 1\nconst MAX_HOOKS = 4\n',
  )
  const edited = run(root, store)
  assert.deepEqual(
    [edited.hits, edited.misses],
    [ENTRIES - 3, 3],
    'string-functions + rule scan + semantic',
  )
  assert.match(edited.logs[0], /src\/server\/legacy\.ts:2 \[COUNT-CAP-CONST\]/)
  assert.deepEqual(edited.logs, run(root, store, '--no-cache').logs)
})

test("cross-file facts re-key only the files that mention them: a sibling's string return type, a tombstone", () => {
  const { root, store } = fixture()
  assert.equal(run(root, store).misses, ENTRIES)

  // `label` loses its `: string` return type: use.ts is byte-unchanged, yet its slice becomes a hit.
  writeFileSync(join(root, 'src/server/labels.ts'), LABELS.replace('): string {', ') {'))
  const retyped = run(root, store)
  // labels.ts: string-functions + rule scan + semantic; use.ts: rule scan (its mentioned global names changed).
  assert.deepEqual([retyped.hits, retyped.misses], [ENTRIES - 4, 4])
  assert.match(retyped.logs[0], /src\/server\/use\.ts:2 \[ARBITRARY-SLICE\]/)
  assert.deepEqual(retyped.logs, run(root, store, '--no-cache').logs)

  // A new tombstone misses only the file whose text mentions it; the warm run still reports the violation.
  const ratchet = {
    version: 1,
    tombstones: [{ identifier: 'legacyHook', reason: 'retired' }],
    files: {},
  }
  writeFileSync(join(root, 'scripts/semantic-regex-ratchet.json'), JSON.stringify(ratchet))
  const tombstoned = run(root, store)
  assert.deepEqual([tombstoned.hits, tombstoned.misses], [ENTRIES - 1, 1])
  assert.match(tombstoned.logs[1], /legacy\.ts:1 \[TOMBSTONE\] retired identifier 'legacyHook'/)
  assert.deepEqual(tombstoned.logs, run(root, store, '--no-cache').logs)
})

test('the static-check-findings-cache invariant holds on this checkout', () => {
  const res = spawnSync(
    process.execPath,
    [join(REPO, 'scripts/check-repo-invariants.mts'), '--only', 'static-check-findings-cache'],
    { cwd: REPO, encoding: 'utf8', timeout: 60_000 },
  )
  assert.equal(res.status, 0, `${res.stdout}${res.stderr}`)
})
