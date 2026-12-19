/**
 * Static guard: runnable code under `scripts/` and `src/server/` must never hardcode an `OpenRouter`
 * provider-filter default (`profileFilter = 'OpenRouter'`, `['--profile-filter', 'OpenRouter']`,
 * `--profile-filter OpenRouter` in a command template). Provider choice belongs to the operator
 * (an explicit `--profile-filter <substr>` CLI override or the enabled model profiles), never to a
 * baked-in default that silently pins every run to one provider.
 *
 * Pure comment lines (`//`, `/*`, `*`, `#`) are ignored; strings and templates on code lines are
 * scanned. UI presets (`src/components/`, `src/routes/`, `src/domain.ts`), tests, and docs are out
 * of scope. One `git grep --untracked` (tracked + untracked, non-ignored files) narrows the tree to
 * files containing the provider token before any per-line regex work, keeping the scan under 20ms; a
 * git failure fails the test instead of passing on an empty candidate list.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { extname, join, resolve, sep } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const SCAN_ROOTS = ['scripts', 'src/server']
const SKIPPED_PREFIXES = ['tests/', 'src/components/', 'src/routes/']
const SKIPPED_FILES = new Set(['src/domain.ts'])
const SCANNED_EXTENSIONS = new Set(['.ts', '.mts', '.js', '.mjs', '.sh'])
const PROVIDER_TOKEN = 'OpenRouter'

const HARDCODED_DEFAULT_PATTERNS: ReadonlyArray<{ id: string; re: RegExp }> = [
  { id: 'profileFilter-literal-default', re: /profileFilter\s*[:=]\s*['"`]OpenRouter['"`]/ },
  {
    id: 'profileFilter-nullish-default',
    re: /profileFilter\s*(?:\?\?|\|\|)\s*['"`]OpenRouter['"`]/,
  },
  { id: 'argv-pair-default', re: /['"`]--profile-filter['"`]\s*,\s*['"`]OpenRouter['"`]/ },
  { id: 'cli-template-default', re: /--profile-filter[=\s]+['"]?OpenRouter\b/ },
]

type Hit = { file: string; line: number; pattern: string; excerpt: string }

function isPureCommentLine(line: string): boolean {
  const t = line.trimStart()
  return t.startsWith('//') || t.startsWith('/*') || t.startsWith('*') || t.startsWith('#')
}

function isScannedPath(rel: string): boolean {
  const posix = rel.split(sep).join('/')
  if (!SCANNED_EXTENSIONS.has(extname(posix))) return false
  if (SKIPPED_FILES.has(posix)) return false
  if (SKIPPED_PREFIXES.some(p => posix.startsWith(p))) return false
  return SCAN_ROOTS.some(root => posix.startsWith(`${root}/`))
}

function scanSource(text: string, file: string): Hit[] {
  if (!text.includes(PROVIDER_TOKEN)) return []
  const hits: Hit[] = []
  const lines = text.split('\n')
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i]!
    if (!line.includes(PROVIDER_TOKEN) || isPureCommentLine(line)) continue
    for (const { id, re } of HARDCODED_DEFAULT_PATTERNS) {
      if (re.test(line))
        hits.push({ file, line: i + 1, pattern: id, excerpt: line.trim().slice(0, 160) })
    }
  }
  return hits
}

/** NUL-separated repo-relative paths from a git listing command under the scan roots (fails closed). */
function gitPaths(args: string[]): string[] {
  const res = spawnSync('git', [args[0]!, '-z', ...args.slice(1), '--', ...SCAN_ROOTS], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
  })
  // `git grep` exits 1 when nothing matches; anything else (no git, not a repo, bad args) is an error.
  assert.ok(
    res.status === 0 || res.status === 1,
    `git ${args[0]} failed (status ${res.status}): ${res.stderr}`,
  )
  return res.stdout.split('\0').filter(Boolean).filter(isScannedPath)
}

describe('no hardcoded OpenRouter provider-filter default', () => {
  test('scripts/ and src/server/ carry no hardcoded OpenRouter profile-filter default', () => {
    const inScope = gitPaths(['ls-files', '--cached', '--others', '--exclude-standard'])
    assert.ok(
      inScope.length > 100,
      `expected to scan the repo tree, found only ${inScope.length} file(s)`,
    )
    const candidates = gitPaths(['grep', '--untracked', '-l', '-I', '-F', '-e', PROVIDER_TOKEN])
    const hits = candidates.flatMap(rel =>
      scanSource(readFileSync(join(REPO_ROOT, rel), 'utf8'), rel),
    )
    const report = hits.map(h => `${h.file}:${h.line}: [${h.pattern}] ${h.excerpt}`).join('\n')
    assert.equal(
      hits.length,
      0,
      `hardcoded OpenRouter provider-filter default(s); take the filter from an explicit --profile-filter ` +
        `<substr> override or the enabled model profiles instead:\n${report}`,
    )
  })

  test('self-test: catches synthetic hardcoded defaults with file:line diagnostics', () => {
    const caught: Array<[string, string, string]> = [
      ['scripts/a.ts', "const profileFilter = 'OpenRouter'", 'profileFilter-literal-default'],
      [
        'scripts/a.ts',
        'function run({ profileFilter = "OpenRouter" } = {}) {}',
        'profileFilter-literal-default',
      ],
      [
        'scripts/a.mjs',
        "const opts = { profileFilter: 'OpenRouter', reset: false }",
        'profileFilter-literal-default',
      ],
      [
        'src/server/a.ts',
        "const filter = opts.profileFilter ?? 'OpenRouter'",
        'profileFilter-nullish-default',
      ],
      [
        'scripts/a.ts',
        "spawn('kovo-bench', ['run', '--profile-filter', 'OpenRouter'])",
        'argv-pair-default',
      ],
      [
        'scripts/a.sh',
        'npx kovo-bench run --suite mechanism-kit --profile-filter OpenRouter',
        'cli-template-default',
      ],
      [
        'scripts/a.sh',
        'CMD="kovo-bench run --profile-filter=\'OpenRouter\'"',
        'cli-template-default',
      ],
      [
        'src/server/a.ts',
        'const cmd = `kovo-bench run --profile-filter "OpenRouter" --mode agentic`',
        'cli-template-default',
      ],
    ]
    for (const [file, snippet, pattern] of caught) {
      const hits = scanSource(`// header\n${snippet}\n`, file)
      assert.ok(
        hits.some(h => h.pattern === pattern && h.file === file && h.line === 2),
        `expected ${pattern} at ${file}:2 for: ${snippet}`,
      )
    }
  })

  test('self-test: allows explicit overrides, comments, comparisons, and UI presets', () => {
    const allowed: Array<[string, string]> = [
      ['scripts/a.ts', "else if (a === '--profile-filter') opts.profileFilter = val()"],
      ['scripts/a.ts', "...(opts.profileFilter ? ['--profile-filter', opts.profileFilter] : []),"],
      ['scripts/a.mjs', '  [--playback-cassettes <dir>] [--profile-filter <substr>] [--reset]`'],
      ['scripts/a.sh', 'kovo-bench run --profile-filter "$PROFILE_FILTER" --mode agentic'],
      ['scripts/a.sh', '# e.g. kovo-bench run --profile-filter OpenRouter --mode agentic'],
      ['scripts/a.ts', '// operators pass --profile-filter OpenRouter explicitly'],
      ['scripts/a.ts', " * @example profileFilter: 'OpenRouter'"],
      ['scripts/a.ts', "/* profileFilter = 'OpenRouter' */"],
      ['src/server/a.ts', "if (profile.provider === 'OpenRouter') return 'openrouter'"],
      ['src/server/a.ts', "const matches = profileFilter === 'OpenRouter'"],
      [
        'src/server/a.ts',
        "const PRESET = { label: 'OpenRouter', baseUrl: 'https://openrouter.ai/api/v1' }",
      ],
    ]
    for (const [file, snippet] of allowed) {
      assert.deepEqual(scanSource(`${snippet}\n`, file), [], `unexpected hit for: ${snippet}`)
    }
  })

  test('self-test: scope covers runnable scripts/ and src/server/ code only', () => {
    for (const rel of [
      'scripts/a.ts',
      'scripts/sub/b.mts',
      'scripts/c.js',
      'scripts/d.mjs',
      'scripts/e.sh',
      'src/server/x/y.ts',
    ]) {
      assert.equal(isScannedPath(rel), true, rel)
    }
    for (const rel of [
      'tests/a.test.ts',
      'src/components/Settings.tsx',
      'src/components/presets.ts',
      'src/routes/settings.ts',
      'src/domain.ts',
      'scripts/README.md',
      'scripts/data.json',
      'src/shared/a.ts',
    ]) {
      assert.equal(isScannedPath(rel), false, rel)
    }
  })
})
