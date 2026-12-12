/**
 * verify-flip-gates.sh hands review-checker JSON to its summary step through files, never env vars or argv.
 *
 * A single env/argv string is capped at MAX_ARG_STRLEN (128 KiB on Linux); the post-merge review ledger outgrew it
 * (~454 KB) and every flip-gate run died with E2BIG ("Argument list too long", exit 126). Each case spawns a re-rooted
 * copy of the real runner whose `check-post-merge-review.mts` / `check-kernel-review.ts` are loopback stubs printing
 * >200 KB JSON documents, so the backstop parse path runs end to end with no suites, Docker, or network.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join, resolve } from 'node:path'
import test from 'node:test'

const ROOT = resolve(import.meta.dirname, '..')
const SCRIPT = join(ROOT, 'scripts', 'verify-flip-gates.sh')
const OVERSIZED_BYTES = 200 * 1024

const scratch: string[] = []
test.after(() => {
  for (const d of scratch) rmSync(d, { recursive: true, force: true })
})
const tempDir = (): string => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-flip-pmr-'))
  scratch.push(d)
  return d
}

type Doc = Record<string, unknown>

/** Re-rooted runner copy whose review checkers print `pmr` / `kr` verbatim and exit with the given codes. */
function fixtureRoot(pmr: Doc, pmrRc: number, kr: Doc, krRc: number): string {
  const dir = tempDir()
  mkdirSync(join(dir, 'scripts'), { recursive: true })
  mkdirSync(join(dir, 'src', 'server'), { recursive: true })
  writeFileSync(join(dir, 'scripts', 'verify-flip-gates.sh'), readFileSync(SCRIPT), { mode: 0o755 })
  const stub = (file: string, doc: Doc, rc: number): void => {
    writeFileSync(join(dir, 'scripts', `${file}.json`), JSON.stringify(doc))
    const src = `import { readFileSync } from 'node:fs'\nprocess.stdout.write(readFileSync(new URL('./${file}.json', import.meta.url)))\nprocess.exitCode = ${rc}\n`
    writeFileSync(join(dir, 'scripts', file), src)
  }
  stub('check-post-merge-review.mts', pmr, pmrRc)
  stub('check-kernel-review.ts', kr, krRc)
  return dir
}

function runFixture(
  dir: string,
  args: string[],
  envOverrides: NodeJS.ProcessEnv = {},
): { status: number | null; json: Doc | null; stderr: string; tmp: string } {
  const tmp = tempDir()
  const r = spawnSync('bash', [join(dir, 'scripts', 'verify-flip-gates.sh'), ...args], {
    cwd: dir,
    env: { ...process.env, TMPDIR: tmp, ...envOverrides },
    encoding: 'utf8',
    timeout: 30_000,
    maxBuffer: 64 * 1024 * 1024,
  })
  const lines = r.stdout.split('\n').filter(Boolean)
  let json: Doc | null = null
  try {
    json = lines.length === 1 ? (JSON.parse(lines[0]!) as Doc) : null
  } catch {
    json = null
  }
  return { status: r.status, json, stderr: r.stderr, tmp }
}

const openFinding = (i: number) => ({
  id: `pmr-${String(i).padStart(6, '0')}`,
  ruleId: 'R1',
  branch: `agents/stream-${i}`,
  file: `src/server/module-${i}.ts`,
  line: i,
  detail: 'x'.repeat(120),
})
const padding = (n: number) =>
  Array.from({ length: n }, (_, i) => ({ id: `closed-${i}`, note: 'y'.repeat(200) }))
const cleanKernel = { ok: true, open: [], closed: padding(1200), violations: [], window: 'fixture' }

test('runner never inlines review-checker JSON into env vars or argv', () => {
  const src = readFileSync(SCRIPT, 'utf8')
  assert.doesNotMatch(src, /\bFG_PMR_JSON=/, 'post-merge review JSON must not ride in an env var')
  assert.doesNotMatch(src, /\bFG_KR_JSON=/, 'kernel review JSON must not ride in an env var')
  assert.match(src, /FG_PMR_JSON_FILE="\$PMR_JSON_FILE"/)
  assert.match(src, /readFileSync\(E\.FG_PMR_JSON_FILE, 'utf8'\)/)
  assert.doesNotMatch(
    src,
    /process\.argv\[1\]\)\.passed[^\n]*"\$SUMMARY"/,
    'final verdict must not pass the summary as argv',
  )
})

test('a >200 KB clean post-merge ledger parses via file and passes the backstop (dry-run)', () => {
  const pmr = { ok: true, openP0: [], malformed: 0, closed: padding(1200) }
  assert.ok(JSON.stringify(pmr).length > OVERSIZED_BYTES)
  assert.ok(JSON.stringify(cleanKernel).length > OVERSIZED_BYTES)
  const r = runFixture(fixtureRoot(pmr, 0, cleanKernel, 0), ['--dry-run', '--layer1'])
  assert.doesNotMatch(r.stderr, /Argument list too long/)
  assert.equal(r.status, 0, r.stderr)
  const review = r.json!.postMergeReview as Doc
  assert.equal(review.checked, true)
  assert.equal(review.passed, true)
  assert.equal(review.openP0Count, 0)
  assert.equal((r.json!.kernelPostReview as Doc).passed, true)
  assert.deepEqual(readdirSync(r.tmp), [], 'checker JSON scratch dir is removed on exit')
})

test('a >200 KB ledger of open P0s fails the verdict closed without E2BIG (rescore, real exit path)', () => {
  const pmr = {
    ok: false,
    openP0: Array.from({ length: 2000 }, (_, i) => openFinding(i)),
    malformed: 0,
  }
  assert.ok(JSON.stringify(pmr).length > OVERSIZED_BYTES)
  const dir = fixtureRoot(pmr, 1, cleanKernel, 0)
  const art = tempDir()
  writeFileSync(join(art, 'exit-codes'), 'L1_RCS=\nL2_RC=\nL2_PREREQ=\n')
  const r = runFixture(dir, ['--rescore', art, '--layer1'])
  assert.doesNotMatch(r.stderr, /Argument list too long/)
  assert.equal(r.status, 1, r.stderr)
  const review = r.json!.postMergeReview as Doc
  assert.equal(review.checked, true)
  assert.equal(review.passed, false)
  assert.equal(review.openP0Count, 2000)
  assert.equal(r.json!.passed, false)
  assert.match(r.stderr, /FAIL \(artifacts:/)
  assert.deepEqual(readdirSync(r.tmp), [], 'checker JSON scratch dir is removed on exit')
})

/** Executable sh script at `path`. */
const writeExe = (path: string, body: string): void =>
  writeFileSync(path, `#!/bin/sh\n${body}\n`, { mode: 0o755 })

/**
 * PATH whose first entry is a stand-in for an old distro `/usr/bin/node` that exits 97, so the runner only
 * succeeds when it puts the mise-resolved node ahead of it. Returns the PATH and a node wrapper that records
 * each invocation in `marker` before exec'ing this test's own node.
 */
function nodePathFixture(): { sysPath: string; wrapper: (dir: string) => string; marker: string } {
  const root = tempDir()
  const sys = join(root, 'usr-bin')
  mkdirSync(sys)
  writeExe(join(sys, 'node'), 'echo v0.0.0-system; exit 97')
  const marker = join(root, 'mise-node.calls')
  const wrapper = (dir: string): string => {
    mkdirSync(dir, { recursive: true })
    writeExe(join(dir, 'node'), `echo x >> '${marker}'\nexec '${process.execPath}' "$@"`)
    return join(dir, 'node')
  }
  return { sysPath: `${sys}${delimiter}${process.env.PATH ?? ''}`, wrapper, marker }
}

const cleanPmr = { ok: true, openP0: [], malformed: 0 }
const smallKernel = { ok: true, open: [], violations: [], window: 'fixture' }

test('runner prepends $HOME/.local/share/mise/shims ahead of a system node and logs node -v', () => {
  const src = readFileSync(SCRIPT, 'utf8')
  assert.ok(
    src.indexOf('prefer_mise_node\n') < src.indexOf('command -v node >/dev/null'),
    'mise resolution runs before the node prerequisite check',
  )
  const fx = nodePathFixture()
  const home = tempDir()
  const shims = join(home, '.local', 'share', 'mise', 'shims')
  const shimNode = fx.wrapper(shims)
  const r = runFixture(fixtureRoot(cleanPmr, 0, smallKernel, 0), ['--dry-run', '--layer1'], {
    HOME: home,
    PATH: fx.sysPath,
    MISE_DATA_DIR: '',
  })
  assert.equal(r.status, 0, r.stderr)
  assert.ok(existsSync(fx.marker), 'node resolved through the mise shims dir')
  assert.match(r.stderr, new RegExp(`prepended mise shims ${shims} to PATH`))
  assert.ok(r.stderr.includes(`node: ${shimNode} ${process.version}`), r.stderr)
  assert.doesNotMatch(r.stderr, /v0\.0\.0-system/)
})

test('without a shims dir the runner prepends the `mise which node` install dir', () => {
  const fx = nodePathFixture()
  const home = tempDir()
  const installNode = fx.wrapper(join(home, 'installs', 'node', 'bin'))
  const bin = join(tempDir(), 'bin')
  mkdirSync(bin)
  writeExe(join(bin, 'mise'), `[ "$1 $2" = "which node" ] && echo '${installNode}'`)
  const r = runFixture(fixtureRoot(cleanPmr, 0, smallKernel, 0), ['--dry-run', '--layer1'], {
    HOME: home,
    PATH: `${bin}${delimiter}${fx.sysPath}`,
    MISE_DATA_DIR: '',
  })
  assert.equal(r.status, 0, r.stderr)
  assert.ok(existsSync(fx.marker), 'node resolved through `mise which node`')
  assert.ok(r.stderr.includes(`node: ${installNode} ${process.version}`), r.stderr)
})
