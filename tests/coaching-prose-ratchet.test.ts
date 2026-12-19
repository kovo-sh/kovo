import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript-v6'

const REPO = fileURLToPath(new URL('..', import.meta.url))
const SCRIPT = join(REPO, 'scripts', 'check-coaching-prose-ratchet.mts')
const CENSUS = join(REPO, 'scripts', 'agent-friction-census.mts')
const BASELINE = join(REPO, 'scripts', 'coaching-prose-baseline.json')

interface RatchetJson {
  kind: 'pass' | 'growth'
  ok: boolean
  delta: number
  deltas: string[]
  baseline: { bytes: number; lines: number }
  current: { bytes: number; lines: number }
}

function runNode(script: string, args: string[], cwd = REPO) {
  const env: NodeJS.ProcessEnv = { ...process.env, NODE_TEST_CONTEXT: '' }
  delete env['KOVO_GATE_BASE_REF']
  const r = spawnSync(process.execPath, [script, ...args], {
    cwd,
    env,
    encoding: 'utf8',
    timeout: 4_000,
  })
  assert.ifError(r.error)
  return r
}

/** Temp scan root with a baseline measured from its copies of the coaching files. */
function fixtureRoot(t: TestContext): { root: string; files: string[] } {
  const root = mkdtempSync(join(tmpdir(), 'kovo-coaching-prose-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const baseline = JSON.parse(readFileSync(BASELINE, 'utf8')) as { files: Record<string, unknown> }
  const files = Object.keys(baseline.files)
  for (const rel of files) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    copyFileSync(join(REPO, rel), join(root, rel))
  }
  const init = runNode(SCRIPT, ['--root', root, '--write-baseline'], root)
  assert.equal(init.status, 0, init.stderr)
  return { root, files }
}

/** Rewrite the first multi-word string literal of `path` through the TS AST (no text search). */
function editFirstProseLiteral(path: string, replace: (literal: ts.StringLiteral) => string) {
  const text = readFileSync(path, 'utf8')
  const sf = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  let found: ts.StringLiteral | null = null
  const visit = (node: ts.Node): void => {
    if (found) return
    if (ts.isStringLiteral(node) && node.text.includes(' ') && !ts.isImportDeclaration(node.parent))
      found = node
    else ts.forEachChild(node, visit)
  }
  visit(sf)
  assert.ok(found, `no prose literal in ${path}`)
  const lit: ts.StringLiteral = found
  writeFileSync(path, text.slice(0, lit.getStart(sf)) + replace(lit) + text.slice(lit.getEnd()))
}

function ratchetJson(root: string): { status: number | null; out: RatchetJson } {
  const r = runNode(SCRIPT, ['--root', root, '--json'], root)
  return { status: r.status, out: JSON.parse(r.stdout) as RatchetJson }
}

test('the committed coaching-prose baseline passes on the current tree', () => {
  const r = runNode(SCRIPT, [])
  assert.equal(r.status, 0, r.stderr)
  assert.ok(r.stdout.startsWith('PASS coaching-prose ratchet:'), r.stdout)
  const j = runNode(SCRIPT, ['--json'])
  assert.equal(j.status, 0, j.stderr)
  const out = JSON.parse(j.stdout) as RatchetJson
  assert.equal(out.kind, 'pass')
  assert.ok(out.current.bytes <= out.baseline.bytes)
})

test('growing a coaching string literal trips the ratchet with a per-file delta', t => {
  const { root, files } = fixtureRoot(t)
  const target = files[0]!
  const before = ratchetJson(root)
  assert.equal(before.status, 0)
  assert.deepEqual(before.out.deltas, [])
  editFirstProseLiteral(join(root, target), lit =>
    JSON.stringify(`${lit.text} plus appended coaching`),
  )
  const { status, out } = ratchetJson(root)
  assert.equal(status, 1)
  assert.equal(out.kind, 'growth')
  assert.equal(out.delta, ' plus appended coaching'.length)
  assert.deepEqual(out.deltas.length, 1)
  assert.ok(out.deltas[0]!.startsWith(`${target}: +${out.delta} bytes`), out.deltas[0])
  const human = runNode(SCRIPT, ['--root', root], root)
  assert.equal(human.status, 1)
  assert.ok(human.stderr.includes('FAIL coaching-prose ratchet'), human.stderr)
  const raise = runNode(SCRIPT, ['--root', root, '--write-baseline'], root)
  assert.equal(raise.status, 1, 'write-baseline must never raise the allowance')
})

test('deleting a coaching string literal passes with a negative delta and tightens', t => {
  const { root, files } = fixtureRoot(t)
  const target = files[files.length - 1]!
  let removed = 0
  editFirstProseLiteral(join(root, target), lit => {
    removed = Buffer.byteLength(lit.text, 'utf8')
    return "''"
  })
  const { status, out } = ratchetJson(root)
  assert.equal(status, 0)
  assert.equal(out.kind, 'pass')
  assert.equal(out.delta, -removed)
  assert.ok(out.delta < 0)
  assert.equal(runNode(SCRIPT, ['--root', root, '--write-baseline'], root).status, 0)
  assert.equal(ratchetJson(root).out.delta, 0)
})

test('a corrupt baseline or a missing measured file fails closed with exit 2', t => {
  const { root, files } = fixtureRoot(t)
  const baseline = join(root, 'scripts', 'coaching-prose-baseline.json')
  const good = readFileSync(baseline, 'utf8')
  const parsed = JSON.parse(good) as { totalProseBytes: number }
  writeFileSync(
    baseline,
    JSON.stringify({ ...parsed, totalProseBytes: parsed.totalProseBytes + 1 }),
  )
  assert.equal(runNode(SCRIPT, ['--root', root], root).status, 2)
  writeFileSync(baseline, good)
  rmSync(join(root, files[0]!))
  const missing = runNode(SCRIPT, ['--root', root], root)
  assert.equal(missing.status, 2)
  assert.ok(missing.stderr.includes('COACHING_PROSE_FILES'), missing.stderr)
})

test('the friction census reports coaching prose vs baseline beside median proves/app', t => {
  const home = mkdtempSync(join(tmpdir(), 'kovo-coaching-census-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const outJson = join(home, 'census.json')
  const outMd = join(home, 'census.md')
  const r = runNode(CENSUS, [
    '--runs-dir',
    join(home, 'runs'),
    '--out-md',
    outMd,
    '--out-json',
    outJson,
  ])
  assert.equal(r.status, 0, r.stderr)
  const census = JSON.parse(readFileSync(outJson, 'utf8')) as {
    coachingProse: { kind: string; bytes: number; baselineBytes: number; delta: number }
  }
  const ratchet = JSON.parse(runNode(SCRIPT, ['--json']).stdout) as RatchetJson
  assert.deepEqual(
    {
      kind: census.coachingProse.kind,
      bytes: census.coachingProse.bytes,
      baselineBytes: census.coachingProse.baselineBytes,
      delta: census.coachingProse.delta,
    },
    {
      kind: 'measured',
      bytes: ratchet.current.bytes,
      baselineBytes: ratchet.baseline.bytes,
      delta: ratchet.delta,
    },
  )
  const line = readFileSync(outMd, 'utf8')
    .split('\n')
    .find(l => l.startsWith('- Coaching prose '))
  assert.ok(line, 'census markdown carries the coaching-prose line')
  assert.ok(
    line.includes(`${ratchet.current.bytes} B vs baseline ${ratchet.baseline.bytes} B`),
    line,
  )
  assert.ok(line.includes('proves/app · top friction rate'), line)
})
