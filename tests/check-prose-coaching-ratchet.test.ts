import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { main } from '../scripts/check-prose-coaching-ratchet.mts'
import { gateStaticSpecs } from '../scripts/lib/pre-enqueue-static-ratchets.mts'
import { dataFileRoute } from '../scripts/lib/test-impact.ts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const SCRIPT = 'scripts/check-prose-coaching-ratchet.mts'
const BASELINE = 'scripts/prose-coaching-baseline.json'
const PROVE = 'src/server/verify/coding-prove'
const SWARM = 'src/server/engine/coding-swarm'
const FROZEN = PROVE + '/prove-next-move.ts'

function runCurrentTree() {
  const result = spawnSync(process.execPath, [join(ROOT, SCRIPT)], {
    cwd: ROOT,
    env: { ...process.env, KOVO_GATE_BASE_REF: '' },
    encoding: 'utf8',
    // No inner wall-clock cap: the TS program build is load-sensitive (~2s idle, >4s on a busy gate host);
    // the fast-test runner's per-file watchdog is the single bound on a hung child.
  })
  assert.ifError(result.error)
  return result
}

function fixture(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-prose-check-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  mkdirSync(join(root, 'scripts'))
  function write(file: string, text: string) {
    const path = join(root, file)
    mkdirSync(dirname(path), { recursive: true })
    writeFileSync(path, text)
  }
  function check(...args: string[]) {
    let stderr = ''
    const out = t.mock.method(process.stdout, 'write', () => true)
    const err = t.mock.method(process.stderr, 'write', (text: string) => {
      stderr += text
      return true
    })
    try {
      return { status: main(['--root', root, ...args]), stderr }
    } finally {
      out.mock.restore()
      err.mock.restore()
    }
  }
  function baseline() {
    const result = check('--write-baseline')
    assert.equal(result.status, 0, result.stderr)
  }
  return { root, write, check, baseline }
}

test('the current tree passes and both gate entry points use the new checker', () => {
  const result = runCurrentTree()
  assert.equal(result.status, 0, result.stderr)
  assert.match(result.stdout, /frozen lines=\d+/)
  const specs = gateStaticSpecs(ROOT, 'HEAD', (cmd, args, env, timeout) =>
    spawnSync(cmd, args, { cwd: ROOT, env: { ...process.env, ...env }, timeout, encoding: 'utf8' }),
  )
  assert.equal(specs.kind, 'conclusive')
  assert.equal(specs.value.filter(spec => spec.script === SCRIPT).length, 1)
  assert.equal(
    specs.value.some(spec => spec.script === 'scripts/check-coaching-prose-ratchet.mts'),
    false,
  )
  // The baseline's derived data route traces it through its reader (the checker, naming it by path), which this
  // suite imports; the real-graph selection is pinned once in tests/scripts-json-selector-coverage.test.ts.
  assert.equal(dataFileRoute(BASELINE)?.mode, 'referrers')
  assert.ok(readFileSync(join(ROOT, SCRIPT), 'utf8').includes(`'${BASELINE}'`))
  // A ratchet baseline routes through its readers only, never escalating the train to a full run.
  assert.notEqual(dataFileRoute(BASELINE)?.mode, 'full')
})

test('the five rules detect folded and short prose, discriminants, typed catalog copies, and witness debt', t => {
  const { root, write, check, baseline } = fixture(t)
  write(
    'src/server/verify/leads/reject-codes/sample.ts',
    `
    interface OracleRejectCodes { readonly host: Readonly<Record<string, string>> }
    const host = { sample_missing: 'classification' }
    export const sample: OracleRejectCodes = { host }
  `,
  )
  write(
    PROVE + '/catalog.ts',
    `
    export type ProveOobCarrier = 'channel_a' | 'channel_b'
    export type PersonaPairing = 'pair_a' | 'pair_b'
    const primary: Record<ProveOobCarrier, number> = { channel_a: 1, channel_b: 2 }
    const anotherInThisFile: Record<ProveOobCarrier, number> = { channel_a: 3, channel_b: 4 }
    export const settled = { confirmed: false, witness: { kind: 'typed_fact', facts: [] } }
    export const machine = { sample_missing: 'code_only' }
    export const closed = { displayLabel: 'display label' }
    export function unrelated(input: string) {
      if (input === 'unregistered') return 'display label'
    }
  `,
  )
  baseline()
  const initial = JSON.parse(readFileSync(join(root, BASELINE), 'utf8')) as {
    rules: Record<string, string[]>
  }
  assert.equal(Object.values(initial.rules).flat().length, 0)
  write(
    SWARM + '/delta.ts',
    String.raw`
    import type { ProveOobCarrier as Channel, PersonaPairing as Pair } from '../../verify/coding-prove/catalog.ts'
    type Keys = Channel
    type ProseIndex = { [key: string]: string }
    type ProveRejectionDiff = { label: string }
    const copy: Readonly<Partial<Record<Keys, number>>> = { channel_b: 2 }
    const folded = { ['sample_' + 'missing']: ('a' + ' ') + 'b' }
    const dict: ProseIndex = { a: 'a\tb' }
    const frozenDict: Readonly<Record<string, string>> = Object.freeze({ a: 'a b' })
    const MINT_CONTRACT = { a: { label: 'a b' } }
    const diff: ProveRejectionDiff = { label: 'a b' }
    function onCode(code: string) {
      if (code === 'sample_missing') return 'a' + ' b'
    }
    function onPair(pair: Pair) {
      switch (pair) {
        case 'pair_a': return { label: 'a b' }
        default: return 'b c'
      }
    }
    const fallback = { kind: 'kernel_reason_only' }
    const missing = { confirmed: false, witness: 'a b' }
    const empty = { kind: 'rejected', witness: {} }
  `,
  )
  const result = check()
  assert.equal(result.status, 1, result.stderr)
  const detections = new Map<string, string[]>()
  for (const line of result.stderr.trimEnd().split('\n').slice(1)) {
    const [rule, site] = line.split(' ', 2)
    if (!rule || !site) continue
    const sites = detections.get(rule) ?? []
    sites.push(site.split('#')[1] ?? '')
    detections.set(rule, sites)
  }
  assert.deepEqual(
    [...detections].map(([rule, sites]) => [rule, sites.length]),
    [
      ['reject-code-prose-map', 1],
      ['open-prose-dictionary', 4],
      ['reject-code-prose-branch', 3],
      ['duplicate-catalog-owner', 3],
      ['kernel-reason-only-emitter', 3],
    ],
  )
  assert.ok(detections.get('duplicate-catalog-owner')?.includes('copy/ProveOobCarrier'))
  assert.match(result.stderr, /#fallback\/kernel_reason_only/)
  assert.match(result.stderr, /#missing\/missing-witness/)
  assert.match(result.stderr, /#empty\/missing-witness/)
})

test('same-count replacements fail while identity-preserving moves within a file pass', t => {
  const { write, check, baseline } = fixture(t)
  const path = PROVE + '/maps.ts'
  const declaration = (name: string, key: string) =>
    `const ${name}: Record<string, string> = {${key}: 'a b'}\n`
  write(path, declaration('original', 'first'))
  baseline()
  write(path, '\n\n' + declaration('original', 'first'))
  assert.equal(check().status, 0)
  write(path, declaration('original', 'other'))
  const delta = check('--write-baseline')
  assert.equal(delta.status, 1, delta.stderr)
  assert.match(delta.stderr, /open-prose-dictionary .*#original\/other@/)
  write(path, declaration('replacement', 'first'))
  const replacement = check()
  assert.equal(replacement.status, 1, replacement.stderr)
  assert.match(replacement.stderr, /open-prose-dictionary .*#replacement\/first@/)
})

test('the Wave 0 freeze catches same-line prose edits and line growth and allows deletion', t => {
  const { root, write, check, baseline } = fixture(t)
  write(FROZEN, "export const message = 'a b'\n")
  baseline()
  write(FROZEN, "export const message = 'b c'\n")
  const newProse = check()
  assert.equal(newProse.status, 1, newProse.stderr)
  assert.match(newProse.stderr, /prove-next-move\.ts prose freeze message@/)
  write(FROZEN, "export const message = 'a b'\n\n")
  const extraLine = check()
  assert.equal(extraLine.status, 1, extraLine.stderr)
  assert.match(extraLine.stderr, /prove-next-move\.ts line freeze 1 -> 2/)
  rmSync(join(root, FROZEN))
  baseline()
  const current = JSON.parse(readFileSync(join(root, BASELINE), 'utf8')) as { freeze: unknown }
  assert.deepEqual(current.freeze, { lines: 0, prose: [] })
})
