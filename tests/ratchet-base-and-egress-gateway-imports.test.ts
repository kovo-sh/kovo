/**
 * Real-process guards for two gate blind spots:
 *   - WS-20-EGRESS (`scripts/check-boundaries-fast.ts`) counts named `egress*` imports from the MOVED gateway module
 *     (`boundary/egress/gateway.ts`, resolved relative to the importer through the move ledger).
 *   - `scripts/check-no-semantic-regex.ts` and `scripts/check-architecture-ratchets.ts` refuse a committed baseline that
 *     raises an allowance (or drops a semantic tombstone) relative to `KOVO_GATE_BASE_REF`
 *     (`scripts/lib/ratchet-base-compare.ts`), while ledger-recorded file moves keep their conserved mass.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const BOUNDARIES = join(REPO_ROOT, 'scripts', 'check-boundaries-fast.ts')
const SEMANTIC = join(REPO_ROOT, 'scripts', 'check-no-semantic-regex.ts')
const ARCH = join(REPO_ROOT, 'scripts', 'check-architecture-ratchets.ts')

// Scratch repos never contain the gate's base commit, and git must not follow an outer repo's GIT_* overrides.
const CLEAN_ENV: NodeJS.ProcessEnv = Object.fromEntries(
  Object.entries(process.env).filter(([k]) => k !== 'KOVO_GATE_BASE_REF' && !k.startsWith('GIT_')),
)

const GATEWAY_MOVE = {
  version: 1,
  moves: [
    {
      from: 'src/server/egress-gateway.ts',
      to: 'src/server/boundary/egress/gateway.ts',
      kind: 'move',
      wave: 'W1',
      shimExpiresWave: 'W4-D',
    },
  ],
}

function scratch(t: { after: (fn: () => void) => void }, files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-ratchet-base-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  put(root, files)
  return root
}

function put(root: string, files: Record<string, string>): void {
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
}

function git(root: string, ...args: string[]): void {
  const identity = [
    '-c',
    'user.name=ratchet',
    '-c',
    'user.email=ratchet@example.invalid',
    '-c',
    'commit.gpgsign=false',
  ]
  const r = spawnSync('git', [...identity, ...args], {
    cwd: root,
    env: CLEAN_ENV,
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
}

function commitAll(root: string, message: string): void {
  git(root, 'add', '-A')
  git(root, 'commit', '-q', '--no-verify', '-m', message)
}

function run(script: string, root: string, baseRef?: string): { code: number | null; out: string } {
  const env = baseRef === undefined ? CLEAN_ENV : { ...CLEAN_ENV, KOVO_GATE_BASE_REF: baseRef }
  const r = spawnSync(process.execPath, [script, '--root', root], { env, encoding: 'utf8' })
  return { code: r.status, out: `${r.stdout}${r.stderr}` }
}

test('WS-20-EGRESS counts named egress* imports from the moved gateway module (CLI, ledger-resolved)', t => {
  const root = scratch(t, {
    'scripts/path-moves.json': JSON.stringify(GATEWAY_MOVE),
    'src/server/boundary/egress/gateway.ts':
      'export async function egressFetch(u: string) { return u }\n',
    'src/server/x.ts':
      "import { egressFetch } from './boundary/egress/gateway.ts'\nexport const go = (u: string) => egressFetch(u)\n",
    'src/server/types-only.ts':
      "import { type egressFetch } from './boundary/egress/gateway.ts'\nexport type F = typeof egressFetch\n",
    'src/server/other.ts':
      "import { egressFetch } from './vendor/gateway.ts'\nexport const go = egressFetch\n",
    'src/server/vendor/gateway.ts': 'export const egressFetch = 1\n',
  })
  const r = spawnSync(process.execPath, [BOUNDARIES, '--root', root, '--json'], {
    env: CLEAN_ENV,
    encoding: 'utf8',
  })
  assert.equal(r.status, 1, r.stderr)
  const report = JSON.parse(r.stdout) as {
    violations: Array<{ invariant: string; file: string; line: number }>
  }
  assert.deepEqual(
    report.violations.map(v => `${v.invariant} ${v.file}:${v.line}`),
    ['WS-20-EGRESS src/server/x.ts:1'],
    'only the value import resolving to the gateway lineage counts (type-only and unrelated `gateway.ts` modules do not)',
  )
})

const SEMANTIC_HIT = 'export const R = /\\b(?:admin|owner)\\b/i\n'
const semanticRatchet = (
  files: Record<string, Record<string, number>>,
  tombstones = [{ identifier: 'retiredThing', reason: 'gone' }],
) => JSON.stringify({ version: 1, tombstones, files })

test('semantic-regex ratchet refuses a branch that raises its own allowance or drops a tombstone vs KOVO_GATE_BASE_REF', t => {
  const root = scratch(t, {
    'src/server/a.ts': SEMANTIC_HIT,
    'scripts/semantic-regex-ratchet.json': semanticRatchet({ 'a.ts': { 'NO-SEMANTIC-REGEX': 1 } }),
  })
  git(root, 'init', '-q')
  commitAll(root, 'base')
  git(root, 'tag', 'base')
  assert.equal(run(SEMANTIC, root, 'base').code, 0)

  put(root, {
    'src/server/b.ts': SEMANTIC_HIT,
    'scripts/semantic-regex-ratchet.json': semanticRatchet({
      'a.ts': { 'NO-SEMANTIC-REGEX': 1 },
      'b.ts': { 'NO-SEMANTIC-REGEX': 1 },
    }),
  })
  commitAll(root, 'inflate')
  assert.equal(
    run(SEMANTIC, root).code,
    0,
    'without a base ref the self-raised baseline passes (the blind spot)',
  )
  const raised = run(SEMANTIC, root, 'base')
  assert.equal(raised.code, 1, raised.out)
  assert.match(
    raised.out,
    /baseline raised above base: NO-SEMANTIC-REGEX src\/server\/b\.ts 0 -> 1/,
  )

  put(root, {
    'src/server/b.ts': 'export const B = 1\n',
    'scripts/semantic-regex-ratchet.json': semanticRatchet(
      { 'a.ts': { 'NO-SEMANTIC-REGEX': 1 } },
      [],
    ),
  })
  commitAll(root, 'drop tombstone')
  const dropped = run(SEMANTIC, root, 'base')
  assert.equal(dropped.code, 1, dropped.out)
  assert.match(dropped.out, /tombstone 'retiredThing' removed/)

  assert.equal(run(SEMANTIC, root, 'no-such-ref').code, 2, 'an unresolvable base ref fails closed')
})

test('semantic-regex ratchet keeps conserved mass across a ledger-recorded file move', t => {
  const root = scratch(t, {
    'src/server/egress-gateway.ts': SEMANTIC_HIT,
    'scripts/semantic-regex-ratchet.json': semanticRatchet({
      'egress-gateway.ts': { 'NO-SEMANTIC-REGEX': 1 },
    }),
  })
  git(root, 'init', '-q')
  commitAll(root, 'base')
  git(root, 'tag', 'base')
  rmSync(join(root, 'src/server/egress-gateway.ts'))
  put(root, {
    'src/server/boundary/egress/gateway.ts': SEMANTIC_HIT,
    'scripts/path-moves.json': JSON.stringify(GATEWAY_MOVE),
    'scripts/semantic-regex-ratchet.json': semanticRatchet({
      'boundary/egress/gateway.ts': { 'NO-SEMANTIC-REGEX': 1 },
    }),
  })
  commitAll(root, 'move')
  const moved = run(SEMANTIC, root, 'base')
  assert.equal(moved.code, 0, moved.out)
})

const ARCH_SEAM =
  'export interface V9Option7ExecutionSeam { a: number }\nexport interface RunGraph { b: number }\n'
const archBaseline = (envReads: Record<string, number>) =>
  `${JSON.stringify({
    version: 1,
    compositionRoot: {},
    optionalDeps: { V9Option7ExecutionSeam: 0, RunGraph: 0 },
    toolNameSets: {},
    envReads,
    envDefaults: {},
  })}\n`

test('architecture ratchets refuse a branch that raises its own allowance vs KOVO_GATE_BASE_REF; non-git roots skip', t => {
  const root = scratch(t, {
    'src/server/core/seam.ts': ARCH_SEAM,
    'src/server/core/plain.ts':
      'export const read = (): string | undefined => process.env.KOVO_X\n',
    'scripts/architecture-ratchets-baseline.json': archBaseline({ 'src/server/core/plain.ts': 1 }),
  })
  assert.equal(
    run(ARCH, root, 'base').code,
    0,
    'a non-git scan root has no base commit and is not compared',
  )
  git(root, 'init', '-q')
  commitAll(root, 'base')
  git(root, 'tag', 'base')
  assert.equal(run(ARCH, root, 'base').code, 0)

  put(root, {
    'src/server/core/plain.ts':
      'export const read = (): string | undefined => process.env.KOVO_X ?? process.env.KOVO_Y\n',
    'scripts/architecture-ratchets-baseline.json': archBaseline({ 'src/server/core/plain.ts': 2 }),
  })
  commitAll(root, 'inflate')
  assert.equal(
    run(ARCH, root).code,
    0,
    'without a base ref the self-raised baseline passes (the blind spot)',
  )
  const raised = run(ARCH, root, 'base')
  assert.equal(raised.code, 1, raised.out)
  assert.match(
    raised.out,
    /baseline raised above base: envReads src\/server\/core\/plain\.ts 1 -> 2/,
  )

  rmSync(join(root, 'scripts/architecture-ratchets-baseline.json'))
  commitAll(root, 'delete baseline')
  assert.equal(run(ARCH, root, 'base').code, 1, 'a deleted baseline still fails (missing baseline)')
})
