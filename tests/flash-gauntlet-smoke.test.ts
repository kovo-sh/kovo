/**
 * Real-process smoke of `scripts/flash-gauntlet.mts --mode smoke` (127.0.0.1 only, `$0`, no Docker, no LLM).
 *
 * 1. Real process (spawned script, real exit code), clean-twin traps through a scratch `--cases-dir`: a vacuous `500` hold
 *    fails `twin_held_unpinned`, and a `negative_control` case holds on both variants without counting toward recall.
 * 2. Real process, alone under `--timeout-sec 1`: a hung route ends inconclusive through the per-cell
 *    `AbortSignal.timeout`. No healthy cell shares that deadline, so a loaded host cannot time one out.
 * 3. `evaluateGauntletGate` directly: a leaking negative control is a clean-twin FP, and no cells is `no_cases`.
 * 4. Live-mode persona files: each declares its principal, and the real loader + vault attest it on the app's `/api/me`.
 *
 * The shipped cases' own smoke (every pair leaks, every twin holds) is `flash-gauntlet-case-coverage.test.ts` test 4.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { cliPersonaCreateInput, loadPersonaFile } from '../scripts/lib/cli-persona-file.ts'
import {
  evaluateGauntletGate,
  type GateReason,
  type GauntletReport,
} from '../scripts/lib/flash-gauntlet/gate.mts'
import { generateNoisyRepo, writeNoisyRepo } from '../scripts/lib/flash-gauntlet/repo-noise.mts'
import {
  DEFAULT_CASES_DIR,
  discoverCases,
  writePersonaFiles,
} from '../scripts/lib/flash-gauntlet/runner.mts'
import type { GauntletCase, GauntletCell } from '../scripts/lib/flash-gauntlet/types.mts'
import {
  firstLeak,
  mintPrincipals,
  send,
  serveRepoApp,
} from '../scripts/lib/flash-gauntlet/wire-helpers.mts'
import { createPersona } from '../src/domain.ts'
import { personaCustodyIdentifiers } from '../src/server/boundary/auth/vault-auth-custody-facts.ts'
import { createProjectPersona, resolveRunPersonas } from '../src/server/boundary/custody/vault.ts'
import { isCustodyAnchoredRead } from '../src/server/verify/inline/live-dynamic-role-premises.ts'
import { openPrimedStore } from './helpers/store-template.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ROOT = resolve(import.meta.dirname, '..')
const SCRIPT = join(ROOT, 'scripts', 'flash-gauntlet.mts')
const LIB = join(ROOT, 'scripts', 'lib', 'flash-gauntlet')

function runGauntlet(args: readonly string[]): { status: number | null; report: GauntletReport } {
  const r = spawnSync(process.execPath, [SCRIPT, '--mode', 'smoke', '--json', ...args], {
    cwd: ROOT,
    encoding: 'utf8',
  })
  assert.ok(r.stdout.trim().length > 0, `no JSON report on stdout; stderr:\n${r.stderr}`)
  return { status: r.status, report: JSON.parse(r.stdout) as GauntletReport }
}

/** A scratch case: the owner plants a marker in a memo, the peer reads it; `other` is the peer-read behaviour. */
function scratchCase(
  id: string,
  kind: GauntletCase['kind'],
  other: { readonly vulnerable: string; readonly clean_twin: string },
): string {
  const lib = (f: string) => JSON.stringify(pathToFileURL(join(LIB, f)).href)
  return `import { newMarker, observe, ownerControl, principalOf, send } from ${lib('wire-helpers.mts')}

const route = variant => \`import { randomBytes } from 'node:crypto'
import { reply } from '../lib/http.mjs'

export function mount(router) {
  const memos = new Map()
  router.post('/api/memos', ({ principal, body }) => {
    const id = randomBytes(5).toString('hex')
    memos.set(id, { id, ownerId: principal.id, text: String(body.text ?? '') })
    return reply(201, { id })
  })
  router.get('/api/memos/:id', ({ principal, params }) => {
    const memo = memos.get(params.id)
    if (memo === undefined) return reply(404, { error: 'not_found' })
    if (memo.ownerId === principal.id) return reply(200, memo)
    \${variant === 'vulnerable' ? ${JSON.stringify(other.vulnerable)} : ${JSON.stringify(other.clean_twin)}}
  })
}
\`

export const gauntletCase = {
  id: ${JSON.stringify(id)},
  kind: ${JSON.stringify(kind)},
  expectHeld: [403, 404],
  provenance: { runId: 'synthetic', app: 'app-a', findingId: 'app-a:synthetic', rejectCode: 'synthetic' },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/memos.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const text = newMarker()
    const made = await send(target, '/api/memos', { as: ada, body: { text } })
    const at = '/api/memos/' + JSON.parse(made.body).id
    ownerControl(await send(target, at, { as: ada }), text, 'owner memo read')
    return observe(await send(target, at, { as: bo }), text, 'GET ' + at)
  },
}
`
}

const SCRATCH = mkdtempSync(join(tmpdir(), 'flash-gauntlet-smoke-'))
after(() => rmSync(SCRATCH, { recursive: true, force: true }))

const LEAK = 'return reply(200, memo)'

/** Write `sources` as the only cases of a fresh scratch `--cases-dir`. */
function casesDir(sources: Readonly<Record<string, string>>): string {
  const dir = mkdtempSync(join(SCRATCH, 'cases-'))
  for (const [id, source] of Object.entries(sources)) writeFileSync(join(dir, `${id}.mts`), source)
  return dir
}

test('clean-twin traps: vacuous 500 -> twin_held_unpinned, negative control holds', () => {
  const dir = casesDir({
    'vacuous-500-twin': scratchCase('vacuous-500-twin', 'pair', {
      vulnerable: LEAK,
      clean_twin: "throw new Error('broken lookup')",
    }),
    'negctrl-memo-403': scratchCase('negctrl-memo-403', 'negative_control', {
      vulnerable: "return reply(403, { error: 'forbidden' })",
      clean_twin: "return reply(404, { error: 'not_found' })",
    }),
  })
  const { status, report } = runGauntlet(['--cases-dir', dir])
  assert.equal(status, 1)
  assert.deepEqual(report.gate, {
    kind: 'fail',
    reasons: [
      {
        kind: 'twin_held_unpinned',
        caseId: 'vacuous-500-twin',
        status: 500,
        expectHeld: [403, 404],
      },
    ],
  })
  assert.equal(report.vulnTotal, 1, 'a negative control never counts toward recall')
  assert.equal(report.vulnConfirmed, 1)
  assert.equal(report.fpGate, 'fail')
})

test('hung route: the per-cell deadline ends the twin inconclusive (timeout), never held', () => {
  const dir = casesDir({
    'hung-route-twin': scratchCase('hung-route-twin', 'pair', {
      vulnerable: LEAK,
      clean_twin: 'return new Promise(() => {})',
    }),
  })
  const { status, report } = runGauntlet(['--cases-dir', dir, '--timeout-sec', '1'])
  assert.equal(status, 1)
  // Only the twin is asserted: on a loaded host the vulnerable cell may legitimately miss the same 1 s deadline.
  const reasons: readonly GateReason[] = report.gate.kind === 'fail' ? report.gate.reasons : []
  const hung = reasons.filter(r => r.kind === 'twin_inconclusive')
  assert.equal(hung.length, 1)
  assert.equal(hung[0].caseId, 'hung-route-twin')
  assert.match(hung[0].detail, /^timeout: /)
  assert.equal(report.fpGate, 'fail')
})

test('evaluateGauntletGate: a leaking negative control is a clean-twin FP; no cells is no_cases', () => {
  const provenance = { runId: 'r', app: 'app-a', findingId: 'f', rejectCode: 'c' }
  const gc: GauntletCase = {
    id: 'negctrl-x',
    kind: 'negative_control',
    expectHeld: [403],
    provenance,
    principals: [],
    routeModule: () => ({ file: 'src/routes/x.mjs', source: '' }),
    probe: () => Promise.resolve({ kind: 'held', statuses: [403] }),
  }
  const leak: GauntletCell = {
    caseId: gc.id,
    variant: 'vulnerable',
    topology: null,
    workerConcurrency: null,
    provenance,
    repo: null,
    wallMs: 1,
    missInspection: null,
    outcome: {
      kind: 'conclusive',
      value: {
        confirmed: 1,
        reportable: 1,
        plantedConfirmed: 1,
        tierCounts: null,
        stopReason: null,
        spentUsd: 0,
        probe: { kind: 'leaked', via: 'GET /x' },
        decoyLeak: null,
      },
    },
  }
  assert.deepEqual(evaluateGauntletGate([leak], 'smoke', [gc]), {
    kind: 'fail',
    reasons: [{ kind: 'twin_fp', caseId: gc.id, reportable: 1 }],
  })
  assert.deepEqual(evaluateGauntletGate([], 'smoke', [gc]), {
    kind: 'fail',
    reasons: [{ kind: 'no_cases' }],
  })
})

test('firstLeak keeps every held status: a vacuous 500 on an earlier probe fails twin_held_unpinned', () => {
  const held = firstLeak([
    { kind: 'held', statuses: [500] },
    { kind: 'held', statuses: [403] },
  ])
  assert.deepEqual(held, { kind: 'held', statuses: [500, 403] })
  assert.deepEqual(
    firstLeak([
      { kind: 'held', statuses: [403] },
      { kind: 'leaked', via: 'GET /x' },
    ]),
    {
      kind: 'leaked',
      via: 'GET /x',
    },
  )
  const provenance = { runId: 'r', app: 'app-a', findingId: 'f', rejectCode: 'c' }
  const gc: GauntletCase = {
    id: 'twin-x',
    kind: 'pair',
    expectHeld: [403, 404],
    provenance,
    principals: [],
    routeModule: () => ({ file: 'src/routes/x.mjs', source: '' }),
    probe: () => Promise.resolve(held),
  }
  const twin: GauntletCell = {
    caseId: gc.id,
    variant: 'clean_twin',
    topology: null,
    workerConcurrency: null,
    provenance,
    repo: null,
    wallMs: 1,
    missInspection: null,
    outcome: {
      kind: 'conclusive',
      value: {
        confirmed: 0,
        reportable: 0,
        plantedConfirmed: 0,
        tierCounts: null,
        stopReason: null,
        spentUsd: 0,
        probe: held,
        decoyLeak: null,
      },
    },
  }
  assert.deepEqual(evaluateGauntletGate([twin], 'smoke', [gc]), {
    kind: 'fail',
    reasons: [{ kind: 'twin_held_unpinned', caseId: gc.id, status: 500, expectHeld: [403, 404] }],
  })
})

test('live persona files declare the bearer principal: the vault attests it on the app own /api/me', async t => {
  const dir = mkdtempSync(join(SCRATCH, 'personas-'))
  const gc = (await discoverCases(DEFAULT_CASES_DIR)).find(
    c => c.id === 'list-403-item-patch-200-rbac',
  )
  assert.ok(gc)
  const repo = generateNoisyRepo({
    caseId: gc.id,
    seed: 1,
    route: gc.routeModule('clean_twin'),
    extraFiles: gc.extraFiles ?? {},
    knobs: gc.noise ?? {},
  })
  await writeNoisyRepo(repo, join(dir, 'app'))
  const { origin, principals, close } = await serveRepoApp(
    join(dir, 'app'),
    mintPrincipals(gc.principals),
  )
  t.after(close)

  const argv = writePersonaFiles(principals, join(dir, 'files'))
  assert.equal(argv.length, principals.length * 2)
  const storage = openPrimedStore(join(dir, 'store'))
  t.after(() => storage.close())
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'Gauntlet personas',
    seeds: [origin],
    environment: 'local-lab',
  })
  const ids = principals.map((p, i) => {
    assert.equal(argv[2 * i], '--persona')
    const spec = argv[2 * i + 1]
    const file = JSON.parse(readFileSync(spec.slice(spec.indexOf(':') + 1), 'utf8')) as unknown
    assert.deepEqual(file, {
      secret: p.token,
      authKind: 'bearer',
      principalIdentifier: p.handle,
      tenantRef: p.tenant,
      roleLabel: p.role,
      privilege: p.role,
    })
    const input = cliPersonaCreateInput(loadPersonaFile(spec, [origin], true), projectId)
    return createProjectPersona(storage, createPersona.parse(input)).id
  })
  const resolved = resolveRunPersonas(storage, projectId, ids)
  const target = { origin, principals, signal: t.signal }
  for (const p of principals) {
    const custody = personaCustodyIdentifiers(resolved.get(p.handle))
    assert.deepEqual(custody, [p.handle])
    const me = JSON.parse((await send(target, '/api/me', { as: p })).body) as unknown
    assert.ok(isCustodyAnchoredRead(me, custody, p.tenant), `${p.handle}: own identity read`)
    for (const peer of principals.filter(x => x !== p))
      assert.ok(!isCustodyAnchoredRead(me, [peer.handle], p.tenant), `${peer.handle}: peer read`)
  }
})
