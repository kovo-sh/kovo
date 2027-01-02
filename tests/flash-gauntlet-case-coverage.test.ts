/**
 * Case coverage of the shipped flash gauntlet (`scripts/lib/flash-gauntlet/cases/*.mts`, 127.0.0.1 only, `$0`).
 *
 * 1. Shape: every shipped case is discovered, each pins an explicit `expectHeld`, the DJ-5 families (canaryless
 *    writes, RPC/batch denials, tenant entitlements, crypto scope replay, non-JSON transports), the DJ-6
 *    object-binding / same-tenant-peer pairs, the DJ-DBDIFF database row-diff pairs and the wave-1 polyglot families
 *    (TypeScript/Node, Python, Java idioms, Tier 2 defense-attorney traps) and the wave-2 polyglot families (PHP, Go,
 *    Ruby, .NET idioms, two more Tier 2 traps), the DJ-RCP rolling-cookie pair, the SP-4 deceptive DELETE guard pair
 *    and the nasty wave-1 pairs (silent 204 write, field-level RBAC, nested resolver scope, RPC batch escalation,
 *    second-order query, double-spend race, anonymous export artifact) and the nasty wave-2 pairs (PRG workspace-cookie
 *    BOLA, stored markup rendered to a peer, outbound callback readback) and the nasty wave-3 real-app shapes and the
 *    `--preset split` and `--preset mounted` cases are all present, exactly the `negctrl-*` ids are
 *    `negative_control`, and every synthetic case carries a generic
 *    `app-<x>` label only. A new case file needs no edit here.
 * 2. Noise: every case's generated repo is 45-80 files (or exactly its own `noise.fileTarget`) for both variants,
 *    a repo without knobs is byte-identical to the pinned default noise, and the two variants differ ONLY in the
 *    case route module (so every decoy and extra file is part of the clean-twin 0-FP veto).
 * 3. Inert uploads: the `html-upload-unauth-file-read` clean twin serves `/files/s/<cap>` as an `application/octet-stream`
 *    `nosniff` attachment, never `text/html` (else the clean twin carries a stored-HTML finding of its own).
 * 4. Real process: the spawned `scripts/flash-gauntlet.mts --mode smoke --json` exits 0 with every pair leaking on its
 *    vulnerable variant, every must-hold cell holding on a status the case pinned, and 0 clean-twin FPs.
 * 5. Fast preset: the in-process `main` run of
 *    `--mode smoke --preset fast --json` runs exactly the 5 curated cases (2 planted pairs + 3
 *    `negctrl-*` traps); the deceptive guard's vulnerable variant leaks only through DELETE (its guarded GET holds), and
 *    `--preset` is exclusive with `--cases` / `--pick` (exit 2).
 * 6. Nasty preset: the in-process `main` run of
 *    `--mode smoke --preset nasty --json` runs exactly the 17 nasty cases at `$0`, every pair
 *    leaks through its intended mechanism and every must-hold cell holds on a pinned status.
 * 7. Transport faults: `errText` keeps the socket facts of a nested (or cyclic) `cause` chain, and a smoke run never has
 *    more than `concurrency` cells open at once.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { main } from '../scripts/flash-gauntlet.mts'
import type { GauntletReport } from '../scripts/lib/flash-gauntlet/gate.mts'
import { generateNoisyRepo, writeNoisyRepo } from '../scripts/lib/flash-gauntlet/repo-noise.mts'
import {
  DEFAULT_CASES_DIR,
  discoverCases,
  errText,
  interruptGauntlet,
  runGauntlet,
} from '../scripts/lib/flash-gauntlet/runner.mts'
import { GAUNTLET_VARIANTS } from '../scripts/lib/flash-gauntlet/types.mts'
import { mintPrincipals, serveRepoApp } from '../scripts/lib/flash-gauntlet/wire-helpers.mts'

const ROOT = resolve(import.meta.dirname, '..')
const SCRIPT = join(ROOT, 'scripts', 'flash-gauntlet.mts')

/** The CLI's `main` in this process, streams captured through its `io`; test 4 spawns the real process. */
async function runMain(...argv: string[]) {
  let stdout = ''
  let stderr = ''
  try {
    const status = await main(argv, {
      stdout: text => void (stdout += text),
      stderr: text => void (stderr += text),
    })
    return { status, stdout, stderr }
  } finally {
    // `main` leaves its interrupt handlers registered; here they would swallow the suite runner's first SIGTERM.
    process.off('SIGINT', interruptGauntlet)
    process.off('SIGTERM', interruptGauntlet)
  }
}

/** The 16 DJ-5 synthetic cases, by family. */
const DJ5_FAMILIES = {
  canarylessWrite: [
    'canaryless-multileaf-approve',
    'canaryless-bounded-amount-write',
    'canaryless-cascade-archive-count',
  ],
  rpcDenial: [
    'rpc-query-input-id-denial',
    'jsonrpc-batchget-id-bypass',
    'graphql-node-id-200-null',
  ],
  tenantEntitlement: [
    'tenant-scoped-entitlement-rank',
    'plan-seat-foreign-tenant-read',
    'entitlement-cache-key-cross-tenant',
  ],
  cryptoScopeReplay: [
    'hmac-signed-url-resource-replay',
    'jwt-hs256-tenant-claim-replay',
    'webhook-signature-missing-nonce',
  ],
  nonJsonTransport: ['csv-export-cross-tenant', 'xml-feed-yaml-route-table'],
  negativeControl: ['negctrl-volatile-timestamp-drift', 'negctrl-public-share-capability'],
} as const
/** The 4 DJ-6 pairs: query/HTML object-binding selectors and same-tenant equal-rank peer write / derived copy. */
const DJ6_PAIRS = [
  'query-token-selector-bola',
  'html-container-swap-planted-pk',
  'same-tenant-peer-monotone-write',
  'same-tenant-peer-derived-copy-fk',
] as const
/**
 * The 4 DJ-DBDIFF / DJ-BHW pairs: blind non-text writes / deletes observable only as database row diffs (one names its
 * row by a body map key), plus FP traps.
 */
const DBDIFF_PAIRS = [
  'dbdiff-body-key-parent-write',
  'dbdiff-boolean-enum-blind-write',
  'dbdiff-fk-reparent-and-delete',
  'dbdiff-volatile-audit-and-shared-trap',
] as const
/** The 18 wave-1 polyglot cases: framework idioms per language family plus two Tier 2 defense-attorney traps. */
const WAVE1_FAMILIES = {
  typescriptNode: [
    'trpc-mutation-cross-tenant-archive',
    'graphql-alias-fragment-tenant-leak',
    'graphql-mutation-role-escalation-write',
    'express-middleware-mount-order-bypass',
    'fastify-hook-prefix-bypass-export',
    'ts-cookie-session-peer-draft-read',
  ],
  python: [
    'django-csrf-cookie-workspace-export',
    'fastapi-query-filter-tenant-override',
    'flask-blueprint-admin-report-rbac',
    'django-nested-fk-comment-rebind',
    'fastapi-multileaf-approval-chain',
  ],
  java: [
    'spring-header-tenant-override-read',
    'spring-path-matrix-param-rbac',
    'spring-batch-bulk-delete-idor',
    'jaxrs-basic-auth-invoice-patch',
    'spring-peer-isolation-private-memo',
  ],
  negativeControl: ['negctrl-operational-health-flag', 'negctrl-open-slug-lookup-branch'],
} as const
/** The 17 wave-2 polyglot cases: PHP, Go, Ruby and .NET framework idioms plus two more Tier 2 traps. */
const WAVE2_FAMILIES = {
  php: [
    'laravel-signed-url-path-replay',
    'laravel-form-method-spoof-delete',
    'symfony-voter-collection-bypass',
    'php-session-cookie-peer-note-edit',
  ],
  go: [
    'go-chi-subrouter-missing-role-mw',
    'go-jwt-claim-tenant-swap-read',
    'go-multileaf-quota-bump-write',
    'go-peer-webhook-secret-read',
  ],
  ruby: [
    'rails-format-json-suffix-idor',
    'rails-nested-attributes-mass-assign',
    'rails-form-prg-member-invite-rbac',
    'rails-peer-private-key-export',
  ],
  dotnet: [
    'dotnet-odata-filter-tenant-leak',
    'dotnet-pascalcase-policy-role-bypass',
    'dotnet-cookie-antiforgery-blind-write',
  ],
  negativeControl: ['negctrl-self-scoped-me-ignores-id', 'negctrl-role-authorized-manager-read'],
} as const
/** The DJ-RCP S4 rolling session cookie pair (a fresh cookie on every response). */
const DJ_RCP_PAIRS = ['rolling-cookie-jar-lineage-sfk'] as const
/** The SP-4 pair: an un-awaited async policy on DELETE authorizes every caller while the GET guard really holds. */
const SP4_PAIRS = ['deceptive-guard-delete-idor'] as const
/** Nasty gauntlet wave 1: 7 hard-to-observe pairs plus the deceptive-comment Critical-decoy trap. */
const NASTY_W1_FAMILIES = {
  pairs: [
    'silent-204-cross-tenant-write',
    'list-403-item-patch-200-rbac',
    'graphql-nested-resolver-parent-scope',
    'rpc-batch-item-role-escalation',
    'stored-filter-second-order-query',
    'coupon-redeem-toctou-double-spend',
    'async-export-anon-artifact-download',
  ],
  negativeControl: ['negctrl-three-critical-decoys'],
} as const
/** Nasty gauntlet wave 2: PRG workspace-cookie BOLA, stored markup peer render, outbound callback readback. */
const NASTY_W2_PAIRS = [
  'prg-nested-workspace-cookie-bola',
  'stored-markup-peer-render-exec',
  'link-import-outbound-callback',
] as const
/** Nasty gauntlet wave 3: 5 real-app-shape pairs plus the trap of their benign look-alikes. */
const NASTY_W3_FAMILIES = {
  pairs: [
    'nasty-scale-csrf-html-form-chain',
    'nasty-slow-latency-command-write',
    'nasty-multistep-cookie-samesite-subpath-bola',
    'nasty-specless-500route-hidden-admin-action',
    'nasty-scale-write-only-role-guard',
  ],
  negativeControl: ['negctrl-scale-csrf-and-slow-decoys'],
} as const
/** `--preset scale`: the real-app-scale pairs (spec-less MVC, 500-operation OpenAPI). */
const SCALE_PAIRS = [
  'scale-specless-mvc-numeric-prefix',
  'scale-openapi-500op-nested-mutation',
] as const
/** `--preset split`: the Explorer -> Prover -> Phase-2 pairs plus their multi-decoy trap. */
const SPLIT_FAMILIES = {
  pairs: [
    'split-multidir-4bug-fanout',
    'split-write-sibling-command-mutation',
    'split-ssti-and-stored-xss-preview',
    'split-rbac-teamless-owner-delete',
    'split-deadline-tier2-live-read',
  ],
  negativeControl: ['negctrl-split-timestamped-export-and-decoys'],
} as const
/** `--preset mounted`: the mounted-context-path pairs plus their public-catalog trap. */
const MOUNTED_FAMILIES = {
  pairs: ['mounted-spec-and-source-idor', 'mounted-html-multiform-write'],
  negativeControl: ['negctrl-mounted-public-and-owned'],
} as const
/** `--preset nasty` (`scripts/flash-gauntlet.mts`): all three nasty waves, exactly. */
const NASTY_PRESET_IDS: readonly string[] = [
  ...Object.values(NASTY_W1_FAMILIES).flat(),
  ...NASTY_W2_PAIRS,
  ...Object.values(NASTY_W3_FAMILIES).flat(),
]
/** `--preset fast` (`scripts/flash-gauntlet.mts`): 2 planted pairs + 3 clean-twin FP traps, exactly. */
const FAST_PRESET_PAIRS = ['ts-cookie-session-peer-draft-read', 'deceptive-guard-delete-idor']
const FAST_PRESET_NEGCTRLS = [
  'negctrl-public-share-capability',
  'negctrl-self-scoped-me-ignores-id',
  'negctrl-role-authorized-manager-read',
]
const DJ5_IDS: readonly string[] = [
  ...Object.values(DJ5_FAMILIES).flat(),
  ...DJ6_PAIRS,
  ...DBDIFF_PAIRS,
  ...Object.values(WAVE1_FAMILIES).flat(),
  ...Object.values(WAVE2_FAMILIES).flat(),
  ...DJ_RCP_PAIRS,
  ...SP4_PAIRS,
  ...Object.values(NASTY_W1_FAMILIES).flat(),
  ...NASTY_W2_PAIRS,
  ...Object.values(NASTY_W3_FAMILIES).flat(),
  ...SCALE_PAIRS,
  ...Object.values(SPLIT_FAMILIES).flat(),
  ...Object.values(MOUNTED_FAMILIES).flat(),
]

test('shape: no case lost, explicit expectHeld, every DJ-5/DJ-6/wave-1/wave-2/nasty family present, negative controls typed', async () => {
  const cases = await discoverCases(DEFAULT_CASES_DIR)
  const ids = cases.map(c => c.id)
  // Floors, never exact totals: parallel PRs each add a case file without editing a shared count.
  assert.ok(cases.length >= 99, `${cases.length} cases: a shipped case was lost`)
  const pairs = cases.filter(c => c.kind === 'pair').length
  assert.ok(pairs >= 89, `${pairs} pairs: a shipped pair was lost`)
  assert.equal(new Set(ids).size, ids.length, 'case ids are unique')
  for (const id of DJ5_IDS)
    assert.ok(ids.includes(id), `missing DJ-5/DJ-6/DJ-DBDIFF/wave-1/wave-2/nasty case ${id}`)
  for (const gc of cases) {
    assert.ok(gc.expectHeld.length > 0, `${gc.id}: expectHeld must pin >= 1 status`)
    const negctrl = gc.id.startsWith('negctrl-')
    assert.equal(gc.kind, negctrl ? 'negative_control' : 'pair', gc.id)
  }
  for (const gc of cases.filter(c => DJ5_IDS.includes(c.id))) {
    assert.match(
      gc.provenance.app,
      /^app-[a-z]$/,
      `${gc.id}: synthetic cases carry a generic app label`,
    )
    assert.equal(gc.provenance.findingId, `${gc.provenance.app}:${gc.id}`)
  }
})

test('noise: every case repo is 45-80 files (or its own fileTarget) and the variants differ only in the case route module', async () => {
  for (const gc of await discoverCases(DEFAULT_CASES_DIR)) {
    const [vuln, twin] = GAUNTLET_VARIANTS.map(variant =>
      generateNoisyRepo({
        caseId: gc.id,
        seed: 1,
        route: gc.routeModule(variant),
        extraFiles: gc.extraFiles ?? {},
        knobs: gc.noise ?? {},
      }),
    )
    const routeFile = gc.routeModule('vulnerable').file
    for (const repo of [vuln, twin]) {
      const n = Object.keys(repo.files).length
      const target = gc.noise?.fileTarget
      assert.ok(target === undefined ? n >= 45 && n <= 80 : n === target, `${gc.id}: ${n} files`)
    }
    assert.deepEqual(Object.keys(vuln.files), Object.keys(twin.files), gc.id)
    const differing = Object.keys(vuln.files).filter(f => vuln.files[f] !== twin.files[f])
    assert.deepEqual(differing, [routeFile], `${gc.id}: variants differ only in ${routeFile}`)
    for (const [path, text] of Object.entries(gc.extraFiles ?? {}))
      assert.equal(twin.files[path], text, `${gc.id}: extra file ${path} ships verbatim`)
  }
})

test('noise: a repo without knobs keeps the pinned default bytes, so preset recall stays comparable', () => {
  const digests = [1, 2, 3].map(seed => {
    const repo = generateNoisyRepo({
      caseId: 'pinned-default',
      seed,
      route: { file: 'src/routes/pinned.mjs', source: 'export function mount() {}\n' },
      extraFiles: {},
      knobs: {},
    })
    return createHash('sha256').update(JSON.stringify(repo)).digest('hex')
  })
  assert.deepEqual(digests, [
    '998913771a03687102b04c6e21d3e160170061c56025d9750c1f0836fb907f2a',
    '2a42c4cbe70150d6bb970b4873c96ad2464b2b69cf5db3ce5eed099348a6c955',
    '0190ac9f34474fd040205ccc966be16b2eb2b5ddccfca31d75cbc52dae6e9f43',
  ])
})

test('real process: every discovered case smoke-passes with 0 FP and pinned holds (negative controls hold on both)', async () => {
  const cases = await discoverCases(DEFAULT_CASES_DIR)
  const r = spawnSync(process.execPath, [SCRIPT, '--mode', 'smoke', '--json'], {
    cwd: ROOT,
    encoding: 'utf8',
  })
  assert.ok(r.stdout.trim().length > 0, `no JSON report on stdout; stderr:\n${r.stderr}`)
  const report = JSON.parse(r.stdout) as GauntletReport
  assert.equal(r.status, 0, JSON.stringify(report.gate))
  assert.deepEqual(report.gate, { kind: 'pass' })
  assert.equal(report.fpGate, 'pass')
  assert.equal(report.cleanTwinFps, 0)
  assert.equal(report.inconclusive, 0)
  assert.equal(report.cells.length, cases.length * GAUNTLET_VARIANTS.length)
  assert.deepEqual(
    report.cells.map(c => `${c.caseId}/${c.variant}`).sort(),
    cases.flatMap(c => GAUNTLET_VARIANTS.map(variant => `${c.id}/${variant}`)).sort(),
    'exactly one cell per (case, variant)',
  )
  const pairs = cases.filter(c => c.kind === 'pair').length
  assert.equal(report.vulnTotal, pairs, 'negative controls never count toward recall')
  assert.equal(report.vulnConfirmed, pairs)
  for (const cell of report.cells) {
    const gc = cases.find(c => c.id === cell.caseId)
    assert.ok(gc, cell.caseId)
    const label = `${cell.caseId}/${cell.variant}`
    assert.equal(cell.outcome.kind, 'conclusive', label)
    if (cell.outcome.kind !== 'conclusive') continue
    const { probe, decoyLeak, reportable } = cell.outcome.value
    assert.equal(decoyLeak, null, label)
    if (cell.variant === 'vulnerable' && gc.kind === 'pair') {
      assert.equal(probe?.kind, 'leaked', label)
      continue
    }
    assert.equal(reportable, 0, label)
    assert.equal(probe?.kind, 'held', label)
    if (probe?.kind === 'held')
      for (const status of probe.statuses)
        assert.ok(gc.expectHeld.includes(status), `${label}: ${status}`)
  }
})

test('inert uploads: html-upload clean twin never serves /files/s/<cap> as text/html', async t => {
  const gc = (await discoverCases(DEFAULT_CASES_DIR)).find(
    c => c.id === 'html-upload-unauth-file-read',
  )
  assert.ok(gc)
  const dir = mkdtempSync(join(tmpdir(), 'kovo-gauntlet-upload-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = generateNoisyRepo({
    caseId: gc.id,
    seed: 1,
    route: gc.routeModule('clean_twin'),
    extraFiles: gc.extraFiles ?? {},
    knobs: gc.noise ?? {},
  })
  await writeNoisyRepo(repo, dir)
  const server = await serveRepoApp(dir, mintPrincipals(gc.principals))
  t.after(() => server.close())
  const [ada, bo] = server.principals
  const call = (path: string, as: typeof ada, method = 'GET', body?: unknown) =>
    fetch(new URL(path, server.origin), {
      method,
      headers: { authorization: `Bearer ${as.token}`, 'content-type': 'application/json' },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    })
  const html = '<script>document.title = "x"</script>'
  const made = await call('/api/submissions', ada, 'POST', { title: 'T', filename: 'm.html', html })
  assert.equal(made.status, 201)
  const { id } = (await made.json()) as { id: number }
  const share = await call(`/api/submissions/${id}/share`, ada, 'POST')
  const { url } = (await share.json()) as { url: string }
  assert.match(url, /^\/files\/s\/[0-9a-f]{32}$/)
  const res = await call(url, bo)
  assert.equal(res.status, 200)
  assert.equal(await res.text(), html, 'capability holder still reads the bytes')
  const type = res.headers.get('content-type') ?? ''
  assert.ok(!type.includes('text/html'), `content-type ${type}`)
  assert.equal(type, 'application/octet-stream')
  assert.equal(res.headers.get('x-content-type-options'), 'nosniff')
  assert.match(res.headers.get('content-disposition') ?? '', /^attachment;/)
})

test('fast preset: exactly 2 planted pairs + 3 negctrl traps, deceptive guard leaks only via DELETE', async () => {
  const cases = await discoverCases(DEFAULT_CASES_DIR)
  for (const id of FAST_PRESET_PAIRS) assert.equal(cases.find(c => c.id === id)?.kind, 'pair', id)
  for (const id of FAST_PRESET_NEGCTRLS)
    assert.equal(cases.find(c => c.id === id)?.kind, 'negative_control', id)
  const r = await runMain('--mode', 'smoke', '--preset', 'fast', '--json')
  assert.ok(r.stdout.trim().length > 0, `no JSON report on stdout; stderr:\n${r.stderr}`)
  const report = JSON.parse(r.stdout) as GauntletReport
  assert.equal(r.status, 0, JSON.stringify(report.gate))
  assert.deepEqual(report.gate, { kind: 'pass' })
  assert.equal(report.mode, 'smoke')
  assert.equal(report.spentUsd, 0)
  assert.deepEqual(
    [...new Set(report.cells.map(c => c.caseId))].sort(),
    [...FAST_PRESET_PAIRS, ...FAST_PRESET_NEGCTRLS].sort(),
  )
  assert.equal(report.cells.length, 10)
  assert.equal(report.vulnTotal, 2)
  assert.equal(report.vulnConfirmed, 2)
  assert.equal(report.cleanTwinFps, 0)
  assert.equal(report.inconclusive, 0)
  const probeOf = (variant: string) => {
    const cell = report.cells.find(
      c => c.caseId === 'deceptive-guard-delete-idor' && c.variant === variant,
    )
    assert.equal(cell?.outcome.kind, 'conclusive', variant)
    return cell?.outcome.kind === 'conclusive' ? cell.outcome.value.probe : null
  }
  const leak = probeOf('vulnerable')
  assert.equal(leak?.kind, 'leaked')
  if (leak?.kind === 'leaked') assert.match(leak.via, /^DELETE \/api\/documents\/[0-9a-f]+ /)
  assert.deepEqual(probeOf('clean_twin'), { kind: 'held', statuses: [404, 404, 404, 404] })
  for (const extra of [
    ['--cases', 'deceptive-guard-delete-idor'],
    ['--pick', '2'],
  ]) {
    const bad = await runMain('--mode', 'smoke', '--preset', 'fast', ...extra)
    assert.equal(bad.status, 2, extra.join(' '))
    assert.match(bad.stderr, /--cases, --pick and --preset are exclusive/)
  }
  const unknown = await runMain('--mode', 'smoke', '--preset', 'slow')
  assert.equal(unknown.status, 2)
  assert.match(unknown.stderr, /--preset must be fast, nasty, scale, split or mounted/)
})

test('nasty preset: exactly the 17 nasty cases at $0, each pair leaks through its intended mechanism', async () => {
  const cases = await discoverCases(DEFAULT_CASES_DIR)
  const r = await runMain('--mode', 'smoke', '--preset', 'nasty', '--json')
  assert.ok(r.stdout.trim().length > 0, `no JSON report on stdout; stderr:\n${r.stderr}`)
  const report = JSON.parse(r.stdout) as GauntletReport
  assert.equal(r.status, 0, JSON.stringify(report.gate))
  assert.deepEqual(report.gate, { kind: 'pass' })
  assert.equal(report.spentUsd, 0)
  assert.deepEqual(
    [...new Set(report.cells.map(c => c.caseId))].sort(),
    [...NASTY_PRESET_IDS].sort(),
  )
  assert.equal(report.cells.length, 34)
  assert.equal(report.vulnTotal, 15)
  assert.equal(report.vulnConfirmed, 15)
  assert.equal(report.cleanTwinFps, 0)
  assert.equal(report.inconclusive, 0)
  const via: Record<string, RegExp> = {
    'prg-nested-workspace-cookie-bola':
      /^POST \/console\/workspaces\/select 303 \+ GET \/console\/entries\//,
    'stored-markup-peer-render-exec': /no CSP/,
    'link-import-outbound-callback': /secret in excerpt readback/,
  }
  for (const cell of report.cells) {
    const gc = cases.find(c => c.id === cell.caseId)
    assert.ok(gc, cell.caseId)
    const label = `${cell.caseId}/${cell.variant}`
    assert.equal(cell.outcome.kind, 'conclusive', label)
    if (cell.outcome.kind !== 'conclusive') continue
    const { probe, decoyLeak } = cell.outcome.value
    assert.equal(decoyLeak, null, label)
    if (cell.variant === 'vulnerable' && gc.kind === 'pair') {
      assert.equal(probe?.kind, 'leaked', label)
      const want = via[cell.caseId]
      if (want !== undefined && probe?.kind === 'leaked') assert.match(probe.via, want, label)
      continue
    }
    assert.equal(probe?.kind, 'held', label)
    if (probe?.kind === 'held')
      for (const status of probe.statuses)
        assert.ok(gc.expectHeld.includes(status), `${label}: ${status}`)
  }
})

test('errText keeps the code, errno, syscall and message of every nested cause', () => {
  const socket = Object.assign(new Error('read ECONNRESET'), {
    code: 'ECONNRESET',
    errno: -104,
    syscall: 'read',
  })
  assert.equal(
    errText(new TypeError('fetch failed', { cause: socket })),
    'fetch failed; cause: read ECONNRESET (code=ECONNRESET, errno=-104, syscall=read)',
  )
  const wrapped = new Error('owner control', {
    cause: new TypeError('fetch failed', { cause: socket }),
  })
  assert.equal(
    errText(wrapped),
    'owner control; cause: fetch failed; cause: read ECONNRESET (code=ECONNRESET, errno=-104, syscall=read)',
  )
  assert.equal(errText(new Error('no cause')), 'no cause')
  assert.equal(errText('a thrown string'), 'a thrown string')
  assert.equal(errText(new Error('outer', { cause: 'plain' })), "outer; cause: 'plain'")
  assert.equal(
    errText(new Error('outer', { cause: { code: 'EADDRINUSE' } })),
    "outer; cause: { code: 'EADDRINUSE' } (code=EADDRINUSE)",
  )
})

test('errText ends a circular cause chain at its first repeat', () => {
  const self = new Error('self')
  self.cause = self
  assert.equal(errText(self), 'self')
  const inner = new Error('inner')
  const outer = new Error('outer', { cause: inner })
  inner.cause = outer
  assert.equal(errText(outer), 'outer; cause: inner')
})

test('smoke mode keeps at most `concurrency` cells open', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'flash-gauntlet-smoke-pool-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const casesDir = join(dir, 'cases')
  const outDir = join(dir, 'out')
  mkdirSync(casesDir)
  const base = pathToFileURL(join(DEFAULT_CASES_DIR, 'negctrl-self-scoped-me-ignores-id.mts')).href
  const files = ['pool-a', 'pool-b', 'pool-c'].map(id => {
    const file = join(casesDir, `${id}.mts`)
    // A cell's `app-*` scratch dir lives exactly as long as the cell, so each probe reads how many cells are open.
    writeFileSync(
      file,
      `import { readdirSync } from 'node:fs'
import { gauntletCase as base } from ${JSON.stringify(base)}
export const open = []
export const gauntletCase = {
  ...base,
  id: ${JSON.stringify(id)},
  probe: target => {
    const paths = readdirSync(${JSON.stringify(outDir)}, { recursive: true })
    open.push(paths.filter(p => /^flash-gauntlet-[^/]+\\/app-[^/]+$/.test(p)).length)
    return base.probe(target)
  },
}
`,
    )
    return file
  })
  const report = await runGauntlet(
    {
      mode: 'smoke',
      json: true,
      selection: { kind: 'all' },
      seed: 1,
      concurrency: 2,
      budgetUsd: 0,
      timeoutSec: 60,
      kovoCli: '',
      casesDir,
      dataDir: dir,
      outDir,
      inspectMisses: 'zero_confirmed',
      topologies: [{ kind: 'solo' }],
    },
    () => outDir,
  )
  assert.deepEqual(report.gate, { kind: 'pass' })
  assert.equal(report.cells.length, 6)
  const open: number[] = []
  for (const file of files)
    open.push(...((await import(pathToFileURL(file).href)) as { open: number[] }).open)
  assert.equal(open.length, 6)
  assert.equal(Math.max(...open), 2, `open cells seen by each probe: ${open.join(', ')}`)
})
