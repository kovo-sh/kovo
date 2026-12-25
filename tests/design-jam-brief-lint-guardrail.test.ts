/**
 * GUARDRAIL-DJ-LINT: a brief citing a `DESIGN-JAM-<ID>: <opt>` heading fails closed at lint/dispatch time unless it
 * carries the full `/design-jam` packet (scripts/lib/design-jam-brief-gates.mts, wired into
 * scripts/check-worker-brief.mjs). Each incomplete brief fails with exactly its own code; the compliant brief passes,
 * and the real CLI applies DELIVERABLE_VACUOUS_ON_BASE against an explicit `--repo-root` checkout.
 * DJ-PROCESS-V2 S1 pins: the `member_caller` rule, DJ_PRODUCTION_CALLER_MISSING, the whole-manifest vacuity check
 * inside `lintDispatchJobs` (non-empty `must_not_exist`), DJ_FP_REDTEAM_MISSING on kernel leases, and
 * LEASE_REGENERATED_BASELINE on worker leases naming a merge-regenerated baseline. DJ-PROCESS-V3 S1 pins: unfenced
 * `**Authority:**` prose lines, the lease-less kernel-scope fallback, and DJ_KERNEL_INPUT_HOST_CALLER_MISSING.
 * DJ-PROCESS-V4 S1 pins: DJ_E2E_CHAIN_TEST_MISSING, DJ_SINGLE_SOURCE_CODEC_AUDIT_MISSING and the 3-item
 * DJ_FP_REDTEAM_MISSING minimum (Lease rows and the lease-less fallback).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'

type DeliverableCheckModule = typeof import('../scripts/lib/cutover-manifest-check.mts')
const { evaluateDeliverableCheck, parseDeliverableCheck } = (await import(
  new URL('../scripts/lib/cutover-manifest-check.mts', import.meta.url).href
)) as DeliverableCheckModule

type Finding = { id: string }
const { lintDispatchJobs, lintWorkerBrief } = (await import(
  new URL('../scripts/check-worker-brief.mjs', import.meta.url).href
)) as {
  lintWorkerBrief(text: string, o?: { stream?: string }): { ok: boolean; findings: Finding[] }
  lintDispatchJobs(
    jobs: Array<{ stream: string; promptFile: string }>,
    o: { allowAll?: boolean; readFile: (p: string) => string; repoRoot?: string },
  ): { ok: boolean; jobs: Array<{ status: string; findings?: Finding[] }> }
}

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const dirs: string[] = []
after(() => dirs.forEach(d => rmSync(d, { recursive: true, force: true })))
function tmp(): string {
  const d = mkdtempSync(join(tmpdir(), 'dj-brief-lint-'))
  dirs.push(d)
  return d
}

const GATE0 = [
  '## Gate 0',
  'Evidence: KIS row 4182 and cassette `proof-gt/cassettes/case-17.json` at e190435b65.',
  '',
  'Hub files (>700 lines):',
  '- `scripts/lib/cutover-manifest-check.mts` (987 lines)',
].join('\n')
const IFACE = '## Interface\n\n```ts\nexport function mintWidget(): number\n```'
const FANOUT = [
  '## Caller Fan-Out Table',
  '',
  '| caller | file | stream |',
  '| --- | --- | --- |',
  '| run | `src/app/run.ts` | s1 |',
].join('\n')
const deliverable = (manifest: unknown) =>
  ['## Deliverable Check', '', '```json', JSON.stringify(manifest), '```'].join('\n')
const DELIVERABLE = deliverable({ must_exist: [{ kind: 'file', path: 'src/widget-new.ts' }] })

type Part = 'gate0' | 'iface' | 'fanout'
function brief(
  o: { drop?: Part; gate0?: string; extra?: string; manifest?: unknown } = {},
): string {
  const parts = [
    '# Stream: feat-widget (`DESIGN-JAM-WIDGET: a`)',
    '## Goal\nship the widget',
    'Raw-Facts / Subtraction: deletes the old widget host code.',
    o.drop === 'gate0' ? '' : (o.gate0 ?? GATE0),
    o.drop === 'iface' ? '' : IFACE,
    o.drop === 'fanout' ? '' : FANOUT,
    o.extra ?? '',
    o.manifest === undefined ? DELIVERABLE : deliverable(o.manifest),
  ]
  return `${parts.filter(Boolean).join('\n\n')}\n`
}

/** Three concrete clean-twin counterexamples (Design-Jam Step 2.5 minimum). */
const RED_TEAM_ITEMS = [
  'clean twin with an owner-scoped filter on the same route seals the verdict: expect no finding',
  'principal_b canary echoed only in an error body must not bypass the identity seal',
  'a 304 replay of the owner response for principal_b carries no body: expect no finding',
]
const E2E_CHAIN =
  '## End-to-End Chain Test\n- drives the real producer `src/server/verify/widget-producer.ts` into the kernel'

const codes = (text: string) =>
  lintWorkerBrief(text)
    .findings.map(f => f.id)
    .sort()

const STREAMS = Array.from({ length: 5 }, (_, i) => `### Stream S${i + 1}\nwork ${i + 1}`).join(
  '\n\n',
)

describe('Design-Jam brief lint guardrail', () => {
  it('accepts a compliant Design-Jam brief; non-jam briefs are untouched', () => {
    assert.deepEqual(codes(brief()), [])
    assert.deepEqual(codes('# Stream: feat-widget\n\n## Goal\nship it\n'), [])
  })

  it('Gate 0: rejects a missing section, a section without evidence, and a missing hub audit', () => {
    assert.deepEqual(codes(brief({ drop: 'gate0' })), [
      'DJ_GATE0_EVIDENCE_MISSING',
      'DJ_HUB_AUDIT_MISSING',
    ])
    const noEvidence = '## Gate 0\nWe looked at it.\n\nHub files (>700 lines): None'
    assert.deepEqual(codes(brief({ gate0: noEvidence })), ['DJ_GATE0_EVIDENCE_MISSING'])
    const noHub = '## Gate 0\nRun 7b0c3c1e-8f7a-4a51-9d3e-1f2a3b4c5d6e shows the gap.'
    assert.deepEqual(codes(brief({ gate0: noHub })), ['DJ_HUB_AUDIT_MISSING'])
    const hubWithoutRows = '## Gate 0\nKIS row 12.\n\nHub files (>700 lines):\n\nTBD later'
    assert.deepEqual(codes(brief({ gate0: hubWithoutRows })), ['DJ_HUB_AUDIT_MISSING'])
  })

  it('rejects a missing TypeScript interface diff (a ```json block or an empty ```ts block do not count)', () => {
    assert.deepEqual(codes(brief({ drop: 'iface' })), ['DJ_INTERFACE_DIFF_MISSING'])
    const empty = brief({ drop: 'iface', extra: '## Interface\n\n```ts\n```' })
    assert.deepEqual(codes(empty), ['DJ_INTERFACE_DIFF_MISSING'])
    const diff = brief({ drop: 'iface', extra: '```diff\n-old(): void\n+next(): number\n```' })
    assert.deepEqual(codes(diff), [])
  })

  it('rejects a missing Caller Fan-Out Table (the heading alone without a table does not count)', () => {
    assert.deepEqual(codes(brief({ drop: 'fanout' })), ['DJ_CALLER_FANOUT_MISSING'])
    const bare = brief({ drop: 'fanout', extra: '## Caller Fan-Out Table\n\n- run.ts' })
    assert.deepEqual(codes(bare), ['DJ_CALLER_FANOUT_MISSING'])
  })

  it('rejects > 4 streams without a written justification', () => {
    assert.deepEqual(codes(brief({ extra: STREAMS })), ['DJ_STREAM_CAP_UNJUSTIFIED'])
    const justified = `${STREAMS}\n\nStream cap justification (>4 streams): five disjoint hubs, no shared caller.`
    assert.deepEqual(codes(brief({ extra: justified })), [])
    const four = Array.from({ length: 4 }, (_, i) => `### Stream S${i + 1}`).join('\n')
    assert.deepEqual(codes(brief({ extra: four })), [])
  })

  it('rejects an LLM-facing lease without a flash-dx-eval receipt or skip justification', () => {
    const lease = '## Lease\n- `src/server/case-file.ts`'
    assert.deepEqual(codes(brief({ extra: lease })), ['DJ_FLASH_DX_RECEIPT_MISSING'])
    const prompts = '## Lease\n- `src/server/prompts/scan.md`'
    assert.deepEqual(codes(brief({ extra: prompts })), ['DJ_FLASH_DX_RECEIPT_MISSING'])
    const receipt = `${lease}\n\nflash-dx-eval baseline: \`~/runs/dj/flash-dx-baseline.json\` (8/8 pass)`
    assert.deepEqual(codes(brief({ extra: receipt })), [])
    const skip = `${lease}\n\n--skip-flash-dx-eval: internal plumbing, no LLM-visible surface changes`
    assert.deepEqual(codes(brief({ extra: skip })), [])
    const bareSkip = `${lease}\n\n--skip-flash-dx-eval`
    assert.deepEqual(codes(brief({ extra: bareSkip })), ['DJ_FLASH_DX_RECEIPT_MISSING'])
  })

  it('jam gate findings are unwaivable by allowRawSecurityTerms at dispatch', () => {
    const { ok, jobs } = lintDispatchJobs([{ stream: 'feat-widget', promptFile: 'b.md' }], {
      allowAll: true,
      readFile: () => brief({ drop: 'iface' }),
    })
    assert.equal(ok, false)
    assert.equal(jobs[0]?.status, 'fail')
  })
})

describe('check-worker-brief CLI (real process): DELIVERABLE_VACUOUS_ON_BASE', () => {
  function cli(text: string, repoRoot: string | null) {
    const dir = tmp()
    const file = join(dir, 'brief.md')
    writeFileSync(file, text)
    const args = [join(REPO_ROOT, 'scripts/check-worker-brief.mjs'), file]
    if (repoRoot) args.push('--repo-root', repoRoot, '--require-deliverable-check')
    return spawnSync(process.execPath, args, {
      encoding: 'utf8',
      env: { ...process.env, HOME: tmp() },
      timeout: 30_000,
    })
  }
  const base = tmp()
  mkdirSync(join(base, 'src'), { recursive: true })
  writeFileSync(join(base, 'src/widget-old.ts'), 'export const x = 1\n')

  it('fails a jam brief whose must_exist rules all pass on the base checkout', () => {
    const vacuous = brief().replace('src/widget-new.ts', 'src/widget-old.ts')
    const r = cli(vacuous, base)
    assert.equal(r.status, 1, r.stderr)
    assert.match(r.stderr, /\[DELIVERABLE_VACUOUS_ON_BASE\]/)
    assert.equal(cli(vacuous, null).status, 0, 'without --repo-root the base check is skipped')
  })

  it('passes a compliant jam brief whose deliverable is still missing on base', () => {
    const r = cli(brief(), base)
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /OK /)
  })
})

function writeTree(files: Record<string, string>): string {
  const dir = tmp()
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, rel)), { recursive: true })
    writeFileSync(join(dir, rel), body)
  }
  return dir
}

describe('Deliverable Check member_caller rule (TypeScript AST member access)', () => {
  const tree = () =>
    writeTree({
      'src/port.ts':
        'export interface Port {\n  mint(): number\n  other(): void\n  zap: number\n}\n' +
        'export const selfUse = (p: Port) => p.other()\n',
      'src/use.ts':
        "import type { Port } from './port.ts'\nexport const run = (p: Port) => p.mint()\n" +
        'export const write = (p: Port) => {\n  p.zap = 1\n}\n',
      'tests/port.test.ts':
        "import type { Port } from '../src/port.ts'\nexport const t = (p: Port) => p.other()\n",
    })
  const rule = (name: string, extra: Record<string, unknown> = {}) => ({
    kind: 'member_caller',
    file: 'src/port.ts',
    container: 'Port',
    name,
    ...extra,
  })
  async function evalRules(dir: string, rules: unknown[]) {
    const parsed = parseDeliverableCheck(deliverable({ must_exist: rules }))
    assert.equal(parsed.kind, 'present', JSON.stringify(parsed))
    if (parsed.kind !== 'present') throw new Error('unreachable')
    return evaluateDeliverableCheck(parsed.manifest, dir)
  }

  it('passes a declared member read from a non-test file (default callerGlob src/**/*.ts)', async () => {
    assert.deepEqual(await evalRules(tree(), [rule('mint')]), [])
  })

  it('fails a member read only by tests / the declaring file, written only, or undeclared', async () => {
    const dir = tree()
    const [other] = await evalRules(dir, [rule('other')])
    assert.equal(other?.code, 'DELIVERABLE_MISSING')
    assert.match(
      other!.detail,
      /no production caller: 0 of 1 non-test src\/\*\*\/\*\.ts files read member Port\.other/,
    )
    const failures = await evalRules(dir, [rule('zap'), rule('gone')])
    assert.match(
      failures[0]!.detail,
      /no production caller/,
      'an assignment target is a write, not a caller',
    )
    assert.match(failures[1]!.detail, /Port\.gone not declared in src\/port\.ts/)
    const wide = await evalRules(dir, [rule('other', { callerGlob: '{src,tests}/**/*.ts' })])
    assert.match(
      wide[0]!.detail,
      /only test callers: tests\/port\.test\.ts:2/,
      'a widened glob never admits tests',
    )
  })

  it('validates the schema: exact keys, identifier names, callerGlob optional', () => {
    const bad = parseDeliverableCheck(deliverable({ must_exist: [rule('mint', { export: 'x' })] }))
    assert.equal(bad.kind, 'invalid')
    const badName = parseDeliverableCheck(deliverable({ must_exist: [rule('a-b')] }))
    assert.equal(badName.kind, 'invalid')
    const ok = parseDeliverableCheck(deliverable({ must_exist: [rule('mint')] }))
    assert.equal(ok.kind === 'present' && ok.manifest.must_exist[0]?.kind, 'member_caller')
    assert.deepEqual(ok.kind === 'present' && ok.manifest.must_exist[0], {
      ...rule('mint'),
      callerGlob: 'src/**/*.ts',
    })
  })
})

describe('DJ_PRODUCTION_CALLER_MISSING', () => {
  const exp = { kind: 'export', file: 'src/widget.ts', name: 'mintWidget' }
  const mem = { kind: 'member', file: 'src/port.ts', container: 'Port', name: 'mint' }
  const jam = (rules: unknown[], extra = '') =>
    codes(brief({ manifest: { must_exist: rules }, extra }))

  it('rejects a src/ export or member without a paired caller rule', () => {
    assert.deepEqual(jam([exp]), ['DJ_PRODUCTION_CALLER_MISSING'])
    assert.deepEqual(jam([mem]), ['DJ_PRODUCTION_CALLER_MISSING'])
    const wrongPair = {
      kind: 'member_caller',
      file: 'src/port.ts',
      container: 'Port',
      name: 'other',
    }
    assert.deepEqual(jam([mem, wrongPair]), ['DJ_PRODUCTION_CALLER_MISSING'])
  })

  it('accepts a paired production_caller / member_caller rule or a non-runtime justification', () => {
    assert.deepEqual(
      jam([exp, { kind: 'production_caller', file: exp.file, export: exp.name }]),
      [],
    )
    assert.deepEqual(jam([mem, { ...mem, kind: 'member_caller' }]), [])
    assert.deepEqual(
      jam([exp], '`mintWidget`: non-runtime — type-only export read by declaration emit'),
      [],
    )
    assert.deepEqual(jam([exp], '`otherSymbol`: non-runtime — unrelated'), [
      'DJ_PRODUCTION_CALLER_MISSING',
    ])
    assert.deepEqual(jam([exp], '`mintWidget`: non-runtime'), ['DJ_PRODUCTION_CALLER_MISSING'])
    assert.deepEqual(
      jam([{ ...exp, file: 'scripts/lib/widget.mts' }]),
      [],
      'non-src exports are out of scope',
    )
  })
})

describe('DELIVERABLE_VACUOUS_ON_BASE inside lintDispatchJobs (whole manifest)', () => {
  const base = writeTree({ 'src/widget-old.ts': 'export const x = 1\n' })
  const dispatch = (manifest: unknown, repoRoot?: string) => {
    const r = lintDispatchJobs([{ stream: 'feat-widget', promptFile: 'b.md' }], {
      readFile: () => brief({ manifest }),
      ...(repoRoot === undefined ? {} : { repoRoot }),
    })
    return { ok: r.ok, ids: (r.jobs[0]?.findings ?? []).map(f => f.id) }
  }
  const old = { kind: 'file', path: 'src/widget-old.ts' }

  it('fails a manifest whose must_exist AND non-empty must_not_exist already hold on base', () => {
    const r = dispatch(
      { must_exist: [old], must_not_exist: [{ kind: 'file', path: 'src/gone.ts' }] },
      base,
    )
    assert.deepEqual(r, { ok: false, ids: ['DELIVERABLE_VACUOUS_ON_BASE'] })
  })

  it('passes when any rule fails on base, or exit_commands carry the pin', () => {
    const del = dispatch({ must_exist: [old], must_not_exist: [old] }, base)
    assert.deepEqual(del, { ok: true, ids: [] }, 'deleting a base file is a real pin')
    const add = dispatch({ must_exist: [{ kind: 'file', path: 'src/widget-new.ts' }] }, base)
    assert.deepEqual(add, { ok: true, ids: [] })
    const cmd = { id: 'pin', cmd: ['node', '--test', 'tests/widget.test.ts'] }
    assert.deepEqual(dispatch({ must_exist: [old], exit_commands: [cmd] }, base), {
      ok: true,
      ids: [],
    })
  })

  it('defaults repoRoot to this checkout', () => {
    const vacuous = { must_exist: [{ kind: 'file', path: 'scripts/check-worker-brief.mjs' }] }
    assert.deepEqual(dispatch(vacuous).ids, ['DELIVERABLE_VACUOUS_ON_BASE'])
    assert.deepEqual(dispatch(undefined), { ok: true, ids: [] })
  })
})

describe('DJ_FP_REDTEAM_MISSING on kernel-manifest leases', () => {
  const kernel = (
    JSON.parse(readFileSync(join(REPO_ROOT, 'scripts/kernel-manifest.json'), 'utf8')) as {
      files: string[]
    }
  ).files[0]!
  const lease = (path: string) =>
    `## File Lease\n- \`${path}\`\n- \`tests/widget.test.ts\`\n\n${E2E_CHAIN}`
  const redTeam = (...items: string[]) =>
    `## Pre-Code FP Red-Team\n${items.map(i => `- ${i}`).join('\n')}`
  const THREE = RED_TEAM_ITEMS

  it('rejects a kernel lease (path or glob) without a red-team section of >= 3 concrete items', () => {
    assert.deepEqual(codes(brief({ extra: lease(kernel) })), ['DJ_FP_REDTEAM_MISSING'])
    const glob = `${kernel.split('/').slice(0, -1).join('/')}/**`
    assert.deepEqual(codes(brief({ extra: lease(glob) })), ['DJ_FP_REDTEAM_MISSING'])
    const one = `${lease(kernel)}\n\n${redTeam(THREE[0]!)}`
    assert.deepEqual(codes(brief({ extra: one })), ['DJ_FP_REDTEAM_MISSING'])
    const placeholders = `${lease(kernel)}\n\n${redTeam('TBD', 'TODO', 'N/A')}`
    assert.deepEqual(codes(brief({ extra: placeholders })), ['DJ_FP_REDTEAM_MISSING'])
    const two = `${lease(kernel)}\n\n${redTeam(THREE[0]!, THREE[1]!)}`
    assert.deepEqual(codes(brief({ extra: two })), ['DJ_FP_REDTEAM_MISSING'])
  })

  it('accepts >= 3 concrete items (list or table); non-kernel leases and prose mentions need none', () => {
    assert.deepEqual(codes(brief({ extra: `${lease(kernel)}\n\n${redTeam(...THREE)}` })), [])
    const table = [
      '## Adversarial FP Red-Team',
      '| case | expected |',
      '| --- | --- |',
      ...THREE.map(c => `| ${c} | no finding |`),
    ].join('\n')
    assert.deepEqual(codes(brief({ extra: `${lease(kernel)}\n\n${table}` })), [])
    assert.deepEqual(codes(brief({ extra: lease('scripts/lib/widget.mts') })), [])
    assert.deepEqual(codes(brief({ extra: `## Context\nreads \`${kernel}\` only` })), [])
  })
})

describe('LEASE_REGENERATED_BASELINE on worker leases', () => {
  const plain = (lease: string, extra = '') =>
    `# Stream: bl-burndown\n\n## Goal\nshrink it\n\n## File Lease\n- \`src/app/a.ts\`\n- \`${lease}\`\n${extra}`
  const ids = (text: string, stream = '') =>
    lintWorkerBrief(text, { stream }).findings.map(f => f.id)

  it('rejects either merge-regenerated baseline in a lease, unwaivably at dispatch', () => {
    assert.deepEqual(ids(plain('scripts/unwired-baseline.json')), ['LEASE_REGENERATED_BASELINE'])
    assert.deepEqual(ids(plain('scripts/bl-heuristic-baseline.json')), [
      'LEASE_REGENERATED_BASELINE',
    ])
    const r = lintDispatchJobs([{ stream: 'bl-burndown', promptFile: 'b.md' }], {
      allowAll: true,
      readFile: () => plain('./scripts/unwired-baseline.json'),
    })
    assert.equal(r.jobs[0]?.status, 'fail')
  })

  it('admits an explicit ratchet/baseline stream and prose mentions outside the lease', () => {
    assert.deepEqual(ids(plain('scripts/unwired-baseline.json'), 'unwired-baseline-ratchet'), [])
    const marked = plain(
      'scripts/unwired-baseline.json',
      '\nRatchet stream: daily shrink of the unwired baseline\n',
    )
    assert.deepEqual(ids(marked), [])
    const r = lintDispatchJobs([{ stream: 'bl-baseline-regen', promptFile: 'b.md' }], {
      readFile: () => plain('scripts/bl-heuristic-baseline.json'),
    })
    assert.equal(r.jobs[0]?.status, 'pass')
    const prose = plain(
      'src/app/b.ts',
      '\n## Notes\nDo NOT edit `scripts/bl-heuristic-baseline.json`.\n',
    )
    assert.deepEqual(ids(prose), [])
  })
})

describe('DJ-PROCESS-V3 S1: authority prose lines, lease-less kernel briefs, kernel-input host callers', () => {
  const kernel = (
    JSON.parse(readFileSync(join(REPO_ROOT, 'scripts/kernel-manifest.json'), 'utf8')) as {
      files: string[]
    }
  ).files.find(f => f.startsWith('src/server/kernel/'))!
  const prose = (b: string) =>
    b.replace(
      '# Stream: feat-widget (`DESIGN-JAM-WIDGET: a`)',
      '# Stream: feat-widget\n\n**Authority:** `DESIGN-JAM-FOO: a`',
    )

  it('an unfenced **Authority:** prose line triggers the full jam lint + SIGNOFF_ORIGIN_MISSING', async () => {
    const { designJamAuthority } = (await import(
      new URL('../scripts/lib/cutover-manifest-check.mts', import.meta.url).href
    )) as DeliverableCheckModule
    const { assertJamSignoffOrigin } = await import(
      new URL('../scripts/lib/kovo-dispatch-signoff.mts', import.meta.url).href
    )
    assert.equal(designJamAuthority(prose(brief())), 'DESIGN-JAM-FOO: a')
    assert.equal(designJamAuthority('Authority: `DESIGN-JAM-FOO: a`'), 'DESIGN-JAM-FOO: a')
    assert.deepEqual(codes(prose(brief())), [])
    assert.deepEqual(codes(prose(brief({ drop: 'iface' }))), ['DJ_INTERFACE_DIFF_MISSING'])
    const run = (text: string) =>
      assertJamSignoffOrigin([{ stream: 'feat-foo', promptFile: 'b.md' }], {
        readFile: () => text,
        UsageError: Error,
      })
    assert.throws(
      () => run(prose(brief())),
      (e: { code?: string }) => {
        assert.equal(e.code, 'SIGNOFF_ORIGIN_MISSING')
        return true
      },
    )
    // Mid-sentence mentions and fenced examples stay ad-hoc.
    assert.doesNotThrow(() => run('# x\n\nsee `DESIGN-JAM-FOO: a` and **Authority:** below\n'))
    assert.doesNotThrow(() => run('# x\n\n```md\n**Authority:** `DESIGN-JAM-FOO: a`\n```\n'))
  })

  it('a kernel brief without a Lease heading still needs the FP red-team (must_exist / fan-out paths)', () => {
    const viaManifest = brief({
      manifest: { must_exist: [{ kind: 'file', path: kernel }] },
      extra: E2E_CHAIN,
    })
    assert.deepEqual(codes(viaManifest), ['DJ_FP_REDTEAM_MISSING'])
    const fanOut = `## Caller Fan-Out Table\n\n| caller | file |\n| --- | --- |\n| seal | \`${kernel}\` |`
    const viaFanOut = brief({ drop: 'fanout', extra: `${fanOut}\n\n${E2E_CHAIN}` })
    assert.deepEqual(codes(viaFanOut), ['DJ_FP_REDTEAM_MISSING'])
    const redTeam = ['## Pre-Code FP Red-Team', ...RED_TEAM_ITEMS.map(i => `- ${i}`)].join('\n')
    const chain = `${fanOut}\n\n${E2E_CHAIN}`
    assert.deepEqual(codes(brief({ drop: 'fanout', extra: `${chain}\n\n${redTeam}` })), [])
  })

  it('a kernel-input member read only by a kernel caller rule fails DJ_KERNEL_INPUT_HOST_CALLER_MISSING', () => {
    const RED = [
      '## Pre-Code FP Red-Team',
      ...RED_TEAM_ITEMS.map(i => `- ${i}`),
      '',
      E2E_CHAIN,
    ].join('\n')
    const mem = { kind: 'member', file: kernel, container: 'SealInput', name: 'tenantFact' }
    const caller = (callerGlob: string) => ({ ...mem, kind: 'member_caller', callerGlob })
    const jam = (rules: unknown[], extra = '') =>
      codes(brief({ manifest: { must_exist: rules }, extra: `${RED}\n\n${extra}` }))
    assert.deepEqual(jam([mem, caller('src/server/kernel/**/*.ts')]), [
      'DJ_KERNEL_INPUT_HOST_CALLER_MISSING',
    ])
    assert.deepEqual(jam([mem, { ...mem, kind: 'member_caller' }]), [
      'DJ_KERNEL_INPUT_HOST_CALLER_MISSING',
    ])
    assert.deepEqual(
      jam([mem, caller('src/server/kernel/**/*.ts'), caller('src/server/verify/**/*.ts')]),
      [],
    )
    const internal = '`tenantFact`: kernel-internal-only — read by the seal oracle alone'
    assert.deepEqual(jam([mem, caller('src/server/kernel/**/*.ts')], internal), [])
    assert.deepEqual(
      jam([mem, caller('src/server/kernel/**/*.ts')], '`tenantFact`: kernel-internal-only'),
      ['DJ_KERNEL_INPUT_HOST_CALLER_MISSING'],
    )
    const exp = { kind: 'export', file: kernel, name: 'mintSeal' }
    const pc = { kind: 'production_caller', file: kernel, export: 'mintSeal' }
    assert.deepEqual(jam([exp, { ...pc, callerGlob: 'src/server/kernel/**/*.ts' }]), [
      'DJ_KERNEL_INPUT_HOST_CALLER_MISSING',
    ])
    assert.deepEqual(jam([exp, { ...pc, callerGlob: 'src/server/engine/**/*.ts' }]), [])
  })
})

describe('DJ-PROCESS-V4 S1: end-to-end chain test, single-source codec audit, 3-item FP red-team', () => {
  const kernel = (
    JSON.parse(readFileSync(join(REPO_ROOT, 'scripts/kernel-manifest.json'), 'utf8')) as {
      files: string[]
    }
  ).files.find(
    f =>
      f.startsWith('src/server/kernel/') &&
      !/codec|parser|classifier|openapi|route-ir|hint/i.test(f),
  )!
  const lease = (...paths: string[]) => `## File Lease\n${paths.map(p => `- \`${p}\``).join('\n')}`
  const SEAM = 'src/server/boundary/widget-ledger.ts'

  it('DJ_E2E_CHAIN_TEST_MISSING: a seam lease needs a chain test naming a production producer', () => {
    assert.deepEqual(codes(brief({ extra: lease(SEAM) })), ['DJ_E2E_CHAIN_TEST_MISSING'])
    assert.deepEqual(codes(brief({ extra: lease('src/domain/**') })), ['DJ_E2E_CHAIN_TEST_MISSING'])
    assert.deepEqual(codes(brief({ extra: lease('src/server/verify/') })), [
      'DJ_E2E_CHAIN_TEST_MISSING',
    ])
    const stubOnly = `${lease(SEAM)}\n\n## End-to-End Chain Test\n- hand-built ledger + \`() => []\` adapter stub`
    assert.deepEqual(codes(brief({ extra: stubOnly })), ['DJ_E2E_CHAIN_TEST_MISSING'])
    const testOnly = `${lease(SEAM)}\n\n## End-to-End Chain Test\n- \`tests/widget-ledger.test.ts\``
    assert.deepEqual(codes(brief({ extra: testOnly })), ['DJ_E2E_CHAIN_TEST_MISSING'])
    const fenced = `${lease(SEAM)}\n\n\`\`\`md\nEnd-to-End Chain Test: \`src/server/verify/x.ts\`\n\`\`\``
    assert.deepEqual(codes(brief({ extra: fenced })), ['DJ_E2E_CHAIN_TEST_MISSING'])
    assert.deepEqual(codes(brief({ extra: `${lease(SEAM)}\n\n--skip-e2e-chain` })), [
      'DJ_E2E_CHAIN_TEST_MISSING',
    ])
  })

  it('DJ_E2E_CHAIN_TEST_MISSING: a heading section, a labelled bullet, or a justified skip passes', () => {
    const section = `${lease(SEAM)}\n\n## End-to-End Chain Test\n- drives \`src/server/verify/run-probe.ts\``
    assert.deepEqual(codes(brief({ extra: section })), [])
    const bullet = `${lease(SEAM)}\n\n- End-to-end chain test: \`worker/src/producer.ts\` -> ledger -> kernel`
    assert.deepEqual(codes(brief({ extra: bullet })), [])
    const skip = `${lease(SEAM)}\n\n--skip-e2e-chain: rename only, no producer/consumer behavior changes`
    assert.deepEqual(codes(brief({ extra: skip })), [])
    assert.deepEqual(codes(brief({ extra: lease('src/server/engine/widget.ts') })), [])
    assert.deepEqual(codes(brief({ extra: `## Context\nreads \`${SEAM}\` only` })), [])
  })

  it('DJ_SINGLE_SOURCE_CODEC_AUDIT_MISSING: a codec/parser/classifier path needs the audit line', () => {
    for (const p of [
      'src/app/widget-parser.ts',
      'scripts/lib/route-ir-codec.mts',
      'src/app/OpenApiImport.ts',
      'src/app/status-classifier.ts',
      'src/app/hint-predicates.ts',
    ])
      assert.deepEqual(
        codes(brief({ extra: lease(p) })),
        ['DJ_SINGLE_SOURCE_CODEC_AUDIT_MISSING'],
        p,
      )
    const noHelper = `${lease('src/app/widget-parser.ts')}\n\nSingle-Source Codec Audit: reuses the existing one`
    assert.deepEqual(codes(brief({ extra: noHelper })), ['DJ_SINGLE_SOURCE_CODEC_AUDIT_MISSING'])
    const noVerb = `${lease('src/app/widget-parser.ts')}\n\nSingle-Source Codec Audit: \`parseWidget\``
    assert.deepEqual(codes(brief({ extra: noVerb })), ['DJ_SINGLE_SOURCE_CODEC_AUDIT_MISSING'])
    // The lease-less fallback reads the Deliverable Check must_exist paths.
    const viaManifest = brief({
      manifest: { must_exist: [{ kind: 'file', path: 'src/app/x-codec.ts' }] },
    })
    assert.deepEqual(codes(viaManifest), ['DJ_SINGLE_SOURCE_CODEC_AUDIT_MISSING'])
  })

  it('DJ_SINGLE_SOURCE_CODEC_AUDIT_MISSING: a line or section naming the reused / deleted helper passes', () => {
    const line = `${lease('src/app/widget-parser.ts')}\n\nSingle-Source Codec Audit: reuses \`parseWidget\``
    assert.deepEqual(codes(brief({ extra: line })), [])
    const section = [
      lease('src/app/widget-parser.ts'),
      '## Single-Source Codec Audit',
      '- deletes `scripts/lib/cutover-manifest-check.mts` in this stream',
    ].join('\n\n')
    assert.deepEqual(codes(brief({ extra: section })), [])
    assert.deepEqual(codes(brief({ extra: lease('src/app/widget.ts') })), [])
  })

  it('DJ_FP_REDTEAM_MISSING: 2 items fail and 3 pass, with and without a Lease heading', () => {
    const chain = '- End-to-End Chain Test: drives `src/server/verify/run-probe.ts` into the seal'
    const red = (n: number) =>
      ['## Pre-Code FP Red-Team', ...RED_TEAM_ITEMS.slice(0, n).map(i => `- ${i}`)].join('\n')
    const leased = (n: number) => brief({ extra: `${lease(kernel)}\n\n${chain}\n\n${red(n)}` })
    assert.deepEqual(codes(leased(2)), ['DJ_FP_REDTEAM_MISSING'])
    assert.deepEqual(codes(leased(3)), [])
    const fallback = (n: number) =>
      brief({
        manifest: { must_exist: [{ kind: 'file', path: kernel }] },
        extra: `${chain}\n\n${red(n)}`,
      })
    assert.deepEqual(codes(fallback(2)), ['DJ_FP_REDTEAM_MISSING'])
    assert.deepEqual(codes(fallback(3)), [])
    const r = lintWorkerBrief(leased(2))
    assert.match(String((r.findings[0] as { replacement?: string }).replacement), />= 3 concrete/)
  })
})

describe('DJ_PRODUCTION_CALLER_SELF_FILE: caller rules reaching only the declaring file', () => {
  const SEAL = 'src/server/kernel/evidence-view/seal.ts'
  const exp = { kind: 'export', file: SEAL, name: 'probeGap' }
  const pc = (callerGlob?: string) => ({
    kind: 'production_caller',
    file: SEAL,
    export: 'probeGap',
    ...(callerGlob === undefined ? {} : { callerGlob }),
  })
  const plain = (rules: unknown[], extra = '') =>
    `# Stream: feat-seal\n\n## Goal\nship it\n\n${extra}\n\n${deliverable({ must_exist: rules })}\n`
  const ids = (text: string) => lintWorkerBrief(text).findings.map(f => f.id)
  const selfFanOut = [
    '## Caller Fan-Out Table',
    '',
    '| caller | file | stream |',
    '| --- | --- | --- |',
    `| sealLineage -> probeGap | \`${SEAL}\` | s1 |`,
  ].join('\n')

  it('(a) rejects a callerGlob equal to the declaring file (and a glob matching only that file)', () => {
    assert.deepEqual(ids(plain([exp, pc(SEAL)])), ['DJ_PRODUCTION_CALLER_SELF_FILE'])
    assert.deepEqual(ids(plain([exp, pc(`./${SEAL}`)])), ['DJ_PRODUCTION_CALLER_SELF_FILE'])
    const brace = SEAL.replace(/\.ts$/, '.{ts,mts}')
    assert.deepEqual(ids(plain([exp, pc(brace)])), ['DJ_PRODUCTION_CALLER_SELF_FILE'])
    const mem = {
      kind: 'member_caller',
      file: SEAL,
      container: 'Seal',
      name: 'gap',
      callerGlob: SEAL,
    }
    assert.deepEqual(ids(plain([mem])), ['DJ_PRODUCTION_CALLER_SELF_FILE'])
    const r = lintDispatchJobs([{ stream: 'feat-seal', promptFile: 'b.md' }], {
      allowAll: true,
      readFile: () => plain([exp, pc(SEAL)]),
    })
    assert.equal(r.jobs[0]?.status, 'fail', 'unwaivable at dispatch')
  })

  it('(b) rejects a Caller Fan-Out Table whose only caller row is the declaring file', () => {
    assert.deepEqual(ids(plain([exp, pc()], selfFanOut)), ['DJ_PRODUCTION_CALLER_SELF_FILE'])
  })

  it('(c) accepts the same rules with a "non-runtime — reason" line', () => {
    const why = '`probeGap`: non-runtime — read only by sealLineage in the same module'
    assert.deepEqual(ids(plain([exp, pc(SEAL)], why)), [])
    assert.deepEqual(ids(plain([exp, pc()], `${selfFanOut}\n\n${why}`)), [])
  })

  it('(d) accepts a real external caller glob or fan-out row', () => {
    assert.deepEqual(ids(plain([exp, pc()])), [])
    assert.deepEqual(ids(plain([exp, pc('src/server/verify/**/*.ts')])), [])
    const external = `${selfFanOut}\n| prove -> probeGap | \`src/server/verify/prove.ts\` | s1 |`
    assert.deepEqual(ids(plain([exp, pc()], external)), [])
  })

  it('real CLI rejects the self-file brief', () => {
    const file = join(tmp(), 'brief.md')
    writeFileSync(file, plain([exp, pc(SEAL)]))
    const r = spawnSync(
      process.execPath,
      [join(REPO_ROOT, 'scripts/check-worker-brief.mjs'), file],
      {
        encoding: 'utf8',
        env: { ...process.env, HOME: tmp() },
        timeout: 30_000,
      },
    )
    assert.equal(r.status, 1, r.stderr)
    assert.match(r.stderr, /\[DJ_PRODUCTION_CALLER_SELF_FILE\]/)
  })
})
