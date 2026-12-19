import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  BASELINE_REL,
  checkSeamReachability,
  isPipelineFlag,
  main,
  readBaseline,
  scanPipelineFlags,
  type SeamReport,
} from '../scripts/check-seam-reachability.ts'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const scratch: string[] = []
after(() => { for (const d of scratch) rmSync(d, { recursive: true, force: true }) })

const ENGINE = 'src/server/engine'
/**
 * Retired certified default-ON flags (Plan M1-M3): the v10 Lead Market, matrix sweep, policy leads and browser
 * discovery, and the v11 control choreography and World Builder are unconditional pipeline stages.
 */
const RETIRED_DEFAULT_ON_FLAGS = [
  'KOVO_V10_LEAD_MARKET', 'KOVO_V10_MATRIX_SWEEP', 'KOVO_V10_POLICY_LEADS', 'KOVO_V9_BROWSER_DISCOVERY',
  'KOVO_V11_CONTROL_CHOREOGRAPHY', 'KOVO_V11_WORLD_BUILDER',
] as const
const SURFACE = `${ENGINE}/coding-swarm/tool-surface.ts`
const SURFACE_SRC = [
  "import { BOARD_TOOL } from './board-tool.ts'",
  'const BASH_TOOL = {',
  "  type: 'function',",
  "  function: { name: 'bash', description: ['Run one command:', '  kovo-run <script>', '  kovo-run --prove <oracle>'].join('\\n'), parameters: {} },",
  '}',
  'export const BASH_PI_TOOL = { name: BASH_TOOL.function.name, parameters: {} }',
  'export const CODING_SWARM_TOOLS = [BASH_TOOL, BOARD_TOOL]',
  'export async function dispatchCodingSwarmToolCall(call, h) {',
  '  switch (call.function.name) {',
  "    case 'bash': return dispatchCodingSwarmBuiltin(call, h)",
  "    case 'board': return h.board(call)",
  "    default: return 'unknown'",
  '  }',
  '}',
  'function dispatchCodingSwarmBuiltin(argv, h) {',
  '  switch (argv[0]) {',
  "    case 'kovo-run': return h.run(argv)",
  '    default: return h.shell(argv)',
  '  }',
  '}',
].join('\n')
const DRIVER = `${ENGINE}/live-turn-driver.ts`
const DRIVER_SRC = [
  "import { BASH_PI_TOOL } from './coding-swarm/tool-surface.ts'",
  'export const OPTION7_PI_TOOLS = [BASH_PI_TOOL]',
].join('\n')
const BASE_FILES: Readonly<Record<string, string>> = {
  [`${ENGINE}/coding-swarm/board-tool.ts`]: [
    "export const BOARD_TOOL = { type: 'function', function: { name: 'board', description: 'post', parameters: {} } }",
    "export const isOn = (env = process.env) => env.KOVO_V10_OLD_STAGE === '1' && Number(env.KOVO_V9_HTTP_TIMEOUT_MS) > 0",
  ].join('\n'),
  [SURFACE]: SURFACE_SRC,
  [DRIVER]: DRIVER_SRC,
  [`${ENGINE}/skill-loader.ts`]: "export const SKILL = 'chains.md'",
  'src/skills/chains.md': 'Use `kovo-run` then `board(...)`; script SDK: `ctx.seal_capability(...)`.',
  'scripts/pipeline-flags-baseline.json': JSON.stringify({ pipelineFlags: ['KOVO_V10_OLD_STAGE'], orphanSkills: [], phantomSkillToolRefs: [] }),
}

/** Hermetic mini repo: BASE_FILES with per-test overrides (`null` deletes a file). */
function fixture(overrides: Readonly<Record<string, string | null>> = {}): string {
  const root = mkdtempSync(join(tmpdir(), 'seam-reach-'))
  scratch.push(root)
  for (const [rel, text] of Object.entries({ ...BASE_FILES, ...overrides })) {
    if (text === null) continue
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}
const run = (root: string): SeamReport => checkSeamReachability(root, readBaseline(join(root, 'scripts/pipeline-flags-baseline.json')))
const rules = (r: SeamReport): string[] => r.violations.map(v => v.rule)
/** In-process CLI (`main` is what run-static-checks.ts calls): exit code + captured stdout/stderr. */
function cli(...args: string[]): { status: number; stdout: string; stderr: string } {
  const out: string[] = [], err: string[] = [], { log, error } = console
  console.log = (...a: unknown[]) => { out.push(a.join(' ')) }
  console.error = (...a: unknown[]) => { err.push(a.join(' ')) }
  try { return { status: main(args), stdout: out.join('\n'), stderr: err.join('\n') } } finally { Object.assign(console, { log, error }) }
}

describe('check-seam-reachability', () => {
  // Live tree: green once C40-W2-A lands (tool-surface.ts dispatches + documents `kovo-run --prove`, no kovo-http/kovo-prove).
  test('real repo passes cleanly (single in-process CLI scan, exit 0)', () => {
    const res = cli('--json')
    assert.equal(res.status, 0, res.stderr)
    const report = JSON.parse(res.stdout) as SeamReport
    assert.deepEqual(report.violations, [])
    assert.ok(report.current.pipelineFlags.length <= readBaseline(join(REPO, 'scripts/pipeline-flags-baseline.json')).pipelineFlags.length)
    assert.ok(report.stats.dispatchedTools > 0 && report.stats.schemaTools >= report.stats.dispatchedTools)
    // Zero pipeline flags remain (retired default-ON flags included): no src/server or worker source reads one, and
    // the down-only ratchet is at [], so a re-introduced flag read fails closed.
    assert.deepEqual(report.current.pipelineFlags, [], 'no src/server or worker source reads a pipeline flag')
    assert.deepEqual(readBaseline(join(REPO, BASELINE_REL)).pipelineFlags, [], 'the down-only ratchet is at []')
  })

  test('every retired default-ON flag is a pipeline flag the seam ratchet guards', () => {
    for (const name of RETIRED_DEFAULT_ON_FLAGS) assert.equal(isPipelineFlag(name), true, name)
  })

  test('baseline fixture passes; baselined flag + operational timeout are not violations', () => {
    const report = run(fixture())
    assert.deepEqual(report.violations, [])
    assert.deepEqual(report.current.pipelineFlags, ['KOVO_V10_OLD_STAGE'])
  })

  test('a synthetic process.env.KOVO_V99_NEW_FLAG fails closed with a clear message', () => {
    const root = fixture({ 'src/server/engine/new-stage.ts': "export const on = process.env.KOVO_V99_NEW_FLAG === '1'" })
    const report = run(root)
    assert.deepEqual(rules(report), ['pipeline_flag'])
    assert.equal(report.violations[0]!.file, 'src/server/engine/new-stage.ts')
    assert.ok(report.violations[0]!.detail.includes("new pipeline feature flag 'KOVO_V99_NEW_FLAG'"))
    const res = cli('--root', root)
    assert.equal(res.status, 1)
    assert.ok(res.stderr.includes('KOVO_V99_NEW_FLAG') && res.stderr.includes('[pipeline_flag]'), res.stderr)
  })

  test('flags are caught in worker/ and via string-literal env reads, ENABLE_* included', () => {
    const report = run(fixture({ 'worker/stage.ts': "const FLAG = 'KOVO_ENABLE_SHADOW_LANE'\nexport const on = process.env[FLAG] === '1'" }))
    assert.deepEqual(report.violations.map(v => `${v.rule}:${v.file}`), ['pipeline_flag:worker/stage.ts'])
  })

  test('comments, *_ENV const identifiers, operational knobs and test files are not flag reads', () => {
    const src = [
      '// KOVO_V77_COMMENTED_OUT=1 enables nothing',
      "export const KOVO_V77_STAGE_ENV = 'KOVO_V10_OLD_STAGE'",
      "export const t = process.env.KOVO_V77_HTTP_TIMEOUT_MS ?? process.env.KOVO_V77_MAX_TURNS ?? process.env.KOVO_DATA_DIR ?? process.env.KOVO_CANARY_HOST",
    ].join('\n')
    assert.deepEqual(scanPipelineFlags('x.ts', src).map(h => h.flag), ['KOVO_V10_OLD_STAGE'])
    assert.deepEqual(rules(run(fixture({ 'src/server/engine/x.test.ts': "process.env.KOVO_V99_TEST_ONLY = '1'" }))), [])
  })

  test('an unregistered tool dispatch in dispatchCodingSwarmToolCall fails closed', () => {
    const tools = SURFACE_SRC.replace("    case 'board':", "    case 'ghost_tool': return 'boo'\n    case 'board':")
    const root = fixture({ [SURFACE]: tools })
    const report = run(root)
    assert.deepEqual(rules(report), ['unregistered_tool'])
    assert.ok(report.violations[0]!.detail.includes("'ghost_tool' is dispatched by dispatchCodingSwarmToolCall but has no schema in CODING_SWARM_TOOLS"))
    const res = cli('--root', root)
    assert.equal(res.status, 1)
    assert.ok(res.stderr.includes('ghost_tool'), res.stderr)
  })

  test('an offered schema with no dispatch case (hollow schema) fails closed', () => {
    const report = run(fixture({ [SURFACE]: SURFACE_SRC.replace("    case 'board': return h.board(call)\n", '') }))
    assert.deepEqual(rules(report), ['undispatched_tool'])
    assert.ok(report.violations[0]!.detail.includes("'board' is offered by CODING_SWARM_TOOLS"))
  })

  test('an unresolvable CODING_SWARM_TOOLS element fails closed', () => {
    const spread = SURFACE_SRC.replace('[BASH_TOOL, BOARD_TOOL]', '[BASH_TOOL, BOARD_TOOL, ...extraTools]')
    assert.deepEqual(rules(run(fixture({ [SURFACE]: spread }))), ['unresolved_schema'])
  })

  test('a host builtin the bash schema never documents fails closed', () => {
    const src = SURFACE_SRC.replace("    case 'kovo-run':", "    case 'kovo-ghost': return h.ghost(argv)\n    case 'kovo-run':")
    const report = run(fixture({ [SURFACE]: src }))
    assert.deepEqual(rules(report), ['unregistered_tool'])
    assert.ok(report.violations[0]!.detail.includes("builtin 'kovo-ghost'"), report.violations[0]!.detail)
  })

  test('the kovo-run verdict builtin orphaned from the dispatcher or the bash schema fails closed', () => {
    const undispatched = SURFACE_SRC.replace("    case 'kovo-run': return h.run(argv)\n", '')
    assert.deepEqual(rules(run(fixture({ [SURFACE]: undispatched }))), ['verdict_tool_orphan'])
    const undocumented = SURFACE_SRC.replace(", '  kovo-run <script>', '  kovo-run --prove <oracle>'", '')
    assert.deepEqual(rules(run(fixture({ [SURFACE]: undocumented }))).sort(), ['unregistered_tool', 'verdict_tool_orphan'])
  })

  test('kovo-run documented without its --prove verdict mode fails closed', () => {
    const report = run(fixture({ [SURFACE]: SURFACE_SRC.replace(", '  kovo-run --prove <oracle>'", '') }))
    assert.deepEqual(rules(report), ['verdict_tool_orphan'])
    assert.ok(report.violations[0]!.detail.includes("'kovo-run --prove'"), report.violations[0]!.detail)
  })

  test('a resurrected kovo-http / kovo-prove dual path beside kovo-run fails closed', () => {
    for (const retired of ['kovo-http', 'kovo-prove']) {
      const both = SURFACE_SRC
        .replace("    case 'kovo-run':", `    case '${retired}': return h.legacy(argv)\n    case 'kovo-run':`)
        .replace(", '  kovo-run --prove <oracle>'", `, '  kovo-run --prove <oracle>', '  ${retired} <args>'`)
      const report = run(fixture({ [SURFACE]: both }))
      assert.deepEqual(rules(report).sort(), ['retired_builtin', 'retired_builtin'], retired)
      assert.ok(report.violations.every(v => v.detail.includes(`retired builtin '${retired}'`)))
      const undocumented = SURFACE_SRC.replace("    case 'kovo-run':", `    case '${retired}': return h.legacy(argv)\n    case 'kovo-run':`)
      assert.deepEqual(rules(run(fixture({ [SURFACE]: undocumented }))).sort(), ['retired_builtin', 'unregistered_tool'], retired)
      const docOnly = SURFACE_SRC.replace(", '  kovo-run --prove <oracle>'", `, '  kovo-run --prove <oracle>', '  ${retired} <args>'`)
      assert.deepEqual(rules(run(fixture({ [SURFACE]: docOnly }))), ['retired_builtin'], retired)
    }
  })

  test('a missing tool surface module fails closed', () => {
    assert.deepEqual(rules(run(fixture({ [SURFACE]: null }))).sort(), ['missing_seam_file', 'missing_seam_file', 'missing_seam_file'])
  })

  test('a live-driver provider schema outside CODING_SWARM_TOOLS (dead schema) fails closed', () => {
    const dead = DRIVER_SRC.replace(
      'export const OPTION7_PI_TOOLS = [BASH_PI_TOOL]',
      "const HTTP_SEND_TOOL = { name: 'http_send', parameters: {} }\nexport const OPTION7_PI_TOOLS = [BASH_PI_TOOL, HTTP_SEND_TOOL]",
    )
    const report = run(fixture({ [DRIVER]: dead }))
    assert.deepEqual(rules(report), ['undeclared_driver_tool'])
    assert.equal(report.violations[0]!.file, DRIVER)
    assert.ok(report.violations[0]!.detail.includes("'http_send' is offered by OPTION7_PI_TOOLS but is not a CODING_SWARM_TOOLS schema"))
  })

  test('Coordinator schemas must be registered in OPTION7_PI_TOOLS (never silently stripped)', () => {
    const coord = `${ENGINE}/coding-swarm/coordinator-tool-surface.ts`
    const coordSrc = [
      "export const SPAWN_WORKER_PI_TOOL = { name: 'spawn_worker', parameters: {} }",
      'export const COORDINATOR_SWARM_TOOLS = [SPAWN_WORKER_PI_TOOL]',
    ].join('\n')
    const registered = [
      "import { BASH_PI_TOOL } from './coding-swarm/tool-surface.ts'",
      "import { SPAWN_WORKER_PI_TOOL } from './coding-swarm/coordinator-tool-surface.ts'",
      'export const OPTION7_PI_TOOLS = [BASH_PI_TOOL, SPAWN_WORKER_PI_TOOL]',
    ].join('\n')
    assert.deepEqual(rules(run(fixture({ [coord]: coordSrc, [DRIVER]: registered }))), [])
    const stripped = run(fixture({ [coord]: coordSrc }))
    assert.deepEqual(rules(stripped), ['stripped_coordinator_tool'])
    assert.equal(stripped.violations[0]!.file, coord)
    assert.ok(stripped.violations[0]!.detail.includes("'spawn_worker' is a COORDINATOR_SWARM_TOOLS schema missing from OPTION7_PI_TOOLS"))
  })

  test('an unresolvable or missing OPTION7_PI_TOOLS declaration fails closed', () => {
    const spread = DRIVER_SRC.replace('[BASH_PI_TOOL]', '[BASH_PI_TOOL, ...legacyTools]')
    assert.deepEqual(rules(run(fixture({ [DRIVER]: spread }))), ['unresolved_schema'])
    assert.deepEqual(rules(run(fixture({ [DRIVER]: null }))), ['missing_seam_file'])
  })

  test('new orphan skill files and phantom skill tool calls fail; baselined ones pass', () => {
    const report = run(fixture({ [`${ENGINE}/skill-loader.ts`]: 'export {}', 'src/skills/chains.md': 'Call `teleport_session(...)`.' }))
    assert.deepEqual(rules(report).sort(), ['orphan_skill', 'phantom_skill_tool'])
    const baselined = JSON.stringify({ pipelineFlags: ['KOVO_V10_OLD_STAGE'], orphanSkills: ['src/skills/chains.md'], phantomSkillToolRefs: ['src/skills/chains.md#teleport_session'] })
    assert.deepEqual(rules(run(fixture({ [`${ENGINE}/skill-loader.ts`]: 'export {}', 'src/skills/chains.md': 'Call `teleport_session(...)`.', 'scripts/pipeline-flags-baseline.json': baselined }))), [])
  })

  test('--update-baseline only lowers: drops stale entries, refuses new flags', () => {
    const stale = JSON.stringify({ pipelineFlags: ['KOVO_V10_OLD_STAGE', 'KOVO_V11_RETIRED'], orphanSkills: [], phantomSkillToolRefs: [] })
    const root = fixture({ 'scripts/pipeline-flags-baseline.json': stale })
    const pass = cli('--root', root)
    assert.equal(pass.status, 0, pass.stderr)
    assert.ok(pass.stdout.includes('lowerable') && pass.stdout.includes('KOVO_V11_RETIRED'))
    assert.equal(cli('--root', root, '--update-baseline').status, 0)
    assert.deepEqual(readBaseline(join(root, 'scripts/pipeline-flags-baseline.json')).pipelineFlags, ['KOVO_V10_OLD_STAGE'])

    const raised = fixture({ 'src/server/engine/new-stage.ts': "export const on = process.env.KOVO_V99_NEW_FLAG === '1'" })
    const before = readFileSync(join(raised, 'scripts/pipeline-flags-baseline.json'), 'utf8')
    const refused = cli('--root', raised, '--update-baseline')
    assert.equal(refused.status, 1)
    assert.ok(refused.stderr.includes('REFUSED') && refused.stderr.includes('KOVO_V99_NEW_FLAG'), refused.stderr)
    assert.equal(readFileSync(join(raised, 'scripts/pipeline-flags-baseline.json'), 'utf8'), before)
  })
})
