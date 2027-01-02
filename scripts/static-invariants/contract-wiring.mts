/**
 * Contract wiring non-regressions (Contracts 3 + 4), static half of `tests/contract-wiring.test.ts` (the
 * RunCommand / guardrail / persona-adapter wiring contracts stay there):
 *
 * 3. Zero `GUARDIAN_*` env lookups and zero `guardian.sqlite` references in `src/`, `worker/` and `scripts/serve.ts`
 *    (the pre-rename data dir and env surface never come back as silent fallbacks).
 * 4. Removed duplicative UI controls stay removed: no worker concurrency / max-turns / scan-depth knobs in the new-run
 *    sheet, no user-facing handle or canary-marker inputs in the `PersonaFormModal` family, no write rules in the lab
 *    tab, no environment choice in the project forms (Kovo scans only local labs), no "Model settings" entry in the app shell.
 */
import type { RepoInvariant } from '../check-repo-invariants.mts'

const SCAN_ROOTS = ['src', 'worker'] as const
const SERVE = 'scripts/serve.ts'
const MIN_SCANNED = 50
const NEW_RUN_SHEET = 'src/components/project/ProjectNewRunSheet.tsx'
const LAB_TAB = 'src/components/project/ProjectLabTab.tsx'
const PROJECT_FORMS = [
  'src/routes/index.tsx',
  'src/components/project/ProjectEditModal.tsx',
] as const
const APP_SHELL = 'src/components/shell/AppShell.tsx'
/** `PersonaFormModal.tsx` (entry point) followed by the sibling modules it is split into. */
const MODAL_FILES = [
  'src/components/project/PersonaFormModal.tsx',
  'src/components/project/persona-form-model.ts',
  'src/components/project/usePersonaCaptureBrowser.ts',
  'src/components/project/PersonaCaptureBrowserPanel.tsx',
  'src/components/project/PersonaFormSteps.tsx',
  'src/components/project/PersonaCredentialsStep.tsx',
] as const
/** [file(s), forbidden pattern, what it reintroduces]. */
const REMOVED_UI: ReadonlyArray<readonly [readonly string[], RegExp, string]> = [
  [[NEW_RUN_SHEET], /workerConcurrency/, 'workerConcurrency'],
  [[NEW_RUN_SHEET], /workerMaxTurns/, 'workerMaxTurns'],
  [[NEW_RUN_SHEET], /scan\s+depth/i, '"Scan depth"'],
  [MODAL_FILES, /name=["']handle["']/, 'a user-facing handle input'],
  [MODAL_FILES, /\bsetHandle\b/, 'setHandle state for a user-facing Handle input'],
  [MODAL_FILES, />\s*Handle\s*</i, 'a user-facing Handle label'],
  [MODAL_FILES, /name=["']canaryMarkers["']/, 'a canaryMarkers input'],
  [MODAL_FILES, /\bsetCanaryMarkers\b/, 'setCanaryMarkers state'],
  [MODAL_FILES, /canary\s+markers?/i, 'canaryMarkers UI copy'],
  [[LAB_TAB], /sandbox\w*Allowlist/i, 'write rules'],
  [PROJECT_FORMS, /name=["']environment["']/, 'an environment choice'],
  [[APP_SHELL], /model\s+settings/i, '"Model settings"'],
]

const CLEAN = {
  ...Object.fromEntries(
    Array.from({ length: MIN_SCANNED }, (_, i) => [`src/server/m${i}.ts`, 'export const m = 1\n']),
  ),
  'worker/bridge.ts': "const dataDir = process.env.KOVO_DATA_DIR ?? 'kovo.sqlite'\n",
  [SERVE]: 'export const serve = 1\n',
  [NEW_RUN_SHEET]: 'export const Sheet = () => null\n',
  ...Object.fromEntries(MODAL_FILES.map(f => [f, 'export const roleLabel = 1\n'])),
  [LAB_TAB]: 'export const Tab = () => null\n',
  ...Object.fromEntries(PROJECT_FORMS.map(f => [f, 'export const Form = () => null\n'])),
  [APP_SHELL]: 'export const Shell = () => null\n',
}

export const invariant: RepoInvariant = {
  id: 'contract-wiring',
  description:
    'no GUARDIAN_* env / guardian.sqlite references; removed duplicative UI controls stay removed',
  check(ctx) {
    const out: string[] = []
    const files = [...SCAN_ROOTS.flatMap(root => ctx.files(root)), SERVE]
    if (files.length <= MIN_SCANNED)
      out.push(`expected > ${MIN_SCANNED} source files to scan, found ${files.length}`)
    for (const rel of files) {
      const text = ctx.read(rel)
      if (/\bGUARDIAN_[A-Z0-9_]+\b/.test(text))
        out.push(`${rel}: forbidden GUARDIAN_* env var reference`)
      if (/guardian\.sqlite/i.test(text)) out.push(`${rel}: forbidden guardian.sqlite reference`)
    }
    for (const [group, re, what] of REMOVED_UI) {
      const text = group.map(f => ctx.read(f)).join('\n')
      if (re.test(text)) out.push(`${group[0]} must not reintroduce ${what}`)
    }
    return out
  },
  fixtures: {
    clean: CLEAN,
    violating: {
      ...CLEAN,
      'worker/bridge.ts': "const dataDir = process.env.GUARDIAN_DATA_DIR ?? 'guardian.sqlite'\n",
      [MODAL_FILES[4]]: 'const [h, setHandle] = useState("")\n',
      [LAB_TAB]: 'void updateProjectSandboxAllowlistAction\n',
      [PROJECT_FORMS[0]]: '<select name="environment" />\n',
    },
  },
}
