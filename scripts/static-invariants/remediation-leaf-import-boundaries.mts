/**
 * Remediation leaf-import boundary (Council #38 W0 leaf extract), migrated from
 * `tests/remediation-leaf-import-boundaries.test.ts`: `src/server/remediation/**` and
 * `src/server/app/compose/compose-run.ts` reach their leaf helpers through permanent homes, so the cutover can delete
 * legacy `verify/{inline,script,compiler}` (and the deleted `discovery/graph` crawlers) without breaking patch
 * generation or the Gate-6 patch retest. `verify/replay/` stays an allowed (and used) home.
 */
import { posix } from 'node:path'
import type { RepoInvariant } from '../check-repo-invariants.mts'

const SERVER_ROOT = 'src/server'
const COMPOSE_RUN = `${SERVER_ROOT}/app/compose/compose-run.ts`
const PATCH_WORKFLOW = `${SERVER_ROOT}/remediation/patch-workflow.ts`
const LEGACY_PREFIXES = [
  'verify/inline',
  'verify/script',
  'verify/compiler',
  'discovery/graph',
] as const
const REQUIRED_REPLAY = [
  `${SERVER_ROOT}/verify/replay/patch-retest-kernel.ts`,
  `${SERVER_ROOT}/verify/replay/composite-grant-helpers.ts`,
] as const
const SPECIFIER_RE = /(?:\bfrom\s*|\bimport\s*\(\s*|\bimport\s+)['"]([^'"]+)['"]/g
/** Sanity floor: the remediation walk must see the module family, not an empty directory. */
const MIN_SCANNED = 5

export const invariant: RepoInvariant = {
  id: 'remediation-leaf-import-boundaries',
  description:
    'remediation/** and compose-run.ts import nothing from legacy verify/{inline,script,compiler} or discovery/graph',
  check(ctx) {
    const out: string[] = []
    const scanned = [
      ...ctx.files(`${SERVER_ROOT}/remediation`).filter(rel => /\.tsx?$/.test(rel)),
      COMPOSE_RUN,
    ]
    if (scanned.length <= MIN_SCANNED)
      out.push(`scanned only ${scanned.length} files (expected > ${MIN_SCANNED})`)
    if (!scanned.includes(PATCH_WORKFLOW)) out.push(`${PATCH_WORKFLOW} not scanned`)
    const targets: string[] = []
    for (const rel of scanned) {
      for (const m of ctx.read(rel).matchAll(SPECIFIER_RE)) {
        const spec = m[1]!
        if (!spec.startsWith('.')) continue
        const target = posix.normalize(posix.join(posix.dirname(rel), spec))
        targets.push(target)
        if (LEGACY_PREFIXES.some(p => target.startsWith(`${SERVER_ROOT}/${p}/`)))
          out.push(`${rel} -> ${target}`)
      }
    }
    for (const req of REQUIRED_REPLAY)
      if (!targets.includes(req)) out.push(`verify/replay home unused: no import of ${req}`)
    return out
  },
  fixtures: {
    clean: {
      [PATCH_WORKFLOW]: [
        "import { retest } from '../verify/replay/patch-retest-kernel.ts'",
        "import { grant } from '../verify/replay/composite-grant-helpers.ts'",
      ].join('\n'),
      ...Object.fromEntries(
        [1, 2, 3, 4, 5].map(i => [
          `${SERVER_ROOT}/remediation/stage-${i}.ts`,
          "import { x } from './util.ts'\n",
        ]),
      ),
      [COMPOSE_RUN]: "import { patch } from '../../remediation/patch-workflow.ts'\n",
    },
    violating: {
      [PATCH_WORKFLOW]: "import { retest } from '../verify/inline/exec-verify.ts'\n",
      [`${SERVER_ROOT}/remediation/mine.ts`]:
        "import { mine } from '../discovery/graph/commit-diff.ts'\n",
      [COMPOSE_RUN]: 'export {}\n',
    },
  },
}
