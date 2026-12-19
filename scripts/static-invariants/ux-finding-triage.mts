/**
 * Finding triage UI wiring, static half of `tests/ux-finding-triage.test.ts` (the triage persistence and vocabulary
 * stay runtime tests there): `actions-triage.ts` exposes the triage / patch-review server functions and delegates to
 * `app/rpc/triage.ts` (which reaches the findings repository port); the inspector renders the triage bar and the
 * patch proposal Approve/Reject controls; the findings list shows triage badges; the report embeds the shared
 * `PatchProposalCard` with its review controls.
 */
import type { RepoInvariant } from '../check-repo-invariants.mts'

const ACTIONS = 'src/actions-triage.ts'
const RPC = 'src/server/app/rpc/triage.ts'
const VIEWS = 'src/components/run/views'
const INSPECTOR = [
  `${VIEWS}/findings-inspector.tsx`,
  `${VIEWS}/finding-patch-proposals.tsx`,
] as const
const FINDINGS = `${VIEWS}/findings.tsx`
const REPORT = `${VIEWS}/report.tsx`

/** [files whose joined text must match, required patterns]. */
const PINS: ReadonlyArray<readonly [readonly string[], readonly RegExp[]]> = [
  [
    [ACTIONS],
    [
      /export const triageFindingAction = createServerFn/,
      /export const reviewPatchProposalAction = createServerFn/,
      // W2-D: handlers delegate to src/server/app/rpc/triage.ts, which reaches the findings repository port.
      /triageRpc\.triageFinding\(actionContext\(\), data\)/,
    ],
  ],
  [[RPC], [/findings\(\)\.triageFinding\(/, /findings\(\)\.updatePatchProposalReview\(/]],
  [
    INSPECTOR,
    [
      /triageFindingAction/,
      /reviewPatchProposalAction/,
      /data-slot="finding-triage-bar"/,
      /aria-label="Triage status"/,
      /aria-label="Severity override"/,
      /aria-label="Operator triage notes"/,
      /export function PatchProposalReview/,
      /aria-label="Patch review notes"/,
      /Approve/,
      /Reject/,
      /export function PatchProposalCard\([\s\S]*?<PatchProposalReview /,
    ],
  ],
  [[FINDINGS], [/FindingTriageBadges/]],
  [
    [REPORT],
    [
      /PatchProposalCard,[\s\S]*?from '\.\/findings-inspector\.tsx'/,
      /<PatchProposalCard [^>]*onReviewed=/,
    ],
  ],
]

const CLEAN = {
  [ACTIONS]: `export const triageFindingAction = createServerFn().handler(({ data }) =>
  triageRpc.triageFinding(actionContext(), data))
export const reviewPatchProposalAction = createServerFn()
`,
  [RPC]: 'findings().triageFinding(input)\nfindings().updatePatchProposalReview(input)\n',
  [INSPECTOR[0]]: `import { triageFindingAction, reviewPatchProposalAction } from '../../../actions-triage.ts'
export const Bar = () => <div data-slot="finding-triage-bar"><select aria-label="Triage status" />
  <select aria-label="Severity override" /><textarea aria-label="Operator triage notes" /></div>
`,
  [INSPECTOR[1]]: `export function PatchProposalReview() { return <><textarea aria-label="Patch review notes" />
  <button>Approve</button><button>Reject</button></> }
export function PatchProposalCard() { return <PatchProposalReview /> }
`,
  [FINDINGS]: 'export const List = () => <FindingTriageBadges />\n',
  [REPORT]: `import {
  PatchProposalCard,
} from './findings-inspector.tsx'
export const R = () => <PatchProposalCard proposal={p} onReviewed={reload} />
`,
}

export const invariant: RepoInvariant = {
  id: 'ux-finding-triage',
  description:
    'triage server functions, triage bar, triage badges and patch Approve/Reject controls stay wired',
  check(ctx) {
    const out: string[] = []
    for (const [files, patterns] of PINS) {
      const text = files.map(f => ctx.read(f)).join('\n')
      for (const re of patterns)
        if (!re.test(text)) out.push(`${files.join(' + ')} must match ${re}`)
    }
    return out
  },
  fixtures: {
    clean: CLEAN,
    violating: { ...CLEAN, [FINDINGS]: 'export const List = () => null\n' },
  },
}
