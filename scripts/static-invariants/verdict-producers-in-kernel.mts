/**
 * A verdict producer lives in the confirmation kernel (W0-B / R3-05): no file under `src/**` outside
 * `scripts/kernel-manifest.json` exports a kernel-shaped name, exports a function with a `*Verdict` return type, or
 * builds `{ confirmed: true }`, except at a justified `VERDICT_TRIPWIRE_ALLOWLIST` site that still exists.
 *
 * The scan is `scripts/kernel-verdict-tripwire.ts`. It runs here because the code that trips it is by definition NOT a
 * kernel file: the self-check's kernel step skips such a diff, and the test selection defers
 * `tests/arch-w0b-kernel-gov.test.ts`, so branches first heard of a violation from the merge gate
 * (repeat merge-train failure class 74a216118a98).
 */
import type { FixtureFiles, RepoInvariant } from '../check-repo-invariants.mts'
import { KERNEL_MANIFEST_REL_PATH, parseKernelManifestText } from '../kernel-manifest-membership.ts'
import {
  formatVerdictTripwireViolation,
  scanVerdictTripwires,
  VERDICT_TRIPWIRE_ALLOWLIST,
  type VerdictTripwireAllowEntry,
} from '../kernel-verdict-tripwire.ts'

/** Source with one hit at an allowlisted site. */
function siteSource({ rule, context }: VerdictTripwireAllowEntry): string {
  const [head, ...inner] = context.split('>')
  switch (rule) {
    case 'kernel-export-name':
      return `export function ${context}() {}\n`
    case 'verdict-return-type':
      return `export function ${context}(): SampleVerdict { return sample }\n`
    case 'confirmed-true-literal':
      return `const ${head} = ${inner.map(n => `{ ${n}: `).join('')}{ confirmed: true }${' }'.repeat(inner.length)}\n`
  }
}

/** A tree in which every allowlist entry is live, so none reads as stale. */
function allowlistedSites(): FixtureFiles {
  const files: Record<string, string> = {}
  for (const entry of VERDICT_TRIPWIRE_ALLOWLIST)
    files[entry.file] = (files[entry.file] ?? '') + siteSource(entry).repeat(entry.maxHits)
  return files
}

const KERNEL = 'src/server/kernel/sample.ts'
const SETTLER = 'src/server/verify/coding-prove/prove-sample.ts'
const clean: FixtureFiles = {
  ...allowlistedSites(),
  [KERNEL_MANIFEST_REL_PATH]: JSON.stringify({ version: 1, files: [KERNEL] }),
  [KERNEL]: 'export function judgeSample(): SampleVerdict { return { confirmed: true } }\n',
  [SETTLER]:
    'export function settleSample(v: SampleVerdict): SampleResult { return { verdict: v } }\n',
}

export const invariant: RepoInvariant = {
  id: 'verdict-producers-in-kernel',
  description: 'only confirmation-kernel files produce verdicts (kernel-verdict-tripwire.ts)',
  check(ctx) {
    const kernel = parseKernelManifestText(
      ctx.read(KERNEL_MANIFEST_REL_PATH),
      KERNEL_MANIFEST_REL_PATH,
    )
    const { violations, staleAllowlist } = scanVerdictTripwires(
      { srcFiles: ctx.files('src'), read: ctx.read, sourceFile: ctx.sourceFile },
      kernel,
    )
    return [
      ...violations.map(formatVerdictTripwireViolation),
      ...staleAllowlist.map(
        e =>
          `${e.file}: stale VERDICT_TRIPWIRE_ALLOWLIST entry [${e.rule}] ${e.context}: delete it`,
      ),
    ]
  },
  fixtures: {
    clean,
    violating: {
      ...clean,
      [SETTLER]: 'export function settleSample(): SampleVerdict { return sample }\n',
      'src/server/verify/coding-prove/prove-auto-sample.ts':
        'function settleAuto() { const receipt = { confirmed: true }; return receipt }\n',
      'src/server/runtime/sample.ts': 'export function assessSample() { return 1 }\n',
    },
  },
}
