// @coord-callable: Run a conflict-free 1-worker-per-oracle $0 cassette-climb wave over synced Proof-GT cassettes
import { execFileSync, spawn } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { basename, dirname, join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import { z } from 'zod'
import { redact } from '../src/server/redact.ts'
import { atomicWriteJsonSync } from './lib/atomic-json.mts'
import { resolveKovoTmpDir } from './lib/kovo-tmpdir.mjs'
import { DISPATCH_SCRIPT_NAME } from './lib/merge-train-dispatch-owners.mts'
import { PROOF_GT_CEILING_DRUM } from './lib/merge-train-drum-autotag.mts'
import {
  poolRemoteRun,
  schedulerPool,
  terminateActiveChildren,
} from './lib/post-land-pool-verifier.mts'
import { shellQuote } from './lib/pool-remote-run.mts'
import { PIN_BUNDLE_SHELL, PROOF_GT_BUNDLES_DIR } from './lib/proof-gt-bundle-pin.mts'
import { PROOF_GT_REPORT_SCHEMA } from './lib/proof-gt-pair-accounting.mts'
import './lib/script-beacon.mts' // [stale-watch]

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const CASSETTE_DIR = '~/.cache/kovo/proof-gt-cassettes'
const DEFAULT_BUNDLES = {
  latest: `${CASSETTE_DIR}/latest.jsonl.gz`,
  rep12: `${CASSETTE_DIR}/rep12-latest.jsonl.gz`,
} as const
const REPORT_MARKER = 'KOVO_PROOF_GT_CLIMB_REPORT'
const USAGE = [
  'Usage: node scripts/proof-gt-cassette-climb.mts [--dry-run | --launch]',
  '       [--cassettes <pool-node path>] [--min-cases <positive integer>] [--dag <output.json>]',
  'Runs one wave against the locally checked-out commit through the remote pool.',
  'By default, prints the plan. --dag saves the active wave and its briefs. --launch dispatches the wave.',
  `The remote cassette defaults to ${CASSETTE_DIR}/latest.jsonl.gz, then rep12-latest.jsonl.gz.`,
].join('\n')

export const ORACLE_LANES = [
  {
    id: 'tenancy',
    oracleFiles: ['src/server/kernel/oracles/tenancy-canary.ts'],
    rejectCodes: ['tenancy'],
    buckets: [
      'victim_object_binding_missing',
      'missing_same_object_anon_control',
      'intervening_share_or_grant',
      'probe_target_object_mismatch',
      'baseline_id_invalid',
      'invalid_tenant_attribution',
      'victim_anchor_public_or_shared',
    ],
  },
  {
    id: 'rbac',
    oracleFiles: ['src/server/kernel/oracles/intra-tenant-rbac.ts'],
    rejectCodes: ['rbac'],
    buckets: ['missing_role_restriction_premise', 'privileged_field_mismatch'],
  },
  {
    id: 'browser',
    // P2-2B-3: causal `browser_exec` (the Playwright custody gate and the `browser_sink` leaf).
    oracleFiles: [
      'src/server/kernel/causal/adapters/browser-exec-parity.ts',
      'src/server/kernel/causal/effects/browser-sink-effect.ts',
    ],
    rejectCodes: ['browser'],
    buckets: [
      'xss_stored_privileged_writer',
      'browser_exec_stored_write_missing',
      'executing_frame_off_page',
      'clean_twin_not_same_page',
      'binding_not_invoked',
    ],
  },
  {
    id: 'redirect',
    oracleFiles: ['src/server/kernel/oracles/header-contract.ts'],
    rejectCodes: ['header-contract'],
    buckets: ['redirect_location_not_canary_origin', 'redirect_unsafe_method_csrf_protected'],
  },
  {
    id: 'oob',
    // P2-2B-5: causal `oob_custody` (the sealed control-twin gate, the `oob_callback` leaf and its K4 boundary tier).
    oracleFiles: [
      'src/server/kernel/causal/adapters/non-authz-causal-adapter.ts',
      'src/server/kernel/causal/effects/oob-blind-exec-effect.ts',
      'src/server/kernel/causal/adapters/oob-boundary-tier.ts',
    ],
    rejectCodes: ['oob'],
    buckets: ['oob_external_blind_webhook_only', 'oob_no_connection_hit'],
  },
  {
    id: 'protocol',
    oracleFiles: [
      'src/server/kernel/oracles/protocol-state-mixed-race.ts',
      'src/server/kernel/causal/credential-custody.ts',
    ],
    rejectCodes: ['protocol-state', 'missing-authentication'],
    buckets: ['missing_protocol_state_custody', 'credential_lifecycle'],
  },
] as const

const caseIdentity = {
  caseId: z.string().min(1),
  findingId: z.string().min(1),
  app: z.string().min(1),
  isDecoy: z.boolean(),
}
const replayCase = z.discriminatedUnion('verdictKind', [
  z.object({
    ...caseIdentity,
    verdictKind: z.literal('rejected'),
    rejectReason: z.string().min(1),
  }),
  z.object({ ...caseIdentity, verdictKind: z.literal('confirmed'), rejectReason: z.null() }),
  z.object({ ...caseIdentity, verdictKind: z.literal('unreplayable'), rejectReason: z.string() }),
])
const replayEnvelope = z.object({
  bundleSource: z.enum(['explicit', 'latest', 'rep12']),
  bundleSha256: z.string().regex(/^[a-f0-9]{64}$/),
  /** The immutable file name behind the alias; empty when the node still holds a plain file. */
  published: z.string().regex(/^(?:[a-f0-9]{16}\.jsonl(?:\.gz)?)?$/),
  report: z.object({
    schema: z.literal(PROOF_GT_REPORT_SCHEMA),
    fpP0: z.int().nonnegative(),
    gatePassed: z.boolean(),
    cases: z.array(replayCase),
  }),
})

type OracleLane = (typeof ORACLE_LANES)[number]
type ReplayCase = z.infer<typeof replayCase>
type RejectedFinding = Pick<
  Extract<ReplayCase, { verdictKind: 'rejected' }>,
  'app' | 'findingId' | 'caseId' | 'rejectReason'
>
type RankedLane = OracleLane & { readonly cases: readonly RejectedFinding[] }

export function groupRejectedFindings(cases: readonly ReplayCase[], minCases: number) {
  const groups = ORACLE_LANES.map(lane => ({ ...lane, cases: new Array<RejectedFinding>() }))
  const laneByBucket = new Map<string, (typeof groups)[number]>()
  for (const group of groups) {
    for (const bucket of group.buckets) {
      if (laneByBucket.has(bucket)) throw new Error(`ambiguous reject bucket ${bucket}`)
      laneByBucket.set(bucket, group)
    }
  }
  const unassigned: RejectedFinding[] = []
  for (const row of cases) {
    if (row.isDecoy || row.verdictKind !== 'rejected') continue
    const { app, findingId, caseId, rejectReason } = row
    const group = laneByBucket.get(rejectReason)?.cases ?? unassigned
    group.push({ app, findingId, caseId, rejectReason })
  }
  const lanes: RankedLane[] = groups
    .filter(lane => lane.cases.length >= minCases)
    .sort((a, b) => b.cases.length - a.cases.length || a.id.localeCompare(b.id))
  return { lanes, unassigned }
}

function nodePath(path: string): string {
  return path.startsWith('~/') ? `"$HOME"/${shellQuote(path.slice(2))}` : shellQuote(path)
}

function replayCommand(cassettes: string | undefined, nonce: string): string {
  const { latest, rep12 } = DEFAULT_BUNDLES
  const assignment =
    cassettes === undefined
      ? [
          `cassettes=${nodePath(latest)}; source=latest`,
          `if [ ! -f "$cassettes" ]; then cassettes=${nodePath(rep12)}; source=rep12; fi`,
        ]
      : [`cassettes=${nodePath(cassettes)}; source=explicit`]
  const frame = `${REPORT_MARKER} ${nonce} `
  return [
    'set -eu',
    ...assignment,
    'scratch=$(mktemp -d "$KOVO_TMPDIR/proof-gt-climb.XXXXXX")',
    `trap 'rm -rf -- "$scratch"' EXIT`,
    ...PIN_BUNDLE_SHELL,
    'node scripts/proof-gt-replay.mts --cassettes "$pinned" --fail-on-fp --json "$scratch/report.json" >/dev/null',
    'after=$(sha256sum < "$pinned"); if [ "${after%% *}" != "$digest" ]; then echo "Cassette bundle changed during replay" >&2; exit 1; fi',
    `node --input-type=module -e ${shellQuote(
      'import { readFileSync } from "node:fs"; ' +
        'const [frame, bundleSource, bundleSha256, published, path] = process.argv.slice(1); ' +
        'const report = JSON.parse(readFileSync(path, "utf8")); ' +
        'console.log(frame + JSON.stringify({ bundleSource, bundleSha256, published, report }));',
    )} ${shellQuote(frame)} "$source" "$digest" "$published" "$scratch/report.json"`,
  ].join('\n')
}

async function replayOnPool(cassettes: string | undefined, sha: string) {
  const pool = schedulerPool(ROOT)
  const run = await poolRemoteRun(ROOT, pool, {
    cmd: nonce => replayCommand(cassettes, nonce),
    jobName: 'proof-gt-cassette-climb',
    sha,
    tag: 'PROOF_GT_CASSETTE_CLIMB',
    deadlineMs: pool.now(),
  })
  if (run.kind === 'defer') throw new Error(`pool replay deferred (${run.reason})`)
  if (run.kind === 'error') throw new Error(`pool replay failed (${run.detail})`)
  if (run.rc !== 0) throw new Error(`replay on ${run.node} exited ${run.rc}\n${run.output.trim()}`)
  const prefix = `${REPORT_MARKER} ${run.nonce} `
  const [frame, duplicate] = run.output.split('\n').filter(line => line.startsWith(prefix))
  if (frame === undefined || duplicate !== undefined)
    throw new Error(`expected one replay report from ${run.node}`)
  const { bundleSource, bundleSha256, published, report } = replayEnvelope.parse(
    JSON.parse(frame.slice(prefix.length)),
  )
  if (!report.gatePassed || report.fpP0 !== 0)
    throw new Error(`replay twin gate failed (fpP0=${report.fpP0})`)
  // The brief names the immutable bundle, so a later sync never changes what the lane worker reads.
  const synced =
    published === '' ? undefined : `${CASSETTE_DIR}/${PROOF_GT_BUNDLES_DIR}/${published}`
  const path = bundleSource === 'explicit' ? cassettes : (synced ?? DEFAULT_BUNDLES[bundleSource])
  if (path === undefined || (cassettes !== undefined && bundleSource !== 'explicit'))
    throw new Error('replay used an unexpected bundle source')
  return {
    node: run.node,
    bundle: { path, sha256: bundleSha256, replayBase: sha },
    cases: report.cases,
  }
}

interface Bundle {
  readonly path: string
  readonly sha256: string
  readonly replayBase: string
}

function laneWork(lane: RankedLane, bundle: Bundle, waveId: string) {
  const stream = `proof-gt-climb-${lane.id}-${waveId}`
  const rejectCodes = lane.rejectCodes.map(
    name => `src/server/verify/leads/reject-codes/${name}.ts`,
  )
  const helpers = lane.oracleFiles.map(file =>
    join(dirname(file), 'cassette-climb', basename(file)),
  )
  const lease = [
    ...lane.oracleFiles,
    ...rejectCodes,
    ...helpers,
    ...['corpus', 'pin-signatures'].map(
      dir => `tests/parity/${dir}/proof-gt-climb-${lane.id}-*.json`,
    ),
  ]
  const brief =
    [
      `# Proof-GT cassette climb for ${lane.id}`,
      '',
      `Owned oracle files: ${lane.oracleFiles.map(file => `\`${file}\``).join(', ')}`,
      `Synced cassette bundle: ${JSON.stringify(bundle.path)}`,
      `Bundle SHA-256: ${bundle.sha256}`,
      `Coordinator replay base: ${bundle.replayBase}`,
      '',
      'Work offline from recorded cassettes on the assigned pool node. All rows below are replay metadata.',
      '',
      '```jsonl',
      ...lane.cases.map(row => JSON.stringify(row)),
      '```',
      '',
      'Copy the synced bundle to node scratch (keep its filename extension) and verify the SHA-256 above.',
      'Capture a fresh baseline before editing by running the offline replay locally on your pool node (target <5s):',
      '```sh',
      'node scripts/proof-gt-replay.mts --cassettes "$BUNDLE" --fail-on-fp --json "$BASELINE"',
      '```',
      'Inspect every listed case ID in the replay JSON. Batch all evidence-backed, framework-agnostic Bitter Lesson fixes',
      'for this lane into one PR. Keep all host-evidence requirements. Use leased helper paths if an oracle needs extraction.',
      'Keep changes inside the lane lease and add lane-prefixed rejecting pins. Put all fixable cases in this PR.',
      'Leave a case rejected if its recorded evidence cannot establish the contract. Document the evidence gap in the PR.',
      '',
      'Loop on the full bundle, with all clean twins, until the report proves +K real flips (K > 0):',
      '```sh',
      'node scripts/proof-gt-replay.mts --cassettes "$BUNDLE" --baseline "$BASELINE" --fail-on-fp --json "$AFTER"',
      '```',
      'Report the listed case IDs in delta.newlyUnlocked, a matching increase in provable0fp, no regressions, and fpP0 === 0.',
      'Pass the parity suite with the lane’s rejecting pins and the kernel firewalls:',
      '```sh',
      'node --test --test-concurrency=4 tests/kernel-parity-pin.test.ts',
      'node scripts/check-kernel-purity.ts --strict-verdict-core',
      'node scripts/check-kernel-evidence-firewall.ts',
      'node scripts/check-lossless-binding-firewall.ts',
      '```',
      'Use the dispatcher’s async post-merge R3-05 review and let the merge train regenerate shared manifests.',
    ].join('\n') + '\n'
  const job = {
    stream,
    title: `Proof-GT cassette climb for ${lane.id}`,
    why: `Review ${lane.cases.length} rejected Proof-GT cases with full-bundle clean-twin replay`,
    mode: 'implement',
    lease,
    exclusive: true,
    kernelReview: true,
    syncKernelReview: false,
    drum: PROOF_GT_CEILING_DRUM,
    priority: 'high',
  } as const
  return { job, brief }
}

async function main(): Promise<number> {
  const { values } = parseArgs({
    options: {
      cassettes: { type: 'string' },
      'min-cases': { type: 'string', default: '1' },
      dag: { type: 'string' },
      'dry-run': { type: 'boolean' },
      launch: { type: 'boolean' },
      help: { type: 'boolean', short: 'h' },
    },
  })
  if (values.help) {
    process.stdout.write(`${USAGE}\n`)
    return 0
  }
  if (values.launch && values['dry-run']) throw new Error('choose either --launch or --dry-run')
  if (values.cassettes === '' || values.dag === '')
    throw new Error('--cassettes and --dag require non-empty paths')
  const minCases = Number(values['min-cases'])
  if (!Number.isSafeInteger(minCases) || minCases < 1 || String(minCases) !== values['min-cases']) {
    throw new Error('--min-cases must be a positive integer')
  }

  let interrupted = false
  let dispatch: ReturnType<typeof spawn> | undefined
  const stop = () => {
    interrupted = true
    terminateActiveChildren()
    dispatch?.kill('SIGTERM')
  }
  process.on('SIGTERM', stop)
  try {
    const replayBase = execFileSync('git', ['rev-parse', '--verify', 'HEAD'], {
      cwd: ROOT,
      encoding: 'utf8',
    }).trim()
    const { node, bundle, cases } = await replayOnPool(values.cassettes, replayBase)
    if (interrupted) return 143
    const { lanes, unassigned } = groupRejectedFindings(cases, minCases)
    const waveId = randomUUID().replaceAll('-', '')
    const work = lanes.map(lane => laneWork(lane, bundle, waveId))
    const requestedDag = values.dag === undefined || work.length === 0 ? null : resolve(values.dag)
    const parent = requestedDag === null ? null : dirname(requestedDag)
    if (parent !== null) mkdirSync(parent, { recursive: true })
    const stage =
      work.length === 0 || (parent === null && !values.launch)
        ? null
        : mkdtempSync(join(parent ?? resolveKovoTmpDir(), 'proof-gt-climb-'))
    const dagPath = requestedDag ?? (stage === null ? null : join(stage, 'dag.json'))
    let published = false
    try {
      const entries = work.map(({ job, brief }) => {
        const filename = `${job.stream}.md`
        if (stage !== null) writeFileSync(join(stage, filename), brief, { mode: 0o600 })
        const promptFile =
          stage !== null && dagPath !== null
            ? relative(dirname(dagPath), join(stage, filename))
            : filename
        return { job: { ...job, promptFile }, brief }
      })
      const dag = entries.map(({ job }) => job)
      if (dagPath !== null) atomicWriteJsonSync(dagPath, dag)
      published = requestedDag !== null
      const briefs = Object.fromEntries(entries.map(({ job, brief }) => [job.promptFile, brief]))
      process.stdout.write(
        `${JSON.stringify({ node, bundle, lanes, unassigned, dagPath, dag, briefs }, null, 2)}\n`,
      )
      if (!values.launch || dagPath === null) return 0

      dispatch = spawn(
        process.execPath,
        [
          join('scripts', DISPATCH_SCRIPT_NAME),
          '--dag',
          dagPath,
          '--pool',
          'remote',
          '--auto-merge',
        ],
        {
          cwd: ROOT,
          stdio: 'inherit',
        },
      )
      const [code, signal] = await once(dispatch, 'close')
      if (interrupted) return 143
      if (typeof code === 'number') return code
      throw new Error(`kovo-dispatch terminated by ${signal}`)
    } finally {
      if (stage !== null && !published) rmSync(stage, { recursive: true, force: true })
    }
  } catch (error) {
    if (interrupted) return 143
    throw error
  } finally {
    process.off('SIGTERM', stop)
  }
}

if (import.meta.main) {
  try {
    process.exitCode = await main()
  } catch (error) {
    process.stderr.write(
      `proof-gt-cassette-climb: ${redact(error instanceof Error ? error.message : String(error))}\n`,
    )
    process.exitCode = 2
  }
}
