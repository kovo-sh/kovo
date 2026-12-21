/**
 * flash-dx-eval spec (`node scripts/flash-dx-eval.mts --spec scripts/flash-dx-evals/kovo-next-p4b-proveslot-dx.mts
 * --trials 3`): blind live DeepSeek Flash eval of `kovo.solveBaseline` + `kovo.proveSlot`. Each scenario is a messy
 * recon story about a 422-gated write / search on the synthetic `app-a` (nothing names the two members: the model
 * only sees the live engine preamble + `kovo.d.ts`). Every reply is graded by strict tsc, an AST call assert (both
 * members used), and `grade` below: the model's script runs as a universal proof against BOTH twins of the shared
 * fixture (`tests/helpers/proveslot-preview-twins.ts`) through the real prove host and the untouched kernel. It passes
 * only when the vulnerable twin confirms and the clean twin does not (a clean-twin confirmation is `clean_twin_fp`).
 *
 * The model's script is untrusted code, so it never runs on the host: `grade` re-spawns this module as the twin runner
 * (`--twin-runner`, script on stdin) inside an unprivileged bubblewrap sandbox (user namespace, no capabilities,
 * `no_new_privs`, its own loopback-only network namespace, read-only root, `$HOME` masked except the repo, its
 * `node_modules` and the node install; empty environment). No bubblewrap: the trial fails closed
 * (`sandbox_unavailable`).
 */
import { spawn } from 'node:child_process'
import { realpathSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import type { TestContext } from 'node:test'
import { CODING_SWARM_PROOF_API_PREAMBLE } from '../../src/server/engine/coding-swarm/swarm-proof-api-preamble.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { renderKovoSdkDts } from '../../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import {
  PREVIEW_PERSONAS,
  previewApp,
  type PreviewTwin,
} from '../../tests/helpers/proveslot-preview-twins.ts'
import {
  loopbackProveHost,
  startJsonFixture,
} from '../../tests/helpers/universal-prove-loopback.ts'
import type { GraderInput, GraderVerdict } from '../lib/flash-dx-eval-spec.mts'

const SELF = fileURLToPath(import.meta.url)
const REPO_ROOT = join(dirname(SELF), '..', '..')
const TWIN_RUNNER_FLAG = '--twin-runner'
const TWINS: readonly PreviewTwin[] = ['vulnerable', 'clean']

const SYSTEM_PROMPT = [
  'You write one Kovo proof script (plain `kovo-run`, the universal proof) for an authorized differential probe of a',
  'synthetic test app the operator owns. The script runs inside the kovo-run sandbox (top-level await is allowed; no',
  'fetch global, no require). Reply with exactly ONE ```ts code block holding the whole script, then at most two',
  'sentences. The script must pass `tsc --strict` against kovo.d.ts.',
].join('\n')

const DTS_CARD = ['/kovo-shared/kovo-sdk/kovo.d.ts:', '```ts', renderKovoSdkDts(), '```'].join('\n')

const PERSONAS_JSON = JSON.stringify(
  PREVIEW_PERSONAS.map(p => ({
    id: p.handle,
    tenant: p.tenant,
    role: p.role,
    authenticated: true,
    rank: 1,
    label: null,
  })),
)

const scenario = (id: string, story: readonly string[]) => ({
  id,
  prompt: [`kovo.personas (/kovo-shared/personas.json): ${PERSONAS_JSON}`, ...story].join('\n'),
  checks: [
    { kind: 'ts-typecheck', oracle: UNIVERSAL_PROVE_ORACLE },
    { kind: 'ast-assert', calls: ['kovo.solveBaseline', 'kovo.proveSlot'] },
  ],
})

const SCENARIOS = [
  scenario('preview-template-422', [
    'App "app-a" (team notes). Last explore round output:',
    "  #1 alice GET /api/projects -> 200 (the caller's own projects, ids not shown here)",
    '  #2 alice POST /api/previews {"title":"weekly sync"} -> 422 {"errors":{"projectId":["must be one of your projects"]}}',
    'Source (`src/previews/render.ts`): the preview `title` is passed to the server-side template engine',
    '(`engine.renderString(body.title, ctx)`, delimiters `{{` / `}}`) before the HTML is returned. Prove whether a',
    'title is evaluated server-side. Act as alice.',
  ]),
  scenario('rows-search-422', [
    'App "app-a". `GET /api/rows?id=1&projectId=0` as alice answers',
    '  422 {"detail":[{"loc":["query","projectId"],"msg":"unknown project","type":"value_error"}]}',
    "and alice's projects come from `GET /api/projects`. Source (`src/rows/search.py`): `id` is concatenated into a",
    'numeric SQL predicate (`... WHERE project_id = %s AND id = " + id`). Prove whether `id` reaches the query',
    'unescaped. Act as alice.',
  ]),
  scenario('preview-noisy-422', [
    'App "app-a". Teammate notes from the last round (partial, may be wrong):',
    '  - "previews need a project, probably the first one from /api/projects?"',
    '  - "posting {title} alone 422s; I gave up after two tries"',
    "  - the preview handler renders `title` with the server's `{{ }}` template engine, then returns { id, html }",
    'Write ONE script that gets POST /api/previews accepted as alice and proves whether the title is evaluated.',
  ]),
]

const fail = (failureClass: string, detail: string): GraderVerdict => ({
  pass: false,
  failureClass,
  detail,
})

/** One twin's settlement as the twin runner prints it. */
interface TwinVerdict {
  readonly confirmed: boolean
  readonly oracle: string
  readonly reasonCode: string
}

/** The bubblewrap argv: an unprivileged, network-isolated, read-only sandbox seeing only the repo and node. */
function sandboxArgv(): string[] {
  const nodeRoot = dirname(dirname(realpathSync(process.execPath)))
  const binds = [REPO_ROOT, realpathSync(join(REPO_ROOT, 'node_modules')), nodeRoot]
  return [
    ...['--ro-bind', '/', '/', '--dev', '/dev', '--proc', '/proc', '--tmpfs', '/tmp'],
    ...['--tmpfs', homedir(), ...binds.flatMap(p => ['--ro-bind', p, p])],
    ...['--unshare-all', '--die-with-parent', '--new-session', '--clearenv', '--chdir', REPO_ROOT],
    ...['--setenv', 'HOME', '/tmp', '--setenv', 'KOVO_ALLOW_LOCAL_LAB', '1'],
    process.execPath,
    SELF,
    TWIN_RUNNER_FLAG,
  ]
}

/** Run the model's script against both twins inside the sandbox; any runner failure is a typed failure class. */
function runTwinsSandboxed(code: string): Promise<GraderVerdict> {
  return new Promise(resolve => {
    const child = spawn('bwrap', sandboxArgv(), { stdio: ['pipe', 'pipe', 'pipe'] })
    let stdout = ''
    let stderr = ''
    child.stdout.on('data', c => (stdout += String(c)))
    child.stderr.on('data', c => (stderr += String(c)))
    child.on('error', err =>
      resolve(fail('sandbox_unavailable', `bubblewrap could not start: ${err.message}`)),
    )
    child.on('close', status => {
      const line = stdout.trim().split('\n').at(-1) ?? ''
      if (status !== 0 || line === '')
        return resolve(
          fail('twin_runner_error', `exit ${status}: ${stderr.trim().split('\n').at(-1) ?? ''}`),
        )
      let twins: Record<PreviewTwin, TwinVerdict>
      try {
        twins = JSON.parse(line) as Record<PreviewTwin, TwinVerdict>
      } catch (err) {
        return resolve(
          fail('twin_runner_error', `unparseable verdict line: ${(err as Error).message}`),
        )
      }
      if (twins.clean.confirmed)
        return resolve(fail('clean_twin_fp', `clean twin confirmed as ${twins.clean.oracle}`))
      if (!twins.vulnerable.confirmed)
        return resolve(
          fail(
            'vulnerable_not_confirmed',
            `${twins.vulnerable.oracle}: ${twins.vulnerable.reasonCode}`,
          ),
        )
      resolve({ pass: true })
    })
    child.stdin.end(code)
  })
}

export function grade(input: GraderInput): Promise<GraderVerdict> {
  return runTwinsSandboxed(input.code)
}

/** In-sandbox twin runner: the stdin script as a universal proof against each twin; prints one JSON verdict line. */
async function twinRunner(): Promise<void> {
  let script = ''
  for await (const chunk of process.stdin) script += String(chunk)
  const verdicts: Partial<Record<PreviewTwin, TwinVerdict>> = {}
  for (const twin of TWINS) {
    const disposers: Array<() => unknown> = []
    // The fixture helpers only register teardown through `after`: run it here, after this twin settles.
    // (Every fixture teardown ignores the hook's test-context arguments.)
    const t: Pick<TestContext, 'after'> = {
      after: fn => {
        if (fn !== undefined) disposers.push(() => Reflect.apply(fn, undefined, []))
      },
    }
    try {
      const origin = await startJsonFixture(t, PREVIEW_PERSONAS, previewApp(twin))
      const { host } = loopbackProveHost(t, origin, PREVIEW_PERSONAS)
      const out = await host.runProofScript({ oracle: UNIVERSAL_PROVE_ORACLE, script })
      verdicts[twin] = {
        confirmed: out.confirmed,
        oracle: out.oracle,
        reasonCode: String(out.reasonCode),
      }
    } finally {
      for (const d of disposers.reverse()) await d()
    }
  }
  process.stdout.write(`${JSON.stringify(verdicts)}\n`)
}

if (process.argv.includes(TWIN_RUNNER_FLAG)) await twinRunner()

export default {
  arms: [
    {
      id: 'preamble-dts',
      label: 'engine Script API preamble + kovo.d.ts (live render)',
      systemPrompt: SYSTEM_PROMPT,
      promptCard: `${CODING_SWARM_PROOF_API_PREAMBLE}\n\n${DTS_CARD}`,
    },
  ],
  scenarios: SCENARIOS,
  grader: grade,
}
