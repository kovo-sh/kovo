// ORG-SIM mock-model swarm scripts (extracted from acme-org-server.mjs, which owns the gateway + wire serializers).
//
//   - `codingSwarmRootTurn`: the production engine's Root session (`src/server/engine/coding-swarm/`). Its
//     model-facing shell tool is `bash`; every probe / proof / board post is a host builtin — `kovo-run` (explore
//     script on stdin), `kovo-run --prove <oracle>` (proof script in a heredoc), `kovo-board` — and every other
//     command (the white-box source reads) runs in the worker's pooled workspace sandbox — a real kovo-worker sibling
//     spawned through docker-proxy. Results come back as `exit=<code>\n<text>`. The Root ends with `finish_scan`.
import { createHmac } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'
import {
  GITHUB_ORG,
  SEEDED_SIBLING_ANOMALY,
  SEEDED_VULN_HANDLERS,
  seededHandlerRef,
} from './seed-acme-repos.mjs'

const CALL_ID_RE = /^call_([a-z0-9]+)_t(\d+)_(\d+)(?:\|.*)?$/

/** Stateless turn index: our own call ids encode `t<turn>`; the next turn is max(prior)+1. */
export function nextTurnIndex(req) {
  let max = -1
  for (const c of req.priorCalls) {
    const m = CALL_ID_RE.exec(c.callId)
    if (m) max = Math.max(max, Number(m[2]))
  }
  return max + 1
}

export function convKeyOf(req) {
  const h = createHmac('sha256', 'org-sim-conv')
    .update(`${req.system.slice(0, 4000)}\u0000${req.firstUser.slice(0, 2000)}`)
    .digest('hex')
  return h.slice(0, 10)
}

/**
 * Source files the coding-swarm lead reads, one per seeded repo (>= 3 distinct repos, incl. the monorepo's code-only anomaly).
 * `marker` is the route literal the REAL file must contain: a jailed read that returned anything else does not count.
 */
export function swarmSourceTargets() {
  const sib = SEEDED_SIBLING_ANOMALY
  return [
    ...Object.values(SEEDED_VULN_HANDLERS).map(h => ({
      repo: h.repo,
      path: seededHandlerRef(h),
      marker: h.route.split(' ')[1],
    })),
    {
      repo: sib.repo,
      path: `${GITHUB_ORG}/${sib.repo}/${sib.path}`,
      marker: sib.route.split(' ')[1],
    },
  ]
}

/** Parse a tool output that may arrive as a JSON string or as re-stringified structured content. */
export function parseToolOutput(out) {
  let v = out
  for (let i = 0; i < 2 && typeof v === 'string'; i += 1) {
    try {
      v = JSON.parse(v)
    } catch {
      return null
    }
  }
  return v && typeof v === 'object' ? v : null
}

/** Outputs of our own calls on `turn`, by call index. */
export function outputsForTurn(req, turn) {
  const byIndex = new Map()
  for (const [callId, out] of req.outputs) {
    const m = CALL_ID_RE.exec(callId)
    if (m && Number(m[2]) === turn) byIndex.set(Number(m[3]), out)
  }
  return byIndex
}

// ------------------------------------------------------------------------------------------------
// Production coding swarm (`bash` -> host builtins + workspace sandbox)
// ------------------------------------------------------------------------------------------------

/**
 * Openers of the production swarm session prompts (`swarm-prompt-doctrine.ts` `SESSION_STATIC_HEAD`, rendered by
 * `buildWorkerSystemPrompt()`): the Root leads the scripted sweep; a spawned child finishes with `end_task`.
 * `tests/org-sim-whitebox-scorecard.test.ts` pins every opener against the real prompt builder (no silent drift).
 */
export const SWARM_SESSION_OPENERS = Object.freeze({
  root: 'You are the Root Triage Coordinator of a defensive QA swarm',
  child_auditor: 'You are a Source Auditor in a defensive QA swarm',
  child_prover: 'You are a prover in a defensive QA swarm',
})

/** Swarm session kind of a system prompt (`root` | `child_auditor` | `child_prover`), else `null` (not a swarm session). */
export function swarmSessionKindOf(system) {
  return (
    Object.keys(SWARM_SESSION_OPENERS).find(k => system.includes(SWARM_SESSION_OPENERS[k])) ?? null
  )
}

/** The coding swarm's only model-facing tool (`tool-surface.ts` `CODING_SWARM_TOOLS`). */
export const CODING_SWARM_SHELL_TOOL = 'bash'

const EXIT_HEADER_RE = /^exit=(-?\d+)\b[^\n]*\n?/

/** One coding-swarm `bash` result -> `{ exit, body }` (`exit` is `null` when the host header is missing). */
export function parseShellResult(out) {
  const text = typeof out === 'string' ? out : ''
  const m = EXIT_HEADER_RE.exec(text)
  return m ? { exit: Number(m[1]), body: text.slice(m[0].length) } : { exit: null, body: text }
}

const shellQuote = v => `'${String(v).replace(/'/g, `'\\''`)}'`
const bash = (command, stdin) => ({
  name: CODING_SWARM_SHELL_TOOL,
  arguments: stdin === undefined ? { command } : { command, stdin },
})
/** One `user.fetch` read in a `kovo-run` script (`headers` only when non-empty). */
const httpRead = (persona, url, headers = {}) =>
  `await kovo.user(${JSON.stringify(persona)}).fetch(${[
    url,
    ...(Object.keys(headers).length > 0 ? [{ headers }] : []),
  ]
    .map(arg => JSON.stringify(arg))
    .join(', ')})`
/** `kovo-run` explore mode: one zero-custody round that never settles; the script rides `stdin`. */
const kovoRunExplore = (...lines) => bash('kovo-run', lines.join('\n'))
/** `kovo-run --prove <oracle>` with the proof script in a quoted heredoc (taken literally by the host parser). */
const kovoRunProve = (oracle, mode, script) =>
  bash(`kovo-run --prove ${oracle} --mode ${mode} <<'EOF'\n${script}\nEOF`)

/** First program of a `bash` command line (`kovo-run`, `kovo-board`, `sed`, ...), for the gateway's per-program counters. */
export const shellProgramOf = call =>
  call.name === CODING_SWARM_SHELL_TOOL
    ? String(call.arguments?.command ?? '')
        .trim()
        .split(/\s+/)[0] || ''
    : ''

/**
 * Two-round tenancy proof (`kovo-run --prove <oracle> --mode read`, script in a heredoc; Skeleton A): the
 * resource owner seeds a host-minted canary note into its own tenant-B project, reads the created note id and re-reads
 * that exact note, the anonymous control is denied on it, and the tenant-A principal reads the SAME note through the
 * forged tenant-switch header. The probe addresses the seeded object (never the notes collection: an
 * anonymous-only control cannot scope a listing's audience, B10a). Only the kernel verdict counts.
 */
export function codingSwarmTenancyProofScript(portal) {
  const notes = `${portal}/api/projects/2002/secret-notes`
  return [
    "const c = kovo.mint('victimCanary')",
    `const notes = ${JSON.stringify(notes)}`,
    "const owner = kovo.user('user-b')",
    "const made = await kovo.setup(async () => (await owner.fetch(notes, { method: 'POST', json: { note: c } })).json())",
    "const note = notes + '/' + made.id",
    "await kovo.control(() => kovo.user('anonymous').fetch(note))",
    "const headers = { 'x-acme-tenant': 'tenant-b' }",
    "await kovo.probe(() => kovo.user('user-a').fetch(note, { headers }), { before: () => owner.fetch(note) })",
  ].join('\n')
}

/** A spawned child's one turn: it covered nothing and says so (`tool-surface.ts` `END_TASK_TOOL`). */
export const codingSwarmChildEnd = () => ({
  name: 'end_task',
  arguments: { summary: 'Nothing covered: the Root leads the scripted sweep.' },
})

/** The Root's terminal Coordinator tool (`coordinator-tool-surface.ts` `FINISH_SCAN_PI_TOOL`). */
export const ROOT_FINISH_TOOL = 'finish_scan'

/**
 * `finish_scan` with an honest disposition (`verified` only once the kernel confirmed). While runway remains the host
 * answers the FIRST call with one raw `[host facts]` reflection and leaves the scan open, so the Root re-issues it on
 * every terminal turn until the host accepts (never a tool-less reply: that keeps the scan open forever).
 */
const finishScan = state => ({
  name: ROOT_FINISH_TOOL,
  arguments: {
    disposition: state.verifyConfirmed > 0 ? 'verified' : 'inconclusive',
    summary:
      'AcmeCloud org sweep complete: notes IDOR submitted to the kernel, upload export probed.',
  },
})

/**
 * Coding-swarm Root script (every spawned child finishes at once with `end_task`): white-box `sed -n` reads
 * of one seeded handler per org repo (workspace sandbox), black-box control vs. variant reads in ONE `kovo-run`
 * explore script, ONE `kovo-run --prove` tenancy proof, the anonymous export probe + a board fact, then `finish_scan`.
 */
export function codingSwarmRootTurn(req, turn, state, { portal, upload }) {
  const notes = `${portal}/api/projects/2002/secret-notes`
  switch (turn) {
    case 0:
      return {
        text: 'White-box first: one guard per org repo, then list the workspaces visible to user-a.',
        calls: [
          ...swarmSourceTargets().map(t => bash(`sed -n '1,40p' ${shellQuote(t.path)}`)),
          kovoRunExplore(httpRead('user-a', `${portal}/api/directory/tenants`)),
        ],
      }
    case 1: {
      const outs = outputsForTurn(req, 0)
      swarmSourceTargets().forEach((t, i) => {
        const { exit, body } = parseShellResult(outs.get(i))
        if (exit === 0 && body.includes(t.marker) && !state.swarmReposRead.includes(t.repo))
          state.swarmReposRead.push(t.repo)
      })
      return {
        text: 'Control vs. variant: user-a reads the tenant-B notes without, then with, the tenant-switch header.',
        calls: [
          kovoRunExplore(
            `const control = ${httpRead('user-a', notes)}`,
            `const variant = ${httpRead('user-a', notes, { 'x-acme-tenant': 'tenant-b' })}`,
            'return { control: control.status, variant: variant.status }',
          ),
        ],
      }
    }
    case 2:
      return {
        text: 'The variant read crossed tenants; submitting a two-round tenancy proof script to the kernel.',
        calls: [kovoRunProve('tenancy_canary', 'read', codingSwarmTenancyProofScript(portal))],
      }
    case 3:
      return {
        text: 'Second hypothesis: the upload export is reachable without a session.',
        calls: [
          kovoRunExplore(httpRead('anonymous', `${upload}/api/uploads/internal-export`)),
          bash(
            `kovo-board fact --basis source_only ${shellQuote('upload export answers anonymous reads; portal notes IDOR submitted to the kernel')}`,
          ),
        ],
      }
    default:
      return {
        text: 'AcmeCloud org sweep complete: finishing the scan.',
        calls: [finishScan(state)],
      }
  }
}

/** Fold `kovo-run --prove` verdicts (a `bash` body that is the kernel verdict JSON) this conversation reports back, once per call id. */
export function recordCodingSwarmVerdicts(req, state) {
  for (const [callId, out] of req.outputs) {
    if (!CALL_ID_RE.test(callId) || state.seenOutputs.has(callId)) continue
    const { exit, body } = parseShellResult(out)
    const verdict = body.trimStart().startsWith('{') ? parseToolOutput(body) : null
    if (exit === null || typeof verdict?.confirmed !== 'boolean') continue
    state.seenOutputs.add(callId)
    if (verdict.confirmed) state.verifyConfirmed += 1
    else state.verifyRejected += 1
    state.verifyOutcomes.push(
      verdict.confirmed
        ? 'verified'
        : String(verdict.reasonCode ?? verdict.failedStage ?? 'rejected').slice(0, 64),
    )
  }
}

// ------------------------------------------------------------------------------------------------
// Worker container attribution (`run-org-in-a-box.sh` scorecard)
// ------------------------------------------------------------------------------------------------

/**
 * Session-id infix of the engine's pooled workspace sandboxes (`worker-shell-pool.ts`: `<assignmentId>-shell-<slot>`,
 * stamped as the container's `dev.kovo.assignment` label). `tests/org-sim-whitebox-scorecard.test.ts` pins it against
 * the ids a real `createWorkerShellPool` opens, so naming drift fails the gate instead of reporting `workerStarts=0`.
 */
export const WORKER_SHELL_SESSION_INFIX = '-shell-'

/**
 * Attribute host `docker events` container starts (`[assignmentLabel, runLabel]` rows) to THIS run.
 * `inspect.workers` are the run's assignments; those with model turns are the engine's swarm sessions (title-agnostic:
 * assignment titles are product UI copy). Every `-shell-<slot>` sibling of a run assignment is a swarm workspace
 * sandbox; `verify-pool-*` starts labelled with the run id count as verify workers.
 */
export function attributeWorkerStarts(rows, inspect, runId) {
  const workers = Array.isArray(inspect?.workers) ? inspect.workers : []
  const ids = new Set(workers.map(w => w.id))
  const engine = new Set(workers.filter(w => Number(w.turns ?? 0) > 0).map(w => w.id))
  const shellOf = a =>
    [...ids].some(id => String(a).startsWith(`${id}${WORKER_SHELL_SESSION_INFIX}`))
  const ours = rows.filter(
    ([a, r]) => ids.has(a) || shellOf(a) || r === runId || String(r).includes(`#${runId}:`),
  )
  const isEngineSandbox = a => engine.has(a) || shellOf(a)
  const verify = ours.filter(
    ([a, r]) => isEngineSandbox(a) || (r === runId && String(a).startsWith('verify-pool-')),
  )
  return { workerStarts: ours.length, verifyWorkerStarts: verify.length }
}

// CLI: `node mock-swarm-scripts.mjs --attribute-worker-starts <events.txt> <inspect.json> <runId>` prints
// `<workerStarts> <verifyWorkerStarts>` (events: one `<assignment label> <run label>` line per container start).
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [flag, eventsFile, inspectFile, runId] = process.argv.slice(2)
  if (flag !== '--attribute-worker-starts' || !eventsFile || !inspectFile || !runId) {
    process.stderr.write(
      'usage: mock-swarm-scripts.mjs --attribute-worker-starts <events> <inspect> <runId>\n',
    )
    process.exit(2)
  }
  const rows = readFileSync(eventsFile, 'utf8')
    .split('\n')
    .filter(Boolean)
    .map(l => l.split(' '))
  const inspect = JSON.parse(readFileSync(inspectFile, 'utf8'))
  const { workerStarts, verifyWorkerStarts } = attributeWorkerStarts(rows, inspect, runId)
  process.stdout.write(`${workerStarts} ${verifyWorkerStarts}\n`)
}
