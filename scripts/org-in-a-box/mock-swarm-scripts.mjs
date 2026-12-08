// ORG-SIM mock-model swarm scripts (extracted from acme-org-server.mjs, which owns the gateway + wire serializers).
//
//   - `codingSwarmLeadTurn`: the production engine (`src/server/engine/coding-swarm/`, C38 W3). Its ONE model-facing
//     tool is `bash`; every probe / proof / board post is a host builtin — `kovo-run` (explore script on stdin),
//     `kovo-run --prove <oracle>` (proof script in a heredoc), `kovo-board` — and every other command (the white-box
//     source reads) runs in the worker's pooled workspace sandbox — a real kovo-worker sibling spawned through
//     docker-proxy. Results come back as `exit=<code>\n<text>`.
import { createHmac } from 'node:crypto'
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

/** Opener of every coding-swarm worker system prompt (`worker-loop.ts` `minimalSwarmSystemPrompt`). */
export const CODING_SWARM_MARKER =
  'You are one worker in a concurrent defensive QA swarm verifying multi-tenant HTTP contracts'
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
/** One `kovo.http` read in a `kovo-run` script (`headers` only when non-empty). */
const httpRead = (persona, url, headers = {}) =>
  `await kovo.http(${JSON.stringify(persona)}, ${JSON.stringify(
    Object.keys(headers).length > 0 ? { url, headers } : { url },
  )})`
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
 * victim owner seeds a host-minted canary into its own tenant-B project, re-reads it, the tenant-A principal reads it
 * through the forged tenant-switch header, and the anonymous control is denied. Only the kernel verdict counts.
 */
export function codingSwarmTenancyProofScript(portal) {
  const notes = `${portal}/api/projects/2002/secret-notes`
  return [
    "const c = kovo.mint('victimCanary')",
    `const notes = ${JSON.stringify(notes)}`,
    "await kovo.http('user-b', { method: 'POST', url: notes, json: { note: c }, role: 'victimSetup' })",
    "await kovo.http('user-b', { url: notes, role: 'beforeRead' })",
    "await kovo.http('user-a', { url: notes, headers: { 'x-acme-tenant': 'tenant-b' }, role: 'probe' })",
    "await kovo.http('anonymous', { url: notes, role: 'control' })",
  ].join('\n')
}

/**
 * Coding-swarm lead script (the run's FIRST worker conversation; every other area worker finishes at once with a
 * tool-less reply): white-box `sed -n` reads of one seeded handler per org repo (workspace sandbox), black-box control
 * vs. variant reads in ONE `kovo-run` explore script, ONE `kovo-run --prove` tenancy proof, the anonymous export probe
 * + a board fact.
 */
export function codingSwarmLeadTurn(req, turn, state, { portal, upload }) {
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
            `kovo-board fact ${shellQuote('upload export answers anonymous reads; portal notes IDOR submitted to the kernel')}`,
          ),
        ],
      }
    default:
      return {
        text: 'AcmeCloud org sweep complete: notes IDOR proved, upload export probed.',
        calls: [],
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
