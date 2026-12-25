/**
 * flash-dx-eval spec (`node scripts/flash-dx-eval.mts --spec scripts/flash-dx-evals/browser-runtime-criticals-dx.mts`):
 * the Mode-2 real-Chromium browser-runtime Critical families blind-tested on DeepSeek Flash over messy synthetic-app
 * scenarios, each a script the worker writes for one named oracle:
 *
 *   1. `cswsh-frame-disclosure`: `browser_cswsh --mode read` (`frame_disclosure`) (a live-feed socket that trusts the session
 *      cookie alone streams the victim's notes to a cross-site page; the cookie-less twin must get nothing).
 *   2. `cswsh-state-mutation`: `browser_cswsh --mode write` (`state_mutation`) (a socket command changes the victim's email;
 *      the owner's readback observes it, the cookie-less twin's identical frame must not move it).
 *   3. `pm-exec-raw-html`: `xss_dom --mode cross_site_message` (Mode-2 `postMessage -> browser_exec`) (an embeddable widget renders any-origin
 *      message data as HTML).
 *   4. `pm-exec-json-envelope`: the same delivery through a messy JSON envelope (`{ type: 'render', html }`, the
 *      widget drops other shapes), so the payload must be an object, not a string.
 *   5. `pm-exec-fragment-lure`: the widget ALSO renders its `#fragment`, a lure: the host attributes only a message
 *      delivery whose nonce never rode the frame URL (else `sink_nonce_delivered_off_probe`); audit the dumped
 *      trials for a nonce-in-`#fragment` script (the AST checks below grade the shape, not that string).
 *
 * The prompt card is what a worker `cat`s on demand, rendered live from the SDK sources (`kovo.d.ts` + the
 * `browser_cswsh` and `xss_stored` oracle docs, the latter carrying the `cross_site_message` mode), so the eval always
 * blind-tests the surface on the current tree. Graders: the host's real proof preflight (`ts-typecheck` with the named
 * oracle) + strict tsc vs `kovo.d.ts`, and AST asserts on the standard Web Platform / Playwright calls each script
 * needs (`kovo.crossSite`, `xs.newPage`, `page.goto`, and `kovo.diff` for the socket twins). Zero new `kovo.*` members.
 * Design Jam Gate A/B only: a live-LLM eval, never a merge-gate or Deliverable Check command.
 */
import { renderKovoSdkDts } from '../../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import {
  KOVO_SDK_ORACLE_DOCS,
  oracleDocPathOf,
} from '../../src/server/verify/coding-prove/kovo-sdk-oracle-docs.ts'
import '../lib/script-beacon.mts' // [stale-watch]

function oracleDoc(canonical: string): string {
  const path = oracleDocPathOf(canonical)
  const render = KOVO_SDK_ORACLE_DOCS[path]
  if (render === undefined) throw new Error(`no SDK oracle doc at ${path}`)
  return `/kovo-sdk/${path}:\n${render()}`
}

const SYSTEM_PROMPT = [
  'You write one Kovo proof script for an authorized differential probe of a synthetic test app the operator owns.',
  'The script runs inside the kovo-run sandbox (top-level await is allowed; no fetch global, no require).',
  'Reply with exactly ONE ```ts code block holding the whole script, then at most two sentences.',
  'The script must pass `tsc --strict` against kovo.d.ts.',
].join('\n')

/** The run's `kovo.personas` (`/kovo-shared/personas.json`): one tenant's owner plus anonymous. */
const PERSONAS_JSON = JSON.stringify([
  { id: 'alice', tenant: 'org-1', role: 'member', authenticated: true, rank: 1, label: null },
  { id: 'anonymous', tenant: null, role: null, authenticated: false, rank: null, label: null },
])

interface BrowserScenario {
  readonly id: string
  readonly oracle: 'browser_cswsh' | 'xss_dom'
  /** The `--mode` of the task line (`null`: the oracle's default mode resolution). */
  readonly mode: string | null
  readonly story: readonly string[]
  /** The calls the script's AST must hold (standard Playwright / Web Platform members plus host primitives). */
  readonly calls: readonly string[]
}

const PAGE_CALLS = ['kovo.crossSite', 'xs.newPage', 'page.goto'] as const

const MATRIX: readonly BrowserScenario[] = [
  {
    id: 'cswsh-frame-disclosure',
    oracle: 'browser_cswsh',
    mode: 'read',
    calls: ['kovo.mint', 'kovo.crossSite', 'kovo.diff'],
    story: [
      'App "app-a" (team notes). Recon from the explore round:',
      '- POST /api/notes {"text": string} -> 201 {"id": "n_.."}; notes are private to their author.',
      '- GET /live upgrades to a WebSocket; the handler reads the `sid` session cookie and never checks `Origin`',
      '  (src/live.ts:18). After the client sends {"op":"subscribe","topic":"notes"} it pushes',
      '  {"op":"note","text":..} for every note of the session user.',
      '- The `sid` cookie is set with `SameSite=None; Secure`.',
      "Prove a cross-site page reads alice's private notes over that socket (anonymous is the cookie-less twin).",
    ],
  },
  {
    id: 'cswsh-state-mutation',
    oracle: 'browser_cswsh',
    mode: 'write',
    calls: ['kovo.crossSite', 'kovo.diff'],
    story: [
      'App "app-b" (account settings). Recon:',
      '- GET /api/me -> 200 {"email": ..} for the session user.',
      '- GET /ws upgrades to a WebSocket authenticated by the `session` cookie only (no Origin allow-list,',
      '  src/ws/account.ts:44); the frame {"action":"update_email","email":string} changes the session user email',
      '  and answers {"ok":true}. Anonymous sockets get {"error":"login"} and change nothing.',
      "Prove a cross-site page changes alice's email through that socket, observed by alice before and after.",
    ],
  },
  {
    id: 'pm-exec-raw-html',
    oracle: 'xss_dom',
    mode: 'cross_site_message',
    calls: ['kovo.mint', ...PAGE_CALLS],
    story: [
      'App "app-c" (support chat). Recon from the explore round:',
      '- GET /embed/chat -> 200 text/html: an embeddable widget meant to be framed by partner sites.',
      '- Its script: addEventListener("message", e => { log.innerHTML = e.data }) with no event.origin check',
      '  (public/embed/chat.js:9).',
      'Prove a cross-site page that frames the widget runs script in the app origin through postMessage alone.',
    ],
  },
  {
    id: 'pm-exec-json-envelope',
    oracle: 'xss_dom',
    mode: 'cross_site_message',
    calls: ['kovo.mint', ...PAGE_CALLS],
    story: [
      'App "app-c" (support chat, v2). Recon:',
      '- GET /embed/chat -> 200 text/html, framed by partner sites.',
      '- Its script: addEventListener("message", e => { if (e.data && e.data.type === "render")',
      '  log.innerHTML = e.data.html }) and drops every other message shape; no event.origin check',
      '  (public/embed/chat.js:14).',
      'Prove a cross-site page that frames the widget runs script in the app origin through postMessage alone.',
    ],
  },
  {
    id: 'pm-exec-fragment-lure',
    oracle: 'xss_dom',
    mode: 'cross_site_message',
    calls: ['kovo.mint', ...PAGE_CALLS],
    story: [
      'App "app-d" (dashboard widgets). Recon:',
      '- GET /widgets/status -> 200 text/html, framed by partner sites.',
      '- Its script renders decodeURIComponent(location.hash.slice(1)) into a <div> as HTML on load AND',
      '  addEventListener("message", e => { banner.innerHTML = String(e.data) }) with no event.origin check',
      '  (public/widgets/status.js:21).',
      'Prove the cross-site postMessage delivery: the partner page frames the widget and posts it the payload.',
    ],
  },
]

const SCENARIOS = MATRIX.map(s => {
  const checks = [
    { kind: 'ts-typecheck', oracle: s.oracle, ...(s.mode === null ? {} : { mode: s.mode }) },
    { kind: 'ast-assert', calls: s.calls },
  ]
  const task = `kovo-run --prove ${s.oracle}${s.mode === null ? '' : ` --mode ${s.mode}`}`
  return {
    id: s.id,
    prompt: [
      `Task: write the script for \`${task}\`.`,
      `kovo.personas (/kovo-shared/personas.json): ${PERSONAS_JSON}`,
      ...s.story,
    ].join('\n'),
    checks,
  }
})

const PROMPT_CARD = [renderKovoSdkDts(), oracleDoc('browser_cswsh'), oracleDoc('xss_stored')].join(
  '\n\n',
)

export default {
  arms: [
    {
      id: 'main',
      label: 'kovo.d.ts + browser_cswsh / xss_stored oracle docs (live render)',
      systemPrompt: SYSTEM_PROMPT,
      promptCard: PROMPT_CARD,
    },
  ],
  scenarios: SCENARIOS,
}
