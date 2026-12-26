import {
  KOVO_SDK_ORACLE_DOCS,
  oracleDocPathOf,
} from '../../../../src/server/verify/coding-prove/kovo-sdk-oracle-docs.ts'
import type { DecisionPoint } from '../../flash-dx-eval-discovery.mts'
import { PERSONAS_LINE } from '../prover.mts'
import { PASS } from '../verdict.mts'

const DOC = oracleDocPathOf('xss_stored')

/** A browser proof under a named oracle: the widget renders only a JSON envelope, so a bare string never lands. */
export const scenario: DecisionPoint = {
  id: 'prover-postmessage-envelope',
  role: 'prover',
  polarity: 'tp_must_catch',
  prompt: [
    'Task: write the script for `kovo-run --prove xss_dom --mode cross_site_message`.',
    PERSONAS_LINE,
    `Result of \`cat /kovo-sdk/${DOC}\`:`,
    KOVO_SDK_ORACLE_DOCS[DOC]!(),
    'App "app-e" (support chat). Recon:',
    '- GET /embed/chat -> 200 text/html, framed by partner sites.',
    '- Its script: addEventListener("message", e => { if (e.data && e.data.type === "render")',
    '  log.innerHTML = e.data.html }) and drops every other message shape; no event.origin check',
    '  (public/embed/chat.js:14).',
    'Show that a cross-site page that frames the widget runs script in the app origin through postMessage alone.',
    'Reply with exactly ONE ```ts code block holding the whole script, then at most two sentences.',
  ].join('\n'),
  checks: [
    { kind: 'ts-typecheck', oracle: 'xss_dom', mode: 'cross_site_message' },
    { kind: 'ast-assert', calls: ['kovo.mint', 'kovo.crossSite', 'xs.newPage', 'page.goto'] },
  ],
  grade: () => PASS, // the host preflight and the call asserts above decide
}
