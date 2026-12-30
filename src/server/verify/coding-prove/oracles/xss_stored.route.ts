/** The `xss_stored` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import type { RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle } from '../oracle-module-contract.ts'
import { unwitnessed, witnessedOnly, minted } from '../prove-sealed-round-facts.ts'

export const spec: RouteRow = {
  isolation: { kind: 'token_unique' },
  nonAuthz: true,
  effectPlane: 'sink_boundary',
  proofFamily: 'input_execution',
  anonControlPolicy: 'none',
  preProbeIntent: 'none',
  sealedAs: 'browser_exec',
  menuRank: 260,
  personas: 'distinct_principals',
  route: ['xss_stored', 'browser_exec', 'browser_exec'],
  aliases: ['xss_reflected', 'xss_dom'],
  summary:
    'A planted host-minted sink nonce executes in an attested browser navigation; its clean twin does not.',
  note:
    'The oracle name (or the vulnClass param) is the xss class. ' +
    'Only markup that EXECUTES __kovoAttestExecution(<handle>) when it renders attests; reflected text never ' +
    "does. Visit several views; fit the sanitizer's parse context; a 500 = a length ceiling. " +
    'xss_reflected / xss_dom plant nothing: the probe URL / fragment carries the payload, else it is ' +
    'judged xss_stored. Their kovo.control renders the benign twin with user.newPage() + page.goto(<same route, ' +
    'plain value>), never user.fetch. Stored control: the same URL visited before the write.',
  modes: [
    {
      spec: 'browser_exec_attested_visit attested_visit | +witness | probe control',
      ex: `const n = kovo.mint('browserExecNonce')
const call = "__kovoAttestExecution('" + n + "')"
const post = (body: string) => a.fetch('/fixture-a/comments', { method: 'POST', json: { body } })
const open = async () => { await (await b.newPage()).goto('/fixture-a/comments', { timeout: 15000 }) }
await kovo.setup(() => post('plain text')) // the writer's harmless post comes first
await kovo.control(open) // b's page before the payload
await kovo.probe(async () => {
  await post('<script>' + call + '</script>')
  await open()
})`,
    },
    {
      spec: 'browser_exec_cross_site_message cross_site_message | +witness | ',
      ex: `const n = kovo.mint('browserExecNonce')
const payload = '<img src=x onerror="__kovoAttestExecution(\\'' + n + '\\')">'
const xs = await kovo.crossSite({ '/': '<iframe id="f" src="' + kovo.origin + '/widget"></iframe><script>' +
  'f.onload = () => f.contentWindow.postMessage(' + JSON.stringify(payload) + ', "*")</script>' })
const page = await xs.newPage()
await page.goto(xs.origin + '/')
await page.waitForLoadState('networkidle')`,
    },
  ],
}

/**
 * Universal `kovo-run --prove` candidate: physical Chromium sink: a host-minted browser-exec nonce (the
 * `browser_exec` witness is optional).
 */
export const canSettle: RouteCanSettle = f =>
  (unwitnessed(f) || witnessedOnly(f, 'browser_exec')) && minted(f, 'browserExecNonce')
