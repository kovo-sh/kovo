/**
 * A silent `browser_exec` page whose own document answered no `2xx` (`layer: verify`): the page under test never rendered,
 * so the round names the HTTP status, and the persona headers the broker left out of that load, instead of a wait or a
 * clean twin. Host facts alone; it only ever words a reject.
 */
import { plainUrlOf } from './prove-browser-exec-twin-controls.ts'
import { isHttp2xx } from './prove-request-targets.ts'
import type { BrowserAttestationRecord } from './prove-round-state.ts'

/**
 * Nothing called the binding on a page that answered no `2xx`. One that shows the nonce did render the input whatever its
 * status, and an isolated stepped session (the only session with a `finalPageUrl`) may have left the document its
 * `documentLoad` records: both keep their own verdicts.
 */
export const unservedSilentPage = (
  rec: Pick<
    BrowserAttestationRecord,
    | 'callbackCount'
    | 'rejectedAttempts'
    | 'documentLoad'
    | 'renderedMarkupCarriesNonce'
    | 'nonceDom'
    | 'entry'
    | 'finalPageUrl'
  >,
): boolean =>
  rec.callbackCount === 0 &&
  rec.rejectedAttempts === 0 &&
  rec.documentLoad != null &&
  !isHttp2xx(rec.documentLoad.status) &&
  !rec.renderedMarkupCarriesNonce &&
  rec.nonceDom?.kind !== 'found' &&
  (rec.entry === 'visit' || rec.finalPageUrl === null)

/** Host next step for `browser_exec_probe_document_unserved`: the observed status, and whether the load rode a credential. */
export function unservedDocumentHint(probe: BrowserAttestationRecord): string {
  const load = probe.documentLoad
  if (load == null) return ''
  const { attestationNonce, persona } = probe
  const url = plainUrlOf({ committedUrls: [load.finalUrl], attestationNonce })
  const answered =
    `The probe page never rendered: its document load GET ${url} as '${persona}' answered HTTP ${load.status}, so ` +
    'waiting longer or changing the control cannot help. '
  const withheld = load.hops.at(-1)?.withheldPersonaHeaders ?? []
  if (withheld.length === 0)
    return `${answered}Open a URL that answers this user with a 2xx page, or use a user who may read it.`
  return (
    `${answered}withheldPersonaHeaders=[${withheld.join(', ')}]: a browser sends only cookies when it loads a document, ` +
    "so this load carried none of the user's own credentials. user.fetch and the page's own fetch / XHR do send those " +
    'headers. Use a user who signs in with a cookie, or open a page that loads without sign-in and fetches the input itself.'
  )
}
