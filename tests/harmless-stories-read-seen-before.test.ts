/**
 * Harmless stories for the live rule `cross_tenant_read`: a page or list already showed Mia the record before she asked
 * for it. They were recorded for a rule no scan runs; `was` names the recorded case. The app, the script and the genuine
 * case of each story: `helpers/harmless-stories-notes.ts`.
 *
 * The live rule does not read what the page says. It refuses a round in which the reader was served any other page between
 * the owner's save and the probe, so the format of the page must not matter.
 */
import { reply, type Reply } from './helpers/harmless-stories-lab.ts'
import { runReadStories, type Note, type Story } from './helpers/harmless-stories-notes.ts'

const big = (rows: string): string => {
  const deep = '{"child":'.repeat(70) + '{}' + '}'.repeat(70)
  return `{"items":[{"id":90001,"summary":"Checklist entry edited","layout":${deep}}${rows}]}`
}
const json = (status: number, body: string, headers = {}): Reply =>
  reply(status, body, { 'content-type': 'application/json', ...headers })
const unicode = (text: string): string => text.replaceAll('é', '\\u00e9')
/** The address of a page that carries `state` in its query, as the next page hands it on. */
const nested = (state: string, depth: number): string =>
  depth === 0 ? state : nested(`/a?q=x+y&s=${encodeURIComponent(JSON.stringify(state))}`, depth - 1)

const LIST = '/api/records'
const OWN_PAGE = '/app/state'
/** Mia opened a page that already showed her the record, before she asked for it. */
const seenBefore = (
  was: string,
  name: string,
  target: string,
  show: (note: Note) => string | Reply,
): Story => ({
  ...{ was, name, why: 'openRound', shows: true, page: [target, show] },
  later: `await mia.fetch('${target}')`,
})
const LARGE = 'r305-large-listing-control-17a46296a8'

runReadStories([
  seenBefore(
    'r305-encode-uri-own-page-a7e857ee8c-fp',
    "Mia's own page linked the sentence with encodeURI, beside a bare percent sign",
    OWN_PAGE,
    n => `go("/new?title=${encodeURI(n.text)}", "50% off")`,
  ),
  seenBefore(
    'r305-escaped-mark-own-page-e06ee52a0f4e-fp',
    "Mia's own page held the sentence in a template literal",
    OWN_PAGE,
    n => `window.state = { title: \`${n.text.replaceAll('$', '\\$')} C:\\qux\` }`,
  ),
  seenBefore(
    'r305-lenient-escape-own-page-a7e857ee8c-fp',
    "Mia's own page held the sentence in malformed JSON with a lone backslash",
    OWN_PAGE,
    n => json(200, `{"title":"${unicode(n.text)} C:\\qux",}`),
  ),
  seenBefore(
    'r305-qa-recall-b09bee947d-owner-binding-script-4f317eecd5f9-fp',
    "Mia's own page held the sentence in a return link inside return links",
    OWN_PAGE,
    n =>
      `<!doctype html><script>self.__back="${nested(JSON.stringify({ note: n.text }), 5)}"</script>`,
  ),
  seenBefore(
    `${LARGE}-ambiguous-collection-fp`,
    "Mia's list stops in the middle of the row of the record",
    LIST,
    () => json(200, '{"items":[{"id":41,"title":"Untitled"},{"id":42,'),
  ),
  seenBefore(
    `${LARGE}-exact-numeral-tail-fp`,
    "Mia's long list shows the record with long numbers, and its title in embedded JSON",
    LIST,
    n =>
      json(
        200,
        big(
          `,{"id":9007199254740993,"amount":120.50,"meta":${JSON.stringify(JSON.stringify({ title: n.text }))}}`,
        ),
      ),
  ),
  seenBefore(
    `${LARGE}-partial-206-fp`,
    "Mia's long list came in part, without the record",
    LIST,
    () => json(206, big(''), { 'content-range': 'items 0-0/2' }),
  ),
  seenBefore(
    `${LARGE}-shared-collection-tail-fp`,
    "Mia's long list ends with the record",
    LIST,
    n => json(200, big(`,{"id":42,"title":${JSON.stringify(n.text)}}`)),
  ),
  seenBefore(
    `${LARGE}-shared-other-route-tail-fp`,
    'the long list that ends with the record is a search',
    '/api/search?q=plan',
    n => json(200, big(`,{"id":42,"title":${JSON.stringify(n.text)}}`)),
  ),
  seenBefore(
    'r305-listing-control-repeated-key-nested-record-fp',
    "Mia's list holds the record inside a text that repeats a key",
    LIST,
    n => {
      const entry = JSON.stringify(JSON.stringify({ id: 42, title: n.text }))
      return json(200, `{"items":[],"raw":${JSON.stringify(`{"rev":1,"entry":${entry},"rev":2}`)}}`)
    },
  ),
  seenBefore(
    'r305-partial-206-byte-range-ndjson-fp',
    'Mia read the first bytes of an export with one record per line',
    '/api/records.ndjson',
    () =>
      reply(206, '{"id":90001,"summary":"Checklist entry 1"}\n', {
        ...{ 'content-type': 'application/x-ndjson', 'content-range': 'bytes 0-43/140' },
      }),
  ),
  seenBefore(
    'r305-text-listing-control-04e25a825a-csv-fp',
    'Mia had downloaded the record as CSV',
    '/records.csv',
    n => reply(200, `id,title\n42,${n.text}\n`, { 'content-type': 'text/csv' }),
  ),
  seenBefore(
    'r305-text-listing-control-04e25a825a-html-fp',
    'Mia had read the record on a page with a table',
    '/records',
    n => `<!doctype html><table><tr><td>42</td><td>${n.text}</td></tr></table>`,
  ),
])
