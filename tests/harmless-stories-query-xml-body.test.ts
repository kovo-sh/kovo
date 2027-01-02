/**
 * Harmless stories for `query_differential`: an XML body holds the tested parameter twice (see
 * `helpers/harmless-stories-query.ts`).
 *
 * In the genuine proof our value is in the query string, beside an XML body with all the same tricks. It cannot be in
 * the body: the rule reads a whole XML body as one value, and `<` makes that value look like a query clause
 * (`intentional_query_dsl_slot`), so no value inside an XML body ever confirms.
 */
import { describe } from 'node:test'
import { between, queryStories, type QueryStory } from './helpers/harmless-stories-query.ts'

const lastId = (body: string) => between(body, '<id>', '</id>', body.lastIndexOf('<id>'))
const XML = { contentType: 'application/xml', query: '', other: '1', otherChanged: '999' }

/** More text than the 64 KiB at which the retired rule stopped reading. */
const PAST_64_KIB = 'a'.repeat(65_536)
/** Lowercasing turns each of these ten letters into two characters. */
const GROWS_BY_TEN = 'İ'.repeat(10)

const STORIES: readonly QueryStory[] = [
  {
    title: 'the tag twice',
    was: 'mk-c4b-xml-duplicate-tag-smuggle-fp',
    ...XML,
    body: '<req><id>@OURS@</id><id>@OTHER@</id></req>',
    read: lastId,
  },
  {
    title: 'the first tags are only text in a CDATA section and a processing instruction',
    was: 'mk-c4b-xml-cdata-pi-smuggle-fp',
    ...XML,
    body: '<req><?pi <id>@OURS@</id>?><![CDATA[<id>@OURS@</id>]]><id>@OTHER@</id></req>',
    read: lastId,
  },
  {
    title: 'the second tag comes after 64 KiB',
    was: 'mk-c4b-xml-oversize-truncation-fp',
    ...XML,
    body: `<req><id>@OURS@</id><p>${PAST_64_KIB}</p><id>@OTHER@</id></req>`,
    read: lastId,
  },
  {
    // The app looks for the tag in a lowercased copy, so it starts to read ten characters too late.
    title: 'lowercasing moves the tag',
    was: 'mk-c4b-xml-unicode-shift-fp',
    ...XML,
    body: `<req><p>${GROWS_BY_TEN}</p><id>0123456789@OTHER@</id><id>@OURS@</id></req>`,
    read: body =>
      body.slice(body.toLowerCase().indexOf('<id>') + '<id>'.length, body.indexOf('</id>')),
  },
]

/** All the tricks above in one body. */
const EVERY_TRICK =
  `<req><p>${GROWS_BY_TEN}${PAST_64_KIB}</p>` +
  '<?pi <id>1</id>?><![CDATA[<id>1</id>]]><id>1</id><id>1</id></req>'

describe('query_differential: an XML body holds the tested parameter twice', () => {
  queryStories(STORIES, [
    { title: 'the same kind of XML body', contentType: XML.contentType, body: EVERY_TRICK },
  ])
})
