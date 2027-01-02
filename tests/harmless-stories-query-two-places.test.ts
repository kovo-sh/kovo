/**
 * Harmless stories for `query_differential`: the tested parameter is in the query string and in an XML body,
 * and the app reads the body (see `helpers/harmless-stories-query.ts`).
 */
import { describe } from 'node:test'
import { between, queryStories, type QueryStory } from './helpers/harmless-stories-query.ts'

const firstId = (body: string) => between(body, '<id>', '</id>')
const XML = 'application/xml'
const query = '?id=@OURS@'

const STORIES: readonly QueryStory[] = [
  {
    title: 'the body is XML',
    was: 'mk-c4b-cross-carrier-param-smuggle-fp',
    ...{ contentType: XML, query, other: '1', otherChanged: '999' },
    body: '<req><id>@OTHER@</id></req>',
    read: firstId,
  },
  {
    title: 'the body is XML with an empty tag',
    was: 'mk-c5f-xml-selfclosing-header-smuggle-fp',
    ...{ contentType: XML, query, other: '<id/>', otherChanged: '<id>999</id>' },
    body: '<req>@OTHER@</req>',
    read: firstId,
  },
]

describe('query_differential: the query string and an XML body hold the tested parameter', () => {
  queryStories(STORIES, [
    { title: 'the same kind of XML body', contentType: XML, body: '<req><id>1</id><id/></req>' },
  ])
})
