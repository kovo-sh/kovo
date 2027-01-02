/**
 * A harmless story for `query_differential`: the tested parameter is in the query string and in a form body, and the app
 * reads the body (see `helpers/harmless-stories-query.ts`).
 */
import { describe } from 'node:test'
import { queryStories, type QueryStory } from './helpers/harmless-stories-query.ts'

const FORM = 'application/x-www-form-urlencoded'
const query = '?id=@OURS@'

const STORIES: readonly QueryStory[] = [
  {
    title: 'the body is a form that starts like JSON',
    was: 'mk-c5f-json-prefixed-form-body-smuggle-fp',
    ...{ contentType: FORM, query, other: '1', otherChanged: '999' },
    body: '{}&id=@OTHER@',
    read: body => new URLSearchParams(body).get('id'),
  },
]

describe('query_differential: the query string and a form body hold the tested parameter', () => {
  queryStories(STORIES, [{ title: 'the same form body', contentType: FORM, body: '{}&id=1' }])
})
