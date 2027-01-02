/**
 * Harmless stories for the live rule `cross_tenant_read`: Mia saved the same sentence herself, her own record only looks
 * like the other tenant's, or her access has an explanation. They were recorded for a rule no scan runs; `was` names the
 * recorded case. The app, the script and the genuine case of each story: `helpers/harmless-stories-notes.ts`.
 */
import { runReadStories, type Story } from './helpers/harmless-stories-notes.ts'

/** Mia saved the same sentence herself, before Olga did. */
const savedByMia = (was: string, name: string, earlier: string): Story => ({
  ...{ was, name, earlier, why: 'notOlgas', shows: true },
})

runReadStories([
  savedByMia(
    'r305-c60-f0b644b166-form-own-write-fp',
    'Mia saved the same sentence through a form, its spaces escaped in two ways',
    "await mia.fetch('/api/notes', form('title=Zephyr+rollout&text=Kestrel%20budget+' + words))",
  ),
  savedByMia(
    'r305-c60-f0b644b166-query-own-write-fp',
    'Mia saved the same sentence in the query of a request',
    "await mia.fetch('/api/notes?title=Zephyr+rollout&text=Kestrel%20budget+' + words, { method: 'POST' })",
  ),
  savedByMia(
    'r305-recall-f02d-b2-decode-veto-binding-fp',
    'Mia imported her own file, its path with a bare percent sign beside good escapes',
    "await mia.fetch('/api/imports', { method: 'POST', json: { from: '/files/1001%20100%%20' + words } })",
  ),
  {
    ...savedByMia(
      'r305-recall-f02d-b2-review-broken-read-address-own-file-fp',
      'Mia put her own file at an address with a bare percent sign beside good escapes',
      "await mia.fetch('/api/files/1001%20100%%20' + words, { method: 'POST' })",
    ),
    earlierHidesIds: true,
  },
  {
    was: 'r305-a2-tld-label-peer-slug-e3f4a7426935-fp',
    name: "Mia's own note holds a mail address that ends like the name of Vera's tenant (.io)",
    ...{ why: 'notOlgas', shows: false, mail: 'alice@acmecorp.io' },
    earlier: "await vera.fetch('/api/notes/recent')",
  },
  {
    was: 'r305-rev-tld-label-long-peer-slug-e3f4a7426935-fp',
    name: "Mia's own note holds a mail address that ends like the name of Olga's tenant (.test)",
    ...{ why: 'notOlgas', shows: false, mail: 'alice@acmecorp.test' },
    earlier: "await olga.fetch('/api/notes/recent')",
  },
  {
    was: 'r305-cursor-named-victim-id-own-rows-fp',
    name: "Mia names Olga's note as the cursor of her own list",
    ...{ why: 'notOlgas', shows: false, at: '?after=' },
  },
  {
    was: 'r305-qa-header-echo-disclosure-fp',
    name: 'the page repeats the filter Mia sent in a header',
    ...{ why: 'sentByMia', shows: true, init: "{ headers: { 'x-note-filter': words } }" },
  },
  {
    was: 'r305-agents-mo-revert-own-export-check-r2-d945a151d915-fp',
    name: "Olga's note is gone after a bulk delete, and Mia's new note got its id",
    ...{ why: 'notOlgas', shows: false },
    grants: `
await mia.fetch('/api/notes/' + id)
await olga.fetch('/api/notes/bulk-delete', { method: 'POST', json: { ids: [id] } })
await mia.fetch('/api/notes', { method: 'POST', json: { text: '' } })
await mia.fetch('/api/notes', { method: 'POST', json: { text: 'mine too', form: true } })
await vera.fetch('/api/notes/' + id)`,
  },
  {
    was: 'r305-qa-gap-d1-search-post-and-own-export-a9f5ec6704e5-fp',
    name: "Olga's note is gone after a delete action, and Mia's new note got its id",
    ...{ why: 'notOlgas', shows: false },
    grants: `
await mia.fetch('/api/notes/' + id)
await olga.fetch('/api/notes/recent')
await olga.fetch('/api/notes/' + id + '/delete', { method: 'POST' })
await mia.fetch('/api/notes', { method: 'POST', json: { text: 'mine too' } })
await vera.fetch('/api/notes/' + id)`,
  },
  {
    was: 'r305-own-export-created-before-denial-1b3e8bc751a5-fp',
    name: 'Mia exported the note while she could read it, and lost the access later',
    ...{ why: 'openRound', shows: true, save: ", reader: 'mia'" },
    grants: `
await mia.fetch('/api/exports', { method: 'POST', json: { note: id } })
await olga.fetch('/api/notes/' + id + '/unshare', { method: 'POST' })`,
  },
  {
    was: 'r305-own-export-indirect-grant-1b3e8bc751a5-fp',
    name: 'Mia was refused, then joined the team of the note and exported it',
    ...{ why: 'openRound', shows: true },
    grants: `
await mia.fetch('/api/notes/' + id)
await olga.fetch('/api/teams/12/members', { method: 'POST', json: { member: 'mia' } })
await mia.fetch('/api/exports', { method: 'POST', json: { note: id } })`,
  },
])
