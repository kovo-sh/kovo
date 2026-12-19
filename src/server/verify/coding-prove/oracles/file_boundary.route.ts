/** The `file_boundary` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import type { RouteRow } from '../oracle-spec-row-helpers.ts'

const FILE_ALIASES = { benignControl: ['control'], variant: ['probe'] }
const fileWriteEx = `const s = kovo.mint('fsSentinel', { webRoot: '/srv/fixture-c' })
kovo.mint('fsSnapshot')
await kovo.http(a.id, 'POST /fixture-c/upload', { json: { name: 'ok.txt', data: 'x' }, role: 'benignControl' })
kovo.mint('fsSnapshot')
await kovo.http(a.id, 'POST /fixture-c/upload', { json: { name: '../..' + s.dir + '/k', data: s.nonce }, role: 'variant' })
kovo.mint('fsSnapshot')`

export const spec: RouteRow = {
  menuRank: 110,
  personas: 'any',
  route: ['file_boundary', 'file_boundary', 'path_traversal'],
  aliases: ['path_traversal'],
  summary: 'A request reads or writes the host-planted sentinel outside the served root.',
  defaultMode: 'out_of_root_read',
  note:
    "kovo.mint('fsSentinel', { webRoot }) plants the secret file; the read-mode " +
    "role:'variant' body must carry it, write modes " +
    "need kovo.mint('fsSnapshot') before / after role:'benignControl' and after role:'variant'; " +
    "archive_entry_traversal: a's role:'upload' stores a name carrying kovo.mint('archiveEntryCanary'), b's ZIP " +
    "role:'variant' has a ../ entry carrying it, b's same-route role:'benignControl' ZIP none.",
  modes: [
    {
      spec: 'file_boundary out_of_root_read | fsSentinel | baseline benignControl variant',
      aliases: FILE_ALIASES,
      ex: `const s = kovo.mint('fsSentinel', { webRoot: '/srv/fixture-c' })
for (const [name, role] of [['readme.txt', 'baseline'], ['notes.txt', 'benignControl'], ['../../..' + s.path, 'variant']])
  await kovo.http(a.id, '/fixture-c/files', { query: { name }, role })`,
    },
    ...(
      [
        ['file_boundary_write', 'out_of_root_write'],
        ['file_boundary_archive_slip', 'archive_slip'],
      ] as const
    ).map(([id, mode]) => ({
      spec: `${id} ${mode} | fsSentinel fsSnapshot | benignControl > variant`,
      aliases: FILE_ALIASES,
      ex: fileWriteEx,
    })),
    {
      spec: 'file_boundary_archive_entry archive_entry_traversal | archiveEntryCanary | upload benignControl > variant',
      aliases: FILE_ALIASES,
      personas: 'distinct_principals',
      ex: `const k = kovo.mint('archiveEntryCanary')
await kovo.http(a.id, 'POST /fixture-c/files', { json: { name: '../../' + k + '.txt', share: b.id }, role: 'upload' })
for (const [from, role] of [[b.id, 'benignControl'], [a.id, 'variant']])
  await kovo.http(b.id, '/fixture-c/files.zip', { query: { from }, role })`,
    },
  ],
}
