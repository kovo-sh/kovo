// The changes a page sends through its channel for them (`Write`). Each message is one batch, and the emulator gets it as the plain call
// `commit`: the same reader, the same words and the same place that tells listening pages of a change.
import { CALLS, json } from './calls.mjs'
import { badRequest, otherDatabase } from './refusals.mjs'

/** @param {import('./listen.mjs').Opened} opened @returns {import('./listen.mjs').Channel} */
export function openWrite({ who, database, page, emulator, reader, note }) {
  let count = 0
  /** A mark the library sends back with its next batch; nothing goes by it. */
  const streamToken = () => Buffer.from(String(count++)).toString('base64')
  return {
    async receive(text) {
      const read = reader.readMessage(json(text), 'WriteRequest', '')
      if ((read.database ?? database) !== database) throw otherDatabase(database, read.database)
      if (count === 0) {
        if (read.writes !== undefined) throw badRequest()
        return page.tell({ streamId: '0', streamToken: streamToken() })
      }
      if (who.kind === 'refused') throw who.refusal
      const body = { writes: read.writes ?? [] }
      const answer = await emulator.ask({ name: 'commit', call: CALLS.commit, ids: [], query: {}, body }, who, () => !page.isOver())
      note(200, 'OK')
      page.tell({ streamToken: streamToken(), ...answer })
    },
    dataChanged() {},
    over() {},
  }
}
