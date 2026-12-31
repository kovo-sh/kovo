// The changes that come through a stream for them (`Write`). Each message is one batch, and the emulator gets it as the plain call
// `commit`: the same reader, the same words and the same place that tells whoever listens of a change.
import { CALLS } from './calls.mjs'
import { badRequest, otherDatabase } from './refusals.mjs'

/** @param {import('./listen.mjs').Opened} opened @returns {import('./listen.mjs').Channel} */
export function openWrite({ who, database, line, emulator, reader, note, isOver }) {
  let count = 0
  /** A mark the library sends back with its next batch; nothing goes by it. */
  const streamToken = () => Buffer.from(String(count++)).toString('base64')
  return {
    async receive(said) {
      const read = reader.readMessage(said, 'WriteRequest', '')
      if ((read.database ?? database) !== database) throw otherDatabase(database, read.database)
      if (count === 0) {
        if (read.writes !== undefined) throw badRequest()
        return line.tell({ streamId: '0', streamToken: streamToken() })
      }
      if (who.kind === 'refused') throw who.refusal
      const body = { writes: read.writes ?? [] }
      const answer = await emulator.ask({ name: 'commit', call: CALLS.commit, ids: [], query: {}, body }, who, () => !isOver())
      note(200, 'OK')
      line.tell({ streamToken: streamToken(), ...answer })
    },
    dataChanged() {},
    over() {},
  }
}
