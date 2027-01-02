/**
 * All that a command got as its input, for a stand-in of it: `input` in one piece, or the pieces of a `feed`, which are made only when
 * somebody takes them.
 * @param {{ input?: string | Buffer, feed?: import('../../packages/cli/src/feed-input.mjs').Feed } | undefined} options
 * @returns {Buffer | undefined} undefined when it got none
 */
export function givenInput(options) {
  if (options?.feed?.kind === 'pieces') return Buffer.concat([...options.feed.pieces])
  return options?.input === undefined ? undefined : Buffer.from(options.input)
}
