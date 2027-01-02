type Given = {
  input?: string | Buffer
  feed?: { kind: 'pieces'; pieces: Iterable<Buffer> } | { kind: 'file' | 'command' }
}

/**
 * All that a command got as its input, for a stand-in of it: `input` in one piece, or the pieces of a `feed`, which are made only
 * when somebody takes them. Undefined when it got none.
 */
export function givenInput(options: Given | undefined): Buffer | undefined {
  if (options?.feed?.kind === 'pieces') return Buffer.concat([...options.feed.pieces])
  return options?.input === undefined ? undefined : Buffer.from(options.input)
}
