/** Estimated tokens (~4 chars per token) of one line plus its newline separator. */
export const estimatePromptTokens = (line: string): number => Math.ceil((line.length + 1) / 4)
