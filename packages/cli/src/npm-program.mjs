// The name to type for npm's own programs. A module of its own without imports, because the dashboard's page uses it as well.

/** npm's own programs. PowerShell takes `npx.ps1` before `npx.cmd`. @param {{ platform: string }} ctx @param {'npm' | 'npx'} program */
export const npmProgram = (ctx, program) => (ctx.platform === 'win32' ? `${program}.cmd` : program)
