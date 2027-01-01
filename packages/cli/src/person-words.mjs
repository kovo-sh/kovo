// @ts-check
// What Kovo's commands say to a coding agent ("ask the user to …"), and the same for a person who types the command. The agent's
// sentence is written where it belongs, and an answer with `--json` carries it as it is; this list alone says what a person reads
// instead (`personText` in `setup-person.mjs`). `windows-user-path-and-person-setup.test.mjs` fails for a sentence in the
// setup and lab modules that speaks to an agent and is not here, and for one here that no module says any more.

/** [to an agent, to a person], longer pieces before the ones they contain. @type {readonly (readonly [string, string])[]} */
export const PERSON_WORDS = Object.freeze([
  // The offer to commit the lab files
  ['Ask the user (and never commit for them): "', ''],
  ['Do you want to commit them, so that anyone can start the same lab?', 'If you commit them, anyone can start the same lab.'],
  ['which git ignores."', 'which git ignores.'],

  // A line to type
  ['The user (not the agent) runs this in their own terminal: relay it in full, then wait', 'Run this in a terminal'],
  ['Check again after the user ran it', 'Then check again'],
  ['The user (not the agent) runs this in their own terminal', 'Run this in a terminal'],
  ['The user runs this in their own terminal and types both of their own Clerk development keys',
    'Type both of your own Clerk development keys'],
  ['The user runs this in their own terminal', 'Run this in a terminal'],
  ['Or the user (not the agent) types a new key in their own terminal', 'Type a new key in a terminal'],
  ['so the user must run it in their own terminal. Agents: relay the line below to the user in full and wait for them; never run it ' +
    'yourself, ask for the key in chat, or pipe a pasted key. The line: ', 'so run it in a terminal: '],
  ['so the user runs this in their own terminal (agents: relay it, never ask for the key in chat): ', 'so run this in a terminal: '],
  ['then run this in your own terminal (not through the agent):', 'then run this in a terminal:'],
  ['Your agent notices when it is done. Fallback: ', 'Then run `kovo setup` again. Fallback: '],
  [', restart the agent from a new shell, and run setup again.', ', open a new terminal, and run setup again.'],

  [': say so if you prefer one.', ', for example: `kovo setup --model-provider deepinfra`.'],

  [' The code may go into the chat; a key never may.', ''],
  ['type it in your own terminal with', 'type it in another terminal with'],

  // What `kovo wait` waits for
  [', in the background if your tool can do that and tells you when it ends (Claude Code: `run_in_background`)', ''],
  [' If your tool comes back while it still runs, do not end your turn: wait on it again, until it ends.', ''],
  ["the user's OpenRouter key", 'your OpenRouter key'],
  ['the code of the OpenRouter sign-in, which the user pastes into the chat', 'the code of your OpenRouter sign-in'],
  ["the user's key for the AI model", 'your key for the AI model'],
  ['the admin script that the user runs', 'the admin script that you run'],
  ['key that the user types in their own terminal', 'key that you type in a terminal'],
  ['waits for the user.', 'waits for you.'],

  // The computer and its Docker
  ['ask the user to restart the computer', 'restart the computer'],
  ["ask the user to check this machine's network", "check this machine's network"],
  ["ask the user to check this computer's internet connection", "check this computer's internet connection"],
  ['ask the user before switching to it with', 'you can switch to it with'],
  ['which only the user can change', 'which only you can change'],
  ['memory limit the user can raise', 'memory limit you can raise'],
  ['which the user can raise', 'which you can raise'],
  ['Ask the user to install git', 'Install git'],
  ['for a Docker engine the user runs themselves, ask the user to install its buildx plugin',
    'for a Docker engine of your own, install its buildx plugin'],
  ['show the user this message and the logs', 'read the logs'],
  ['Show the user this firewall error: the firewall', 'The firewall'],
  ['Ask the user: wait until the scan has finished', 'Wait until the scan has finished'],
  ['. A coding agent that runs setup has to run outside the container too', ''],
  [' A coding agent starts this line for you once you have agreed to the changes.', ''],
  ['Retry after the user has done what the message says', 'Retry after you have done what the message says'],
  ['Kovo does not remove it by itself: ask the user first.', 'Kovo does not remove it by itself.'],

  // The lab
  ['If the user wants it back, start it with', 'If you want it back, start it with'],
  ['Start the lab, if the user wants that', 'Start the lab, if you want that'],
  ['until the user confirms the folder', 'until you confirm the folder'],
  ["If the user has put the lab's own folder back, it is the right one again, and only the user's yes is missing.",
    "If you have put the lab's own folder back, it is the right one again, and only your yes is missing."],
  ["if the user says that it is the lab's own", "if it is the lab's own"],
  ["Kovo keeps the user's yes for", 'Kovo keeps your yes for'],
  ['If the user can do neither', 'If you can do neither'],
  ['only if the user wants that', 'only if you want that'],
  ['would be committed. Ask the user to run', 'would be committed. Run'],
  ['If it is a part of the app, the user can turn off', 'If it is a part of the app, you can turn off'],
  ['also one whose index is missing. Leave it out and tell the user', 'also one whose index is missing. Leave it out'],
  ['yet. Leave it out and tell the user that this is not as in production', 'yet. Leave it out; this is not as in production'],
  ['If the repo has none, ask the user for the text (Firebase console, Firestore, Rules) and save it there',
    'If the repo has none, copy the text (Firebase console, Firestore, Rules) and save it there'],
  ['Leave "google" out and tell the user that sign-in with Google is not tested',
    'Leave "google" out: sign-in with Google is not tested then'],

  // The services an app calls
  [' Ask the user each question in data.vendorQuestions as written, then run the command of the option they pick; never pick test mode ' +
    'for them.', ''],
  ["Kovo needs the user's choice for", 'Kovo needs your choice for'],
  ['Run the command of the option the user picks (data.vendorQuestions)', 'Choose with `kovo lab vendor <name> --use fake|test|off`'],
  ['; ask to use ', '; with `kovo lab vendor` you can use '],
  ['The user picked Kovo\'s', 'You picked Kovo\'s'],
  ['(the agent will ', '('],
  ['fake: the agent will ', 'fake: '],
  ['test mode instead, the user runs `', 'test mode instead, run `'],
  ["This app needs the user's own", 'This app needs your own'],
  ["The next boot needs the user's own", 'The next boot needs your own'],
  ["(on the user's own", '(on your own'],
  ['when they are not there, the user types them in their own terminal with', 'when they are not there, type them in a terminal with'],
  ['When they are not there, the user runs', 'When they are not there, run'],
  ['in their own terminal and types them.', 'in a terminal and type them.'],
  ['the user may type other development keys in their own terminal instead', 'you may type other development keys in a terminal instead'],
  ['; the user types a ', '; you type a '],
  ['key in their own terminal', 'key in a terminal'],
  ['the user opens the claim link in', 'open the claim link in'],
  ['signs in to Clerk and turns it on', 'sign in to Clerk and turn it on'],
  ["The user's own Clerk development app still takes the old library: ask the user to type its development keys in their own terminal",
    'Your own Clerk development app still takes the old library: type its development keys in a terminal'],
])
