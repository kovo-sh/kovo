#!/usr/bin/env node
// For an installer script that has Node.js and has checked this package: put the package into ~/.kovo, with its launcher and the PATH.
// install/install.sh will end with it once a release has this file, so the name of the file and its two forms stay as they are:
//   install.mjs --system-node <the user's Node.js>
//   install.mjs --own-node <the folder of the Node.js the script downloaded, which moves to ~/.kovo/runtime/node: on the same disk>
import { installForScript } from '../src/self-install.mjs'

process.exitCode = await installForScript(process.argv.slice(2))
