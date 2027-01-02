#!/usr/bin/env node
// A fake Node tool of `fakeNodeTool` (tests/helpers/fake-tool.ts) is a symlink to this file; what it does is in `<tool>.body`.
// Node keeps the path the tool was started by in `argv[1]`: only the main module itself is looked up through the link.
require(`${process.argv[1]}.body`)
