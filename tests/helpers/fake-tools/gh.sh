#!/bin/sh
# The `gh` of tests/helpers/fake-gh.ts: it answers from the files beside the link it is started by.
dir=${0%/*}
printf '%s\n' "$*" >> "$dir/calls.log"
for key; do :; done
[ "$2" = list ] && key=list
[ -f "$dir/replies/$key" ] || exit 1
cat "$dir/replies/$key" || exit 1
[ ! -f "$dir/exits/$key" ] || exit "$(cat "$dir/exits/$key")"
