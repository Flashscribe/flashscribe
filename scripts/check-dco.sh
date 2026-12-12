#!/usr/bin/env bash
# Checks that every non-merge commit in BASE..HEAD carries a DCO sign-off
# (`git commit -s`). See CONTRIBUTING.md.
set -euo pipefail
base=$1 head=$2
bad=0
for c in $(git rev-list --no-merges "$base..$head"); do
  if ! git show -s --format=%B "$c" | grep -qE '^Signed-off-by: .+ <.+>$'; then
    echo "missing Signed-off-by: $(git show -s --format='%h %s' "$c")" >&2
    bad=1
  fi
done
[ "$bad" = 0 ] && echo "dco: ok"
exit "$bad"
