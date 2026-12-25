#!/bin/sh
# Writes the reference at the end of the agent skill from the --help of each `envault axi` command.
# With --check it only fails if the reference is stale. Usage: skill.sh [--check]
set -eu
cd "$(dirname "$0")/.."

case ${1:-} in
  '' | --check) ;;
  *) echo 'usage: skill.sh [--check]' >&2 && exit 2 ;;
esac

skill=skills/envault/SKILL.md
new=$(mktemp)
trap 'rm -f "$new"' EXIT
cargo build --quiet --package envault
program=${CARGO_TARGET_DIR:-target}/debug/envault

sed '/^<!-- Written by scripts\/skill.sh/q' "$skill" >"$new"
for command in axi 'axi list' 'axi run' 'axi setup'; do
  # shellcheck disable=SC2086 # Each word is an argument.
  help=$("$program" $command --help)
  # shellcheck disable=SC2016 # The backticks are Markdown.
  printf '\n### envault %s\n\n```text\n%s\n```\n' "$command" "$help" >>"$new"
done

if [ -z "${1:-}" ]; then
  cat "$new" >"$skill"
elif ! diff -u "$skill" "$new"; then
  echo 'The skill is stale. Run scripts/skill.sh' >&2
  exit 1
fi
