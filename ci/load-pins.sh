# shellcheck shell=bash
# Sourced by the bash harnesses: exports every KEY=value line of ci/pins.env.
# The file is not sourced directly: POLICY_K8S_VERSIONS holds spaces, and
# `source` would run its second word as a command. Each line is exported as
# literal text, never evaluated. Any other name or character is refused before
# it is exported: a GOFLAGS or KUBECONFIG here would change what the tests do,
# and scripts put the values into sed and shell commands. No test can check this
# instead, because the line could skip or rewrite that test.
_pins_value='[A-Za-z0-9._:/@=-]+'
_pins_format="^([A-Z][A-Z0-9_]*_(VERSION|IMAGE|SHA256|DIGEST|REF|COMMIT)=$_pins_value"
_pins_format+="|POLICY_(K8S_VERSIONS|NODE_IMAGES)=$_pins_value( $_pins_value)*)\$"
_pins_file="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/pins.env"
if [[ ! -r "$_pins_file" ]]; then
  echo "cannot read $_pins_file" >&2
  return 1
fi
while IFS= read -r _pins_line || [[ -n "$_pins_line" ]]; do
  case "$_pins_line" in '' | '#'*) continue ;; esac
  if [[ ! "$_pins_line" =~ $_pins_format ]]; then
    echo "ci/pins.env: not a pin: $_pins_line" >&2
    return 1
  fi
  export "${_pins_line?}"
done <"$_pins_file"
unset _pins_file _pins_line _pins_value _pins_format
