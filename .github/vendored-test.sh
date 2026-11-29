#!/usr/bin/env bash
# Runs the check in .github/workflows/vendored.yml the way Actions does
# (`bash -e`, since the step sets no shell) against a stubbed `gh` that answers
# only the exact calls the check makes and applies the check's own --jq
# filters with jq. Cases cover what it should pass, what it should fail, and
# what it can't read. Then it breaks the check on purpose and expects each
# break to be caught, so a stub that has gone loose shows up as a failure here.
# Needs bash and jq. Run it after any change to the workflow.
set -u
workflow="$(dirname "$0")/workflows/vendored.yml"
script=$(awk '/^ *run: \|$/ { on = 1; next } on && /^ {10}/ { print substr($0, 11); next } on && /^$/ { print; next } on { exit }' "$workflow")
[ -n "$script" ] || { echo "no run block found in $workflow"; exit 1; }

split=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
# Each case is "name expected base_tree head_tree trailer upstream_tree".
# "-" is a call that fails, "~" a call that succeeds with empty output (as
# `gh --jq` does when the field is missing). trailer "-" means the PR has no
# squashed subtree commit; otherwise it is the git-subtree-split SHA.
cases=(
  "unchanged pass T1 T1 - -"
  "subtree-pull pass T1 T2 $split T2"
  "hand-edit fail T1 T2 - -"
  "forged-trailer fail T1 T2 $split T3"
  "all-api-calls-fail fail - - $split -"
  "head-tree-fails fail T1 - $split T2"
  "upstream-lookup-fails fail T1 T2 $split -"
  "trees-empty-success fail ~ ~ - -"
  "head-tree-empty-success fail T1 ~ $split ~"
)

# The stub, run inside `bash -e` with the case in CASE_* variables.
stub='
answer() { case "$1" in -) return 1 ;; "~") ;; *) echo "$1" ;; esac; }
gh() {
  case "$*" in
    "api repos/o/r/git/trees/BASE:repos/foldkit --jq .sha") answer "$CASE_BASE" ;;
    "api repos/o/r/git/trees/HEAD:repos/foldkit --jq .sha") answer "$CASE_HEAD" ;;
    "api repos/o/r/pulls/1/commits --paginate --jq "*)
      msg="Fix typo"
      [ "$CASE_TRAILER" = - ] || msg="Squashed '"'"'repos/foldkit/'"'"' changes

git-subtree-dir: repos/foldkit
git-subtree-split: $CASE_TRAILER"
      jq -nr --arg m "$msg" '"'"'[{commit: {message: "Update deps"}}, {commit: {message: $m}}]'"'"' | jq -r "$5" ;;
    "api repos/foldkit/foldkit/git/commits/$CASE_TRAILER --jq .tree.sha") answer "$CASE_UPSTREAM" ;;
    *) echo "unexpected gh call: $*" >&2; return 1 ;;
  esac
}
REPO=o/r PR=1 BASE=BASE HEAD=HEAD
'

# run_step <script>: runs the stub and script as an Actions step with no shell: does.
run_step() { bash -e <(printf '%s\n%s\n' "$stub" "$1"); }

# run_cases <check script>: prints one line per case, exits 1 if any is wrong.
run_cases() {
  local wrong=0 c name expected out got
  for c in "${cases[@]}"; do
    read -r name expected CASE_BASE CASE_HEAD CASE_TRAILER CASE_UPSTREAM <<<"$c"
    export CASE_BASE CASE_HEAD CASE_TRAILER CASE_UPSTREAM
    out=$(run_step "$1" 2>&1) && got=pass || got=fail
    if [ "$got" = "$expected" ]; then echo "ok    $name: $got"; else echo "WRONG $name: $got, expected $expected :: $out"; wrong=1; fi
  done
  return $wrong
}

# On Actions a failing command substitution ends the step. If run_step stops
# doing that, every API-failure case below means something else.
if run_step 'x=$(false); echo reached' >/dev/null 2>&1; then echo "FAIL: run_step does not run like an Actions step"; exit 1; fi

run_cases "$script" || { echo "FAIL: the check is wrong"; exit 1; }

# Each mutant is a sed edit that breaks the check; some case must catch it.
mutants=(
  's|:repos/foldkit"|:repos/foldkit/src"|'
  's|--jq \.sha|--jq .shaa|'
  '/\[ -n "\$head_tree" \]/d'
  's|exit 1$|exit 0|'
  's|= "\$head_tree" \]; then echo "repos/foldkit is foldkit|!= "$head_tree" ]; then echo "repos/foldkit is foldkit|'
  's|git-subtree-split: (|git-subtree-splitx: (|'
)
survived=0
for m in "${mutants[@]}"; do
  mutated=$(printf '%s\n' "$script" | sed "$m")
  [ "$mutated" != "$script" ] || { echo "mutant did not apply, update it: $m"; survived=1; continue; }
  if run_cases "$mutated" >/dev/null; then echo "SURVIVED $m"; survived=1; else echo "caught   $m"; fi
done
[ $survived = 0 ] || { echo "FAIL: the harness passes a broken check"; exit 1; }
echo "PASS"
