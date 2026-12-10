#!/usr/bin/env bash
# Prove each lemma of a Tamarin theory in its own process and record the verdict
# that Tamarin itself prints for that lemma.
#
# usage: prove_all.sh <model.spthy> <outdir> <timeout_seconds|0> <parallel_jobs> [lemma ...]
#   timeout 0 = no time limit (each lemma runs until Tamarin returns a verdict).
#   With no lemma names, every lemma in the theory is proved, in file order.
#   Lemmas that already have a verdict in <outdir>/summary.tsv are skipped (resumable), and so
#   are lemmas that already ran out of time with the same flags under at least the same limit.
#   HEAP (default 6G) is the per-process heap limit; a lemma that dies without a
#   verdict (e.g. heap exhausted) is retried once, alone, with RETRY_HEAP (default 12G).
#   TFLAGS holds extra tamarin-prover flags (e.g. --auto-sources), used for every lemma.
#
# Verdict = the target lemma's own line in Tamarin's "summary of summaries"
# (verified / falsified - ... / analysis incomplete), or "timeout" if a non-zero
# time limit was reached first.
set -u
MODEL="$1"; OUT="$2"; TMO="$3"; JOBS="$4"; shift 4
HEAP="${HEAP:-6G}"; RETRY_HEAP="${RETRY_HEAP:-12G}"; TFLAGS="${TFLAGS:-}"
export PATH="$HOME/.local/bin:$PATH"
mkdir -p "$OUT/logs"
if [ $# -gt 0 ]; then
  LEMMAS=("$@")
else
  mapfile -t LEMMAS < <(sed 's://.*$::' "$MODEL" | grep -oE '^lemma[[:space:]]+[A-Za-z0-9_]+' | awk '{print $2}' | awk '!s[$0]++')
fi
SUMMARY="$OUT/summary.tsv"
[ -f "$SUMMARY" ] || printf 'lemma\tverdict\tsteps\tseconds\tflags\n' > "$SUMMARY"

prove_one() {
  local L="$1" H="$2" LOG="$OUT/logs/$1.log" t0 t1 rc line verdict steps
  if awk -F'\t' -v l="$L" -v fl="${TFLAGS:-}" -v t="$TMO" '$1==l && ($2 ~ /^verified|^falsified/ ||
       (t > 0 && $2 == "timeout" && $5 == fl && $4 + 0 >= t)) {f=1} END{exit !f}' "$SUMMARY"; then return; fi
  t0=$(date +%s)
  # shellcheck disable=SC2086
  if [ "$TMO" -gt 0 ]; then
    timeout "$TMO" tamarin-prover ${TFLAGS:-} --prove="$L" "$MODEL" +RTS -M"$H" -N1 -RTS > "$LOG" 2>&1
  else
    tamarin-prover ${TFLAGS:-} --prove="$L" "$MODEL" +RTS -M"$H" -N1 -RTS > "$LOG" 2>&1
  fi
  rc=$?
  t1=$(date +%s)
  line=$(sed -n '/summary of summaries/,$p' "$LOG" | grep -E "^[[:space:]]+$L \((all-traces|exists-trace)\):" | tail -n 1)
  if [ "$TMO" -gt 0 ] && [ "$rc" -eq 124 ]; then verdict="timeout"; steps="";
  elif [ -n "$line" ]; then
    verdict=$(sed -E 's/^[^:]*: (.*) \(([0-9]+) steps\)$/\1/' <<<"$line")
    steps=$(sed -E 's/.*\(([0-9]+) steps\)$/\1/' <<<"$line")
  else verdict="no summary line (exit $rc)"; steps=""; fi
  ( flock 9; printf '%s\t%s\t%s\t%s\t%s\n' "$L" "$verdict" "$steps" "$((t1 - t0))" "${TFLAGS:-}" >> "$SUMMARY" ) 9>"$OUT/.lock"
  printf '%-48s %-28s %6ss\n' "$L" "$verdict" "$((t1 - t0))"
}
export -f prove_one; export MODEL OUT TMO SUMMARY TFLAGS

printf '%s\n' "${LEMMAS[@]}" | xargs -P "$JOBS" -I{} bash -c 'prove_one "$@" '"$HEAP" _ {}

# retry, one at a time with a larger heap, every lemma of this run's list that ended without a verdict
mapfile -t RETRY < <(awk -F'\t' 'NR>1{v[$1]=$2} END{for(l in v) if (v[l] ~ /^no summary line/) print l}' "$SUMMARY" |
                      grep -Fxf <(printf '%s\n' "${LEMMAS[@]}"))
for L in "${RETRY[@]}"; do prove_one "$L" "$RETRY_HEAP"; done
echo "done: $(($(wc -l < "$SUMMARY") - 1)) rows in $SUMMARY"
