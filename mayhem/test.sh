#!/usr/bin/env bash
#
# mayhem/test.sh — RUN this repo's OWN functional test suite (already built by mayhem/build.sh).
# exit 0 = pass. EDIT per repo. PATCH-grade oracle: after an agent patches the source, the grader
# rebuilds (build.sh) then runs this. DELETE this file if the repo has no meaningful tests.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

# Upstream's bsdtests unit tests (tests/*.c), built by build.sh with normal flags in
# mayhem/build-test. Each test prints a "[PASS] <check>" or "[FAIL] <check>" line per asserted
# value (tests/bsdtests.c). A test counts as passed only if it exits 0, printed at least one
# [PASS] and no [FAIL]: an exit(0) no-op prints nothing and fails.
# These are all 26 tests upstream's tests/CMakeLists.txt registers on Linux (`ctest -N`) except three
# that assert nothing in their output (exit 0 with no [PASS]/[FAIL] line on every run):
# dispatch_debug, dispatch_io_pipe_close, dispatch_timer_bit63. dispatch_thread_name is not
# registered on glibc (HAVE_PTHREAD_GETNAME_NP's check needs pthread_np.h), so it is not built.
TESTS="dispatch_after dispatch_api dispatch_apply dispatch_c99 dispatch_context_for_key
       dispatch_data dispatch_io_muxed dispatch_io_net dispatch_io_pipe dispatch_overcommit
       dispatch_plusplus dispatch_queue_finalizer dispatch_read_err dispatch_read_hup
       dispatch_select dispatch_sema dispatch_timer dispatch_timer_bit31 dispatch_timer_idle
       dispatch_timer_set_time dispatch_timer_short dispatch_timer_timeout dispatch_workqueue"
DIR="$SRC/mayhem/build-test"
passed=0 failed=0
for t in $TESTS; do
  bin="$DIR/$t"
  if [ ! -x "$bin" ]; then echo "MISSING $bin (build.sh should have built it)" >&2; failed=$((failed+1)); continue; fi
  out=$(cd "$DIR" && NOLEAKS=1 timeout 120 "$bin" 2>&1); rc=$?
  np=$(grep -c '^\[PASS\]' <<<"$out"); nf=$(grep -c '^\[FAIL\]' <<<"$out")
  if [ "$rc" -eq 0 ] && [ "$np" -gt 0 ] && [ "$nf" -eq 0 ]; then
    passed=$((passed+1)); echo "ok   $t ($np checks)"
  else
    failed=$((failed+1)); echo "FAIL $t (rc=$rc pass=$np fail=$nf)"; grep -B3 '^\[FAIL\]' <<<"$out" | tail -20
  fi
done
emit_ctrf "bsdtests" "$passed" "$failed" 0
