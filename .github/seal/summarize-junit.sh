#!/bin/bash
# Summarise the JUnit XML reports written by upstream's ant `test` target and gate on them.
# Upstream's <junit> task only sets failureProperty="test.failed" and never fails the build,
# so this script is what turns a test failure into a red step.
set -euo pipefail
REPORT_DIR="$1"
EXPECTED="${2:-0}"
shopt -s nullglob
reports=("$REPORT_DIR"/TEST-*.xml)
echo "JUnit XML reports: ${#reports[@]} (suites selected by the ant test target: $EXPECTED)"
if [ "${#reports[@]}" -eq 0 ]; then
    echo "ERROR: no JUnit XML reports produced in $REPORT_DIR"
    exit 1
fi
if [ "$EXPECTED" -gt 0 ] && [ "${#reports[@]}" -lt "$EXPECTED" ]; then
    echo "ERROR: fewer reports (${#reports[@]}) than selected suites ($EXPECTED)"
    exit 1
fi
awk '
function attr(s, k) {
    if (match(s, " " k "=\"[^\"]*\"")) {
        return substr(s, RSTART + length(k) + 3, RLENGTH - length(k) - 4)
    }
    return ""
}
FNR == 1 { seen = 0; tc = "" }
/<testsuite[ >]/ && !seen {
    seen = 1
    n = attr($0, "name"); t = attr($0, "tests") + 0; f = attr($0, "failures") + 0
    e = attr($0, "errors") + 0; s = attr($0, "skipped") + 0
    printf "SUITE %s: tests=%d failures=%d errors=%d skipped=%d\n", n, t, f, e, s
    T += t; F += f; E += e; S += s; N++
}
/<testcase / { tc = attr($0, "classname") "." attr($0, "name") }
/<skipped/ { printf "  SKIPPED %s\n", tc }
/<failure[ >\/]|<error[ >\/]/ {
    kind = ($0 ~ /<failure/) ? "FAILURE" : "ERROR"
    msg = attr($0, "message"); if (length(msg) > 400) msg = substr(msg, 1, 400) "..."
    printf "  %s %s [%s]: %s\n", kind, tc, attr($0, "type"), msg
}
END {
    printf "TOTAL suites: %d\n", N
    printf "Tests run: %d, Passed: %d, Failures: %d, Errors: %d, Skipped: %d\n", T, T - F - E - S, F, E, S
    if (F + E > 0) exit 1
    if (T == 0) exit 1
}
' "${reports[@]}" || { echo "TEST FAILURES DETECTED"; exit 1; }
echo "All tests passed"
