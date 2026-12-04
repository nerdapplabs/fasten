#!/bin/sh
# usage: scripts/swift-test-watchdog.sh <seconds> [swift test arguments...]
#
# Runs `swift test`. If it is still running after <seconds>, prints a
# backtrace of every thread of the test process, then kills it and fails.
# A hung run then leaves the evidence of where it hung in the log, instead
# of a timeout to retry (swift-corelibs XCTest has lost a run-loop wakeup
# before; see swift/Tests/FastenTests/FastenTestCase.swift).
#
# Linux uses lldb, which ships with the Swift toolchain. lldb is not an
# ancestor of the test process, so Yama's ptrace_scope 1 (Ubuntu's default)
# refuses the attach: set kernel.yama.ptrace_scope to 0 first, as the
# fasten-swift workflow does, or run as root with CAP_SYS_PTRACE (in a
# container, --cap-add=SYS_PTRACE). macOS uses `sample`.
set -u
limit=$1
shift

swift test "$@" &
pid=$!

waited=0
while kill -0 "$pid" 2>/dev/null; do
    if [ "$waited" -ge "$limit" ]; then
        echo "::error::swift test still running after ${limit}s; thread dumps follow"
        for t in $(pgrep -f 'PackageTests\.xctest'); do
            echo "===== threads of $t: $(ps -o args= -p "$t" 2>/dev/null)"
            if [ "$(uname)" = Darwin ]; then
                sample "$t" 2 -file "/tmp/sample-$t.txt" >/dev/null 2>&1 && cat "/tmp/sample-$t.txt"
            else
                lldb --batch -p "$t" -o 'thread backtrace all' 2>&1
            fi
        done
        pkill -P "$pid" 2>/dev/null
        kill "$pid" 2>/dev/null
        for t in $(pgrep -f 'PackageTests\.xctest'); do kill -9 "$t" 2>/dev/null; done
        exit 1
    fi
    sleep 1
    waited=$((waited + 1))
done
wait "$pid"
