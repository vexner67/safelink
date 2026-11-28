#!/bin/sh
set -eu

updater_pid=
scanner_pid=
cleanup() {
    trap - INT TERM
    [ -z "$updater_pid" ] || kill -TERM "$updater_pid" 2>/dev/null || true
    [ -z "$scanner_pid" ] || kill -TERM "$scanner_pid" 2>/dev/null || true
    [ -z "$updater_pid" ] || wait "$updater_pid" 2>/dev/null || true
    [ -z "$scanner_pid" ] || wait "$scanner_pid" 2>/dev/null || true
}
trap 'cleanup; exit 0' INT TERM

# Use FreshClam's signature verification, incremental downloads and retry/cooldown policy.
# If update fails, clamd and avcheck still refuse stale or absent databases.
freshclam --config-file=/etc/clamav/freshclam.conf &
updater_pid=$!
if ! wait "$updater_pid"; then
    printf '%s\n' 'initial signature update failed; readiness will enforce freshness' >&2
fi
updater_pid=
freshclam --config-file=/etc/clamav/freshclam.conf --daemon --foreground &
updater_pid=$!
while kill -0 "$updater_pid" 2>/dev/null; do
    clamd --config-file=/etc/clamav/clamd.conf --foreground &
    scanner_pid=$!

    while kill -0 "$updater_pid" 2>/dev/null && kill -0 "$scanner_pid" 2>/dev/null; do
        sleep 2 &
        wait "$!" || true
    done

    if ! kill -0 "$updater_pid" 2>/dev/null; then
        break
    fi
    wait "$scanner_pid" 2>/dev/null || true
    scanner_pid=
    printf '%s\n' 'clamd exited; FreshClam remains active, retrying clamd in 60 seconds' >&2
    sleep 60 &
    wait "$!" || true
done
printf '%s\n' 'FreshClam exited; restarting antivirus container' >&2
cleanup
exit 1
