#!/usr/bin/env bash

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"

SERVERS_FILE="$PROJECT_ROOT/input/servers.csv"
EVENTS_FILE="$PROJECT_ROOT/input/events.json"
OUTPUT_DIR="$PROJECT_ROOT/output/bash"
FINDINGS_FILE="$OUTPUT_DIR/findings.csv"
EXECUTION_LOG="$OUTPUT_DIR/execution.log"
FINDINGS_TEMP=""

if ! mkdir -p "$OUTPUT_DIR"; then
    printf 'Error: could not create output directory: %s\n' "$OUTPUT_DIR" >&2
    exit 1
fi

if ! : > "$EXECUTION_LOG"; then
    printf 'Error: could not create execution log: %s\n' "$EXECUTION_LOG" >&2
    exit 1
fi

execution_timestamp="Unavailable"
input_validation_status="Not run"
execution_status="FAILED"
servers_analyzed=0
events_analyzed=0
findings_total=0
high_findings=0
warning_findings=0

declare -a known_hostnames=()

validate_inputs() {
    local input_file

    for input_file in "$SERVERS_FILE" "$EVENTS_FILE"; do
        if [[ ! -f "$input_file" ]]; then
            printf 'Error: required input file not found: %s\n' "$input_file" >&2
            input_validation_status="Failed"
            return 1
        fi
        if [[ ! -r "$input_file" ]]; then
            printf 'Error: required input file is not readable: %s\n' "$input_file" >&2
            input_validation_status="Failed"
            return 1
        fi
    done

    if ! command -v jq >/dev/null 2>&1; then
        printf 'Error: jq is required but was not found in PATH.\n' >&2
        input_validation_status="Failed"
        return 1
    fi

    if ! jq empty "$EVENTS_FILE" >/dev/null 2>&1; then
        printf 'Error: %s does not contain valid JSON.\n' "$EVENTS_FILE" >&2
        input_validation_status="Failed"
        return 1
    fi

    if ! jq -e '.events | type == "array"' "$EVENTS_FILE" >/dev/null 2>&1; then
        printf 'Error: %s must contain an "events" array.\n' "$EVENTS_FILE" >&2
        input_validation_status="Failed"
        return 1
    fi

    input_validation_status="Passed"
}

csv_escape() {
    local field=$1

    field=${field//\"/\"\"}
    printf '"%s"' "$field"
}

write_csv_row() {
    csv_escape "$1" &&
        printf ',' &&
        csv_escape "$2" &&
        printf ',' &&
        csv_escape "$3" &&
        printf ',' &&
        csv_escape "$4" &&
        printf '\n'
}

report_finding() {
    local rule_id=$1
    local hostname=$2
    local priority=$3
    local description=$4

    if ! write_csv_row "$rule_id" "$hostname" "$priority" "$description" >> "$FINDINGS_TEMP"; then
        printf 'Error: could not write finding to %s.\n' "$FINDINGS_TEMP" >&2
        return 1
    fi

    if ! printf 'RuleID: %s\nHostname: %s\nPriority: %s\nDescription: %s\n\n' \
        "$rule_id" "$hostname" "$priority" "$description"; then
        printf 'Error: could not display finding.\n' >&2
        return 1
    fi

    findings_total=$((findings_total + 1))
    if [[ "$priority" == "HIGH" ]]; then
        high_findings=$((high_findings + 1))
    elif [[ "$priority" == "WARNING" ]]; then
        warning_findings=$((warning_findings + 1))
    fi
}

check_r1() {
    local hostname=$1
    local endpoint_protection=$2

    if [[ "$endpoint_protection" == "false" ]]; then
        report_finding "R1" "$hostname" "HIGH" "Endpoint protection is disabled." || return 1
    fi
}

check_r2() {
    local hostname=$1
    local criticality=$2
    local patch_age_days=$3

    if [[ "$criticality" == "high" && "$patch_age_days" =~ ^[0-9]+$ ]] &&
        (( 10#$patch_age_days > 30 )); then
        report_finding "R2" "$hostname" "HIGH" "Critical server patch age exceeds 30 days." || return 1
    fi
}

is_known_hostname() {
    local target_hostname=$1
    local known_hostname

    for known_hostname in "${known_hostnames[@]}"; do
        if [[ "$known_hostname" == "$target_hostname" ]]; then
            return 0
        fi
    done
    return 1
}

check_r3() {
    local failed_hostnames
    local hostname

    if ! failed_hostnames=$(jq -r '
        [.events[] | select(.result == "failed" and (.hostname | type == "string"))]
        | group_by(.hostname)[]
        | select(length >= 3)
        | .[0].hostname
    ' "$EVENTS_FILE"); then
        printf 'Error: could not count failed events in %s.\n' "$EVENTS_FILE" >&2
        return 1
    fi

    if [[ -z "$failed_hostnames" ]]; then
        return 0
    fi

    while IFS= read -r hostname; do
        hostname=${hostname%$'\r'}
        report_finding "R3" "$hostname" "WARNING" "At least 3 failed events were recorded." || return 1
    done <<< "$failed_hostnames"
}

check_r4() {
    local event_hostnames
    local hostname

    if ! event_hostnames=$(jq -r '
        [.events[] | .hostname | select(type == "string")]
        | unique[]
    ' "$EVENTS_FILE"); then
        printf 'Error: could not read event hostnames from %s.\n' "$EVENTS_FILE" >&2
        return 1
    fi

    if [[ -z "$event_hostnames" ]]; then
        return 0
    fi

    while IFS= read -r hostname; do
        hostname=${hostname%$'\r'}
        if ! is_known_hostname "$hostname"; then
            report_finding "R4" "$hostname" "WARNING" "Hostname from event is not present in servers.csv." || return 1
        fi
    done <<< "$event_hostnames"
}

audit_servers() {
    local hostname os criticality patch_age_days endpoint_protection
    local is_header=true

    while IFS=, read -r hostname os criticality patch_age_days endpoint_protection ||
        [[ -n "$hostname$os$criticality$patch_age_days$endpoint_protection" ]]; do
        endpoint_protection=${endpoint_protection%$'\r'}

        if [[ "$is_header" == true ]]; then
            is_header=false
            continue
        fi

        if [[ -n "$hostname" ]]; then
            known_hostnames+=("$hostname")
            servers_analyzed=$((servers_analyzed + 1))
        fi

        check_r1 "$hostname" "$endpoint_protection" || return 1
        check_r2 "$hostname" "$criticality" "$patch_age_days" || return 1
    done < "$SERVERS_FILE"
}

write_execution_log() {
    local log_temp="$EXECUTION_LOG.tmp.$$"

    if ! {
        printf 'Execution timestamp: %s\n' "$execution_timestamp" &&
            printf 'Input validation status: %s\n' "$input_validation_status" &&
            printf 'Number of servers analyzed: %s\n' "$servers_analyzed" &&
            printf 'Number of authentication events analyzed: %s\n' "$events_analyzed" &&
            printf 'Total number of findings: %s\n' "$findings_total" &&
            printf 'HIGH findings: %s\n' "$high_findings" &&
            printf 'WARNING findings: %s\n' "$warning_findings" &&
            printf 'Execution status: %s\n' "$execution_status"
    } > "$log_temp"; then
        printf 'Error: could not write execution log: %s\n' "$EXECUTION_LOG" >&2
        rm -f -- "$log_temp"
        return 1
    fi

    if ! mv -f -- "$log_temp" "$EXECUTION_LOG"; then
        printf 'Error: could not replace execution log: %s\n' "$EXECUTION_LOG" >&2
        rm -f -- "$log_temp"
        return 1
    fi
}

finish_execution() {
    local exit_status=$?

    trap - EXIT
    if (( exit_status != 0 )); then
        execution_status="FAILED"
    fi

    if [[ -n "$FINDINGS_TEMP" && -e "$FINDINGS_TEMP" ]]; then
        if ! rm -f -- "$FINDINGS_TEMP"; then
            printf 'Error: could not remove temporary findings file: %s\n' "$FINDINGS_TEMP" >&2
            exit_status=1
            execution_status="FAILED"
        fi
    fi

    if ! write_execution_log; then
        exit_status=1
        execution_status="FAILED"
    fi

    exit "$exit_status"
}

main() {
    if ! execution_timestamp=$(date -u '+%Y-%m-%dT%H:%M:%SZ'); then
        printf 'Error: could not determine execution timestamp.\n' >&2
        return 1
    fi

    validate_inputs || return 1
    printf 'Input validation passed.\n'

    if ! events_analyzed=$(jq -r '.events | length' "$EVENTS_FILE"); then
        printf 'Error: could not count authentication events in %s.\n' "$EVENTS_FILE" >&2
        return 1
    fi
    events_analyzed=${events_analyzed%$'\r'}
    if [[ ! "$events_analyzed" =~ ^[0-9]+$ ]]; then
        printf 'Error: could not determine the number of authentication events.\n' >&2
        return 1
    fi

    FINDINGS_TEMP="$OUTPUT_DIR/findings.csv.tmp.$$"
    if ! printf 'RuleID,Hostname,Priority,Description\n' > "$FINDINGS_TEMP"; then
        printf 'Error: could not create findings export: %s\n' "$FINDINGS_TEMP" >&2
        return 1
    fi

    audit_servers || return 1
    check_r3 || return 1
    check_r4 || return 1

    if [[ -d "$FINDINGS_FILE" ]]; then
        printf 'Error: findings export path is a directory: %s\n' "$FINDINGS_FILE" >&2
        return 1
    fi

    if ! mv -f -- "$FINDINGS_TEMP" "$FINDINGS_FILE"; then
        printf 'Error: could not replace findings export: %s\n' "$FINDINGS_FILE" >&2
        return 1
    fi
    FINDINGS_TEMP=""

    execution_status="SUCCESS"
}

trap finish_execution EXIT
main
