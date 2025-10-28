#!/bin/bash
# Example run script demonstrating the complete flow

set -e

# ============================================================================
# CONFIGURATION
# ============================================================================

AGENT_URL="http://127.0.0.1:8000"
AGENT_TOKEN="changeme"
TARGET="127.0.0.1"
PORTS="22,80,443"
PROFILE="safe"
OUTPUT_DIR="./outputs"

# Color codes for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# ============================================================================
# HELPER FUNCTIONS
# ============================================================================

log_info() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

log_success() {
    echo -e "${GREEN}[SUCCESS]${NC} $1"
}

log_warn() {
    echo -e "${YELLOW}[WARN]${NC} $1"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

# ============================================================================
# MAIN WORKFLOW
# ============================================================================

main() {
    log_info "MCP Nmap Agent - Example Run"
    log_info "=============================="
    log_info "Agent URL:    $AGENT_URL"
    log_info "Target:       $TARGET"
    log_info "Ports:        $PORTS"
    log_info "Profile:      $PROFILE"
    log_info "Output Dir:   $OUTPUT_DIR"
    echo

    # ========== HEALTH CHECK ==========
    log_info "Checking agent health..."
    if ! curl -f -s -H "Authorization: Bearer $AGENT_TOKEN" "$AGENT_URL/health" > /dev/null; then
        log_error "Agent is not responding. Is it running?"
        log_info "Start agent with:"
        log_info "  export MCP_AGENT_TOKEN='$AGENT_TOKEN'"
        log_info "  python kali_agent.py"
        exit 1
    fi
    log_success "Agent is healthy"
    echo

    # ========== SUBMIT SCAN JOB ==========
    log_info "Submitting scan job..."
    JOB_RESPONSE=$(curl -s -X POST \
        -H "Authorization: Bearer $AGENT_TOKEN" \
        -H "Content-Type: application/json" \
        -d "{
            \"target\": \"$TARGET\",
            \"ports\": \"$PORTS\",
            \"profile\": \"$PROFILE\",
            \"consent\": true
        }" \
        "$AGENT_URL/run/nmap")

    JOB_ID=$(echo "$JOB_RESPONSE" | grep -o '"job_id":"[^"]*' | cut -d'"' -f4)

    if [ -z "$JOB_ID" ]; then
        log_error "Failed to submit job. Response: $JOB_RESPONSE"
        exit 1
    fi

    log_success "Job submitted. ID: $JOB_ID"
    echo

    # ========== POLL FOR RESULT ==========
    log_info "Polling for result (max 60 polls, 5-second intervals)..."
    for i in {1..60}; do
        RESULT=$(curl -s -H "Authorization: Bearer $AGENT_TOKEN" \
            "$AGENT_URL/result/$JOB_ID")

        STATUS=$(echo "$RESULT" | grep -o '"status":"[^"]*' | cut -d'"' -f4)

        if [ "$STATUS" = "completed" ]; then
            log_success "Job completed!"
            log_info "Result: $RESULT"
            echo

            # Extract XML file path
            XML_FILE=$(echo "$RESULT" | grep -o '"xml_file":"[^"]*' | cut -d'"' -f4)
            log_info "XML file location: $XML_FILE"
            break
        elif [ "$STATUS" = "failed" ]; then
            log_error "Job failed"
            log_info "Result: $RESULT"
            exit 1
        else
            printf "  Poll %d: Status=%s\r" "$i" "$STATUS"
            sleep 5
        fi
    done

    if [ -z "$XML_FILE" ]; then
        log_error "Job did not complete in time"
        exit 1
    fi

    echo
    echo

    # ========== CLIENT SUBMISSION (via CLI) ==========
    log_info "Running client CLI to fetch and parse results..."
    python client_cli.py scan \
        --agent "$AGENT_URL" \
        --token "$AGENT_TOKEN" \
        --target "$TARGET" \
        --ports "$PORTS" \
        --profile "$PROFILE" \
        --consent \
        --output-dir "$OUTPUT_DIR"

    log_success "Example run completed!"
    log_info "Check $OUTPUT_DIR for outputs (nmap_*.xml, nmap_*.json)"
}

# ============================================================================
# RUN
# ============================================================================

main "$@"
