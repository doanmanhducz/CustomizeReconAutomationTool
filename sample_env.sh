#!/bin/bash
# Sample environment configuration for MCP Nmap Agent

# ============================================================================
# AGENT ENVIRONMENT VARIABLES
# ============================================================================

# Bearer token for client authentication
# IMPORTANT: Change this to a strong, random string in production
export MCP_AGENT_TOKEN="changeme"

# Output directory for nmap XML results
# IMPORTANT: Ensure this directory is writable and has sufficient disk space
export MCP_AGENT_OUTDIR="/tmp/mcp_agent_outputs"

# Allow aggressive scan profile (default: false for safety)
# Set to 'true' only if you understand the implications
export ALLOW_AGGRESSIVE="false"

# ============================================================================
# USAGE
# ============================================================================
# 1. Set these variables before starting the agent:
#    source sample_env.sh
#    python kali_agent.py
#
# 2. Or set them inline:
#    MCP_AGENT_TOKEN=changeme MCP_AGENT_OUTDIR=/tmp/outputs python kali_agent.py
#
# ============================================================================
