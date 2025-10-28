# MCP-Style Nmap Agent & CLI Client PoC

**A minimal, defensive security tooling PoC** implementing a FastAPI-based Nmap scanning agent and Python CLI client, with token-based authentication, consent enforcement, and output parsing.

---

## Table of Contents

1. [Overview](#overview)
2. [Architecture](#architecture)
3. [Security & Compliance](#security--compliance)
4. [Prerequisites](#prerequisites)
5. [Installation](#installation)
6. [Configuration](#configuration)
7. [Running the Agent](#running-the-agent)
8. [Running the Client](#running-the-client)
9. [Docker Deployment](#docker-deployment)
10. [Network Setup (Lab Environment)](#network-setup-lab-environment)
11. [Troubleshooting](#troubleshooting)
12. [Project Structure](#project-structure)

---

## Overview

This PoC demonstrates:

- **Agent (Server)**: FastAPI-based REST service exposing nmap scanning as an HTTP API
  - Token-based Bearer authentication
  - Consent enforcement (jobs must explicitly consent to scanning)
  - Safe default scan profiles with input validation
  - XML output parsing and JSON conversion
  - Synchronous execution (blocking; TODO for production: Celery backend)

- **Client (CLI)**: Click-based command-line tool to interact with the agent
  - Job submission with parameters (target, ports, profile)
  - Result polling with automatic retries
  - Automatic XML→JSON parsing and local storage
  - Concise summary output

- **Parser**: Standalone XML parser converting nmap output to normalized JSON

### Legal & Ethical Considerations

⚠️ **This tool is for defensive security work only.** Users are responsible for:

- Obtaining **explicit written permission** before scanning any network or host
- Using this only in authorized environments (your own lab, customer infrastructure with signed agreement, etc.)
- Understanding that unauthorized network scanning may violate laws (CFAA in US, Computer Misuse Act in UK, etc.)

The agent enforces a `consent: true` flag in all job submissions as a soft guardrail.

---

## Architecture

```
┌──────────────────┐                    ┌──────────────────┐
│   Developer      │                    │   Kali/Ubuntu    │
│   Machine        │                    │   VM (Agent)     │
│  (Windows WSL2)  │                    │                  │
│                  │                    │                  │
│  ┌────────────┐  │    HTTP +Bearer    │ ┌──────────────┐│
│  │ CLI Client │──┼─────────────────────┼─┤ FastAPI App  ││
│  │ (click)    │  │    Token Auth      │ │              ││
│  └────────────┘  │                    │ └──────────────┘│
│       ↓          │                    │        ↓         │
│  ┌────────────┐  │                    │ ┌──────────────┐│
│  │ Parser     │  │                    │ │  subprocess  ││
│  │ (XML→JSON) │  │                    │ │   nmap       ││
│  └────────────┘  │                    │ └──────────────┘│
│       ↓          │                    │        ↓         │
│  ┌────────────┐  │                    │ ┌──────────────┐│
│  │ outputs/   │  │                    │ │ /tmp/mcp_... ││
│  │ nmap_*.xml │  │                    │ │ (XML files)  ││
│  │ nmap_*.json│  │                    │ └──────────────┘│
│  └────────────┘  │                    │                  │
└──────────────────┘                    └──────────────────┘
```

---

## Security & Compliance

### No Shell Injection

- All `subprocess.run()` calls use **list form** (no `shell=True`)
- nmap arguments are built as Python lists and passed directly to subprocess
- Input validation rejects dangerous characters (`;`, `|`, `&`, `$`, `` ` ``, etc.)

### Secret Management

- Bearer token **must** be read from environment variable `MCP_AGENT_TOKEN`
- No hard-coded secrets in source code
- Output directory configurable via `MCP_AGENT_OUTDIR`

### Consent Enforcement

- All job submissions require `"consent": true` in JSON payload
- Agent returns **400 Bad Request** if consent is missing/false

### Safe Defaults

- Default profile is `safe` → limits top 200 ports, conservative timing (`-T3`)
- Aggressive profile disabled by default; requires `ALLOW_AGGRESSIVE=true` env var
- Port specification validated (alphanumerics, commas, hyphens only)

### Input Validation

- Targets: max 200 chars, rejects shell metacharacters
- Ports: max 100 chars, allows only digits/commas/hyphens/colons
- URLs/tokens: length and format checks

---

## Prerequisites

### For Agent (Kali Linux / Ubuntu VM)

- **Python 3.10+** (3.11+ recommended)
- **nmap** installed and in PATH
- **pip** for package management
- Network connectivity to developer machine

### For Client (Developer Machine / WSL2)

- **Python 3.10+**
- **pip** for package management
- Network connectivity to agent VM

### Optional: Docker

- Docker & Docker Compose (for containerized agent)

---

## Installation

### Step 1: Clone / Download Repository

```bash
# On your developer machine
git clone <repo-url> mcp-nmap-poc
cd mcp-nmap-poc
```

### Step 2: Create Virtual Environment (Recommended)

#### Linux / macOS / WSL2:

```bash
python3 -m venv venv
source venv/bin/activate
```

#### Windows CMD:

```cmd
python -m venv venv
venv\Scripts\activate
```

### Step 3: Install Dependencies

```bash
pip install -r requirements.txt
```

### Step 4: Verify Installation

```bash
# Check CLI client
python client_cli.py --help

# Check parser (optional test)
python parse_nmap.py --help
```

---

## Configuration

### Environment Variables

Create a `.env` file or export variables directly:

#### Bash / Linux / WSL2:

```bash
export MCP_AGENT_TOKEN="your-random-token-here"
export MCP_AGENT_OUTDIR="/tmp/mcp_agent_outputs"
export ALLOW_AGGRESSIVE="false"
```

Or use the provided script:

```bash
source sample_env.sh
```

#### Windows CMD:

```cmd
set MCP_AGENT_TOKEN=your-random-token-here
set MCP_AGENT_OUTDIR=C:\Temp\mcp_outputs
set ALLOW_AGGRESSIVE=false
```

#### Windows PowerShell:

```powershell
$env:MCP_AGENT_TOKEN = "your-random-token-here"
$env:MCP_AGENT_OUTDIR = "C:\Temp\mcp_outputs"
$env:ALLOW_AGGRESSIVE = "false"
```

### Token Generation

Use a strong, random token:

```bash
# Linux / macOS / WSL2
openssl rand -hex 32

# Or use Python
python -c "import secrets; print(secrets.token_hex(32))"
```

---

## Running the Agent

### Local Machine (for testing)

```bash
# Terminal 1: Set environment and start agent
export MCP_AGENT_TOKEN="changeme"
export MCP_AGENT_OUTDIR="./outputs_agent"
python kali_agent.py
```

Expected output:

```
2024-10-28 10:15:32,123 [INFO] __main__: Starting MCP Nmap Agent v0.1.0
2024-10-28 10:15:32,125 [INFO] __main__: Token configured: True
2024-10-28 10:15:32,126 [INFO] __main__: Output directory: ./outputs_agent
2024-10-28 10:15:32,127 [INFO] __main__: Aggressive profile allowed: False
INFO:     Uvicorn running on http://0.0.0.0:8000 (Press CTRL+C to quit)
```

### On Kali / Ubuntu VM

```bash
# SSH into VM or local terminal
ssh user@kali-vm

# Navigate to project
cd /path/to/mcp-nmap-poc

# Set environment
export MCP_AGENT_TOKEN="<your-strong-token>"
export MCP_AGENT_OUTDIR="/home/user/nmap_outputs"
mkdir -p "$MCP_AGENT_OUTDIR"

# Run agent
python kali_agent.py
```

---

## Running the Client

### Health Check

```bash
python client_cli.py health \
  --agent http://127.0.0.1:8000 \
  --timeout 10
```

Expected output:

```
2024-10-28 10:16:45,678 [INFO] __main__: Checking health of http://127.0.0.1:8000/health
✅ Agent is healthy
{
  "status": "ok",
  "service": "MCP Nmap Agent",
  "version": "0.1.0",
  "timestamp": "2024-10-28T10:16:45.123456"
}
```

### Submit & Monitor Scan

```bash
python client_cli.py scan \
  --agent http://127.0.0.1:8000 \
  --token changeme \
  --target 127.0.0.1 \
  --ports 22,80,443 \
  --profile safe \
  --consent
```

Expected output:

```
2024-10-28 10:17:00,234 [INFO] __main__: Validating inputs...
2024-10-28 10:17:00,235 [INFO] __main__: Output directory: ./outputs
2024-10-28 10:17:00,236 [INFO] __main__: Submitting scan job to http://127.0.0.1:8000/run/nmap
2024-10-28 10:17:00,456 [INFO] __main__: Job submitted successfully. Job ID: a1b2c3d4
2024-10-28 10:17:00,457 [INFO] __main__: Polling for result (max 60 polls, interval 5s)
2024-10-28 10:17:05,678 [INFO] __main__: Poll 1: Job still processing...
...
2024-10-28 10:17:15,901 [INFO] __main__: Job completed. XML file: /tmp/mcp_agent_outputs/nmap_abc123.xml
2024-10-28 10:17:16,102 [INFO] __main__: Parsing XML to JSON...
2024-10-28 10:17:16,103 [INFO] parse_nmap: Parsed nmap XML -> JSON: ./outputs/nmap_a1b2c3d4.json

============================================================
SCAN SUMMARY
============================================================
Job ID:        a1b2c3d4
Target:        127.0.0.1
Profile:       safe
Duration:      12.34s
Status:        COMPLETED

Host: 127.0.0.1
  Status: up
  Open Ports: 2

    22/tcp: ssh (OpenSSH 8.2p1 Ubuntu)
    80/tcp: http (Apache httpd 2.4.41)

============================================================
✅ Files saved to: ./outputs
   - XML: nmap_a1b2c3d4.xml
   - JSON: nmap_a1b2c3d4.json
```

### Advanced Options

```bash
# Custom output directory
python client_cli.py scan \
  --agent http://10.0.0.50:8000 \
  --token mytoken \
  --target 192.168.1.0/24 \
  --ports 1-1000 \
  --profile normal \
  --consent \
  --output-dir /home/user/results

# Aggressive profile (if enabled on agent)
python client_cli.py scan \
  --agent http://agent.lab:8000 \
  --token mytoken \
  --target 10.0.0.0/8 \
  --profile aggressive \
  --consent

# Specific ports
python client_cli.py scan \
  --agent http://127.0.0.1:8000 \
  --token changeme \
  --target scanme.nmap.org \
  --ports 80,443,8080,8443 \
  --consent
```

---

## Docker Deployment

### Build Docker Image

```bash
docker build -f Dockerfile.agent -t mcp-nmap-agent:latest .
```

### Run Agent in Docker

```bash
docker run -d \
  --name mcp-agent \
  -p 8000:8000 \
  -e MCP_AGENT_TOKEN="changeme" \
  -e MCP_AGENT_OUTDIR="/app/outputs" \
  -e ALLOW_AGGRESSIVE="false" \
  -v nmap_outputs:/app/outputs \
  mcp-nmap-agent:latest
```

### Using Docker Compose

```bash
# Set environment variable
export MCP_AGENT_TOKEN="changeme"

# Start services
docker-compose up -d

# Check logs
docker-compose logs -f agent

# Test health
curl -H "Authorization: Bearer changeme" http://localhost:8000/health

# Stop
docker-compose down
```

### Access Outputs

```bash
# Outputs are stored in Docker volume
docker volume ls
docker volume inspect mcp-nmap-poc_agent_outputs
docker run --rm -v mcp-nmap-poc_agent_outputs:/outputs alpine ls -la /outputs
```

---

## Network Setup (Lab Environment)

### ⚠️ Manual Network Configuration Required

Before running scans across network boundaries, you must ensure connectivity between developer machine and agent VM. This requires **manual configuration** by the user.

### Checklist: Developer Machine ↔ Kali/Ubuntu VM

- [ ] **Network Adapter**: Verify VM network adapter is configured
  - For **VirtualBox**: Settings → Network → Adapter 1 → Attached to **Bridged Adapter** or **Host-only Adapter**
  - For **Hyper-V**: Settings → Network Adapter → Virtual Switch (confirm connectivity)
  - For **VMware**: VM → Settings → Network Adapter → Bridged/Host-only

- [ ] **IP Address**: Confirm VM has IP address on same subnet as developer machine
  ```bash
  # On VM
  ip addr show
  # Look for inet 192.168.x.x or 10.x.x.x
  ```

- [ ] **Firewall Rules**: Allow port 8000 on VM
  ```bash
  # On VM (if ufw is enabled)
  sudo ufw allow 8000/tcp
  ```

- [ ] **DNS/Hostname Resolution**: Verify you can reach VM from developer machine
  ```bash
  # On developer machine
  ping <VM-IP-ADDRESS>
  curl http://<VM-IP-ADDRESS>:8000/health
  ```

- [ ] **Agent Binding**: Ensure agent listens on all interfaces (already done; agent runs on `0.0.0.0:8000`)

- [ ] **Client Configuration**: Use correct agent URL
  ```bash
  # Find VM IP
  # On VM: ip addr show
  # On client, use that IP:
  python client_cli.py health --agent http://<VM-IP>:8000
  ```

### Example: Bridged Network Setup (VirtualBox)

1. **VM Settings** → Network → Adapter 1 → Attached to: **Bridged Adapter**
2. **Select Bridge**: Choose your primary NIC (e.g., `en0`, `eth0`, `Wi-Fi`)
3. **Boot VM** → get IP via DHCP: `ip addr show`
4. **From Host**: `ping <VM-IP>` → should work
5. **Start Agent on VM** → `python kali_agent.py`
6. **From Host** → Test: `curl http://<VM-IP>:8000/health`

---

## Troubleshooting

### Agent Won't Start

**Error**: `ModuleNotFoundError: No module named 'fastapi'`

```bash
pip install -r requirements.txt
```

**Error**: `Address already in use`

```bash
# Find and kill process on port 8000
lsof -i :8000
kill -9 <PID>

# Or use different port (edit kali_agent.py: uvicorn.run(..., port=8001))
```

### Client Can't Connect to Agent

**Error**: `Failed to submit job: Connection refused`

- Verify agent is running: `curl http://<agent-ip>:8000/health`
- Check firewall: `sudo ufw status` (on Linux/VM)
- Verify agent URL: should be `http://<ip>:8000` (not `localhost` if on different machine)
- Ping VM: `ping <vm-ip>`

### Agent Returns 401 Unauthorized

**Error**: `Invalid token`

- Ensure client token matches agent `MCP_AGENT_TOKEN` env var
- Check token is set on agent: `echo $MCP_AGENT_TOKEN`

### Agent Returns 400 Bad Request

**Error**: `Scan job requires explicit consent`

- Add `--consent` flag to client CLI

**Error**: `Target contains forbidden character`

- Target string contains shell metacharacters; target must be valid IP or hostname

### nmap Not Found

**Error**: `FileNotFoundError: [Errno 2] No such file or directory: 'nmap'`

- **Ubuntu/Debian**: `sudo apt-get install nmap`
- **CentOS/RHEL**: `sudo yum install nmap`
- **Kali**: `nmap` should be pre-installed; verify: `which nmap`

### XML Parsing Fails

**Error**: `Invalid nmap XML`

- Ensure scan completed successfully (status = "completed")
- Check XML file exists: `ls -la <output_dir>/nmap_*.xml`
- nmap may require privileges to scan; use `sudo` if needed

### Polls Timeout

**Error**: `Job did not complete after 60 polls`

- nmap scan took longer than 5 minutes (300 seconds)
- Increase `max_polls` in `client_cli.py` or tune scan parameters
- For PoC, scans are synchronous; consider production queue

---

## Project Structure

```
.
├── kali_agent.py           # FastAPI agent server
├── client_cli.py           # Click CLI client
├── parse_nmap.py           # XML → JSON parser
├── requirements.txt        # Python dependencies
├── sample_env.sh           # Example environment variables
├── run_example.sh          # Example workflow script
├── docker-compose.yaml     # Docker Compose config
├── Dockerfile.agent        # Docker image definition
└── README.md               # This file
```

### File Descriptions

| File | Purpose |
|------|---------|
| `kali_agent.py` | FastAPI server; exposes `/health`, `/run/nmap`, `/result/{job_id}` |
| `client_cli.py` | Click CLI; submit jobs, poll results, parse XML |
| `parse_nmap.py` | Parse nmap XML to normalized JSON structure |
| `requirements.txt` | FastAPI, uvicorn, pydantic, click, requests |
| `sample_env.sh` | Template for environment variables |
| `run_example.sh` | Example bash script demonstrating full workflow |
| `docker-compose.yaml` | Docker Compose config for containerized deployment |
| `Dockerfile.agent` | Dockerfile to build agent image with nmap |

---

## API Reference

### Agent Endpoints

#### GET /health

**Description**: Health check

**Example**:

```bash
curl -H "Authorization: Bearer changeme" http://localhost:8000/health
```

**Response (200 OK)**:

```json
{
  "status": "ok",
  "service": "MCP Nmap Agent",
  "version": "0.1.0",
  "timestamp": "2024-10-28T10:16:45.123456"
}
```

#### POST /run/nmap

**Description**: Submit nmap scan job

**Headers**: `Authorization: Bearer <token>`

**Body**:

```json
{
  "target": "192.168.1.1",
  "ports": "22,80,443",
  "profile": "safe",
  "consent": true
}
```

**Response (200 OK)**:

```json
{
  "job_id": "a1b2c3d4",
  "status": "running",
  "message": "Job a1b2c3d4 created and scan initiated"
}
```

**Errors**:

- `401 Unauthorized`: Missing/invalid Bearer token
- `400 Bad Request`: Invalid input or missing consent
- `403 Forbidden`: Aggressive profile not allowed

#### GET /result/{job_id}

**Description**: Fetch result for completed job

**Headers**: `Authorization: Bearer <token>`

**Path**: `/result/a1b2c3d4`

**Response (200 OK, completed)**:

```json
{
  "job_id": "a1b2c3d4",
  "status": "completed",
  "timestamp": "2024-10-28T10:17:15.901000",
  "xml_file": "/tmp/mcp_agent_outputs/nmap_abc123.xml",
  "error": null,
  "duration_seconds": 12.34
}
```

**Response (202 Accepted, pending)**:

```
HTTP/1.1 202 Accepted
detail: Job still processing
```

**Response (200 OK, failed)**:

```json
{
  "job_id": "a1b2c3d4",
  "status": "failed",
  "timestamp": "2024-10-28T10:17:15.901000",
  "error": "nmap: invalid target specification",
  "duration_seconds": null
}
```

---

## Example Output

### Client Summary

```
============================================================
SCAN SUMMARY
============================================================
Job ID:        a1b2c3d4
Target:        scanme.nmap.org
Profile:       safe
Duration:      45.67s
Status:        COMPLETED

Host: 45.33.32.156
  Hostnames: scanme.nmap.org
  Status: up
  Open Ports: 4

    22/tcp: ssh (OpenSSH 6.6.1p1 Ubuntu)
    80/tcp: http (Apache httpd 2.4.7)
    9929/tcp: nping-echo
    31337/tcp: Elite

============================================================
✅ Files saved to: ./outputs
   - XML: nmap_a1b2c3d4.xml
   - JSON: nmap_a1b2c3d4.json
```

### JSON Output Structure

```json
{
  "hosts": [
    {
      "ip": "45.33.32.156",
      "hostnames": ["scanme.nmap.org"],
      "status": "up",
      "ports": [
        {
          "port": 22,
          "protocol": "tcp",
          "state": "open",
          "service": {
            "name": "ssh",
            "product": "OpenSSH",
            "version": "6.6.1p1 Ubuntu"
          },
          "scripts": []
        },
        {
          "port": 80,
          "protocol": "tcp",
          "state": "open",
          "service": {
            "name": "http",
            "product": "Apache httpd",
            "version": "2.4.7"
          },
          "scripts": []
        }
      ]
    }
  ]
}
```

---

## Production Hardening (TODO)

These are areas for production deployment:

- [ ] **Async Execution**: Replace synchronous `run_nmap_scan` with Celery queue
- [ ] **Result Download**: Implement `/download/{job_id}` endpoint or shared storage
- [ ] **Database**: Replace in-memory `jobs` dict with persistent storage (PostgreSQL, etc.)
- [ ] **Rate Limiting**: Add per-token rate limits (e.g., 10 jobs/hour)
- [ ] **TLS/HTTPS**: Enforce HTTPS in production; generate and rotate certs
- [ ] **Logging**: Structured JSON logging, log rotation, centralized sinks
- [ ] **Monitoring**: Prometheus metrics, health alerts, job queue monitoring
- [ ] **Audit Trail**: Log all submissions, results, access attempts
- [ ] **Multi-User**: RBAC, per-user quotas, scan approval workflows
- [ ] **Geographic Distribution**: Load balancing, regional agents

---

## License & Disclaimer

This PoC is provided **as-is** for educational and authorized security testing purposes only.

**IMPORTANT**: 

- Do NOT use this to scan networks or hosts without explicit written permission
- Unauthorized scanning may violate laws (CFAA, Computer Misuse Act, etc.)
- The authors assume no liability for misuse or damage
- Users are solely responsible for ensuring legal and ethical compliance

---

## Questions?

Refer to:

- **Agent Logs**: Check stdout for detailed error messages
- **Client Help**: `python client_cli.py --help` or `python client_cli.py scan --help`
- **Nmap Docs**: `man nmap` or [https://nmap.org/book/](https://nmap.org/book/)

---

**PoC Version**: 0.1.0  
**Last Updated**: October 28, 2024