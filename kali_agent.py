"""
MCP-style Nmap Agent (FastAPI Server)

Provides REST API endpoints to run nmap scans with configurable profiles,
token-based auth, and consent enforcement. Outputs XML results to disk.

SECURITY NOTES:
- No shell=True; all subprocess calls use list form
- Token must be read from MCP_AGENT_TOKEN env var (not hard-coded)
- Consent enforcement: all jobs must have consent=true
- Safe defaults: aggressive profile disabled unless ALLOW_AGGRESSIVE=true
- Input validation: reject oversized or shell-metachar-laden targets
"""

import json
import logging
import os
import subprocess
import sys
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, HTTPException, Header, Request
from pydantic import BaseModel

# ============================================================================
# CONFIGURATION & INIT
# ============================================================================

APP_NAME = "MCP Nmap Agent"
APP_VERSION = "0.1.0"

# Read from environment
AGENT_TOKEN = os.getenv("MCP_AGENT_TOKEN", "")
AGENT_OUTDIR = os.getenv("MCP_AGENT_OUTDIR", "/tmp/mcp_agent_outputs")
ALLOW_AGGRESSIVE = os.getenv("ALLOW_AGGRESSIVE", "false").lower() == "true"

# Ensure output directory exists
Path(AGENT_OUTDIR).mkdir(parents=True, exist_ok=True)

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)
logger = logging.getLogger(__name__)

# Validate token is set
if not AGENT_TOKEN:
    logger.warning(
        "MCP_AGENT_TOKEN not set; agent will reject all auth attempts. "
        "Set the env var before starting."
    )

app = FastAPI(title=APP_NAME, version=APP_VERSION)

# ============================================================================
# DATA MODELS
# ============================================================================


class NmapJobRequest(BaseModel):
    """Incoming scan job request."""

    target: str
    ports: Optional[str] = None  # comma-separated, e.g., "22,80,443"
    profile: str = "safe"  # safe, normal, aggressive
    consent: bool = False


class NmapJobResponse(BaseModel):
    """Response metadata for submitted job."""

    job_id: str
    status: str  # pending, running, completed, failed
    message: str


class JobStatusResponse(BaseModel):
    """Response for GET /result/{job_id} when ready."""

    job_id: str
    status: str
    timestamp: str
    xml_file: Optional[str] = None
    error: Optional[str] = None
    duration_seconds: Optional[float] = None


# ============================================================================
# IN-MEMORY JOB STORE (PoC only; use database in production)
# ============================================================================

jobs: dict = {}  # job_id -> {status, start_time, xml_path, error}


def generate_job_id() -> str:
    """Generate unique job ID."""
    return str(uuid.uuid4())[:8]


# ============================================================================
# VALIDATION FUNCTIONS
# ============================================================================


def validate_target(target: str) -> tuple[bool, str]:
    """
    Basic validation of target string.
    Returns (is_valid, error_message).
    """
    if not target or len(target) > 200:
        return False, "Target must be non-empty and <= 200 chars"

    # Reject obvious shell metacharacters
    dangerous_chars = [";", "|", "&", "$", "`", "\n", "\r", "(", ")", "<", ">"]
    for char in dangerous_chars:
        if char in target:
            return False, f"Target contains forbidden character: {char}"

    return True, ""


def validate_ports(ports: Optional[str]) -> tuple[bool, str]:
    """
    Basic validation of ports specification.
    Returns (is_valid, error_message).
    """
    if not ports:
        return True, ""

    if len(ports) > 100:
        return False, "Ports specification too long (>100 chars)"

    # Allow digits, commas, hyphens, colons
    allowed_chars = set("0123456789,-:")
    if not all(c in allowed_chars for c in ports):
        return False, "Ports must contain only digits, commas, hyphens, colons"

    return True, ""


# ============================================================================
# NMAP PROFILE MAPPING
# ============================================================================


def get_nmap_args(target: str, ports: Optional[str], profile: str) -> list[str]:
    """
    Map profile + ports to nmap command-line args (list form, no shell).

    Args:
        target: target hostname/IP
        ports: optional port specification
        profile: 'safe', 'normal', or 'aggressive'

    Returns:
        list of args suitable for subprocess.run()
    """
    args = ["nmap"]

    # Profile-based args
    if profile == "aggressive":
        # Aggressive: OS detection, version detection, script scanning, traceroute
        args.extend(["-A", "-T4"])
    elif profile == "normal":
        # Normal: service detection, scripts, mid-tier timing
        args.extend(["-sC", "-sV", "-T3"])
    else:  # safe
        # Safe: version detection, safe scripts, conservative timing, limit ports
        args.extend(["-sC", "-sV", "--top-ports", "200", "-T3"])

    # Ports
    if ports:
        args.extend(["-p", ports])

    # Output format: XML
    xml_filename = f"nmap_{generate_job_id()}.xml"
    args.extend(["-oX", xml_filename])

    # Target (last argument)
    args.append(target)

    return args


# ============================================================================
# NMAP EXECUTION
# ============================================================================


def run_nmap_scan(
    job_id: str, target: str, ports: Optional[str], profile: str
) -> None:
    """
    Execute nmap scan synchronously (PoC; TODO: move to background worker).

    TODO: In production, queue this to Celery or similar and return immediately.
    Currently blocks until nmap completes.

    Args:
        job_id: unique job identifier
        target: target hostname/IP
        ports: optional port specification
        profile: scan profile
    """
    start_time = time.time()
    jobs[job_id]["start_time"] = start_time

    try:
        logger.info(f"[{job_id}] Starting nmap scan: target={target} profile={profile}")
        jobs[job_id]["status"] = "running"

        # Get nmap args (list form, no shell injection)
        nmap_args = get_nmap_args(target, ports, profile)
        logger.debug(f"[{job_id}] nmap args: {nmap_args}")

        # Change to output directory so XML file is written there
        cwd = AGENT_OUTDIR

        # Execute nmap (list form, no shell=True)
        result = subprocess.run(
            nmap_args,
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=600,  # 10 minute timeout
        )

        duration = time.time() - start_time

        if result.returncode == 0:
            # Success: find the XML file that was written
            # nmap writes to the filename specified in args
            xml_filename = None
            for arg_pair in zip(nmap_args, nmap_args[1:]):
                if arg_pair[0] == "-oX":
                    xml_filename = arg_pair[1]
                    break

            if xml_filename:
                xml_path = Path(cwd) / xml_filename
                if xml_path.exists():
                    jobs[job_id]["status"] = "completed"
                    jobs[job_id]["xml_path"] = str(xml_path)
                    jobs[job_id]["duration"] = duration
                    logger.info(
                        f"[{job_id}] Scan completed in {duration:.2f}s. "
                        f"XML saved to {xml_path}"
                    )
                else:
                    raise FileNotFoundError(f"XML output file not found: {xml_filename}")
            else:
                raise RuntimeError("Could not determine output XML file path")
        else:
            # nmap returned non-zero; capture stderr as error
            error_msg = (
                result.stderr
                or result.stdout
                or f"nmap exited with code {result.returncode}"
            )
            jobs[job_id]["status"] = "failed"
            jobs[job_id]["error"] = error_msg
            logger.error(f"[{job_id}] Scan failed: {error_msg}")

    except subprocess.TimeoutExpired:
        jobs[job_id]["status"] = "failed"
        jobs[job_id]["error"] = "Scan timeout (>600s)"
        logger.error(f"[{job_id}] Scan timeout")

    except Exception as e:
        jobs[job_id]["status"] = "failed"
        jobs[job_id]["error"] = str(e)
        logger.error(f"[{job_id}] Scan error: {e}")


# ============================================================================
# ENDPOINTS
# ============================================================================


@app.get("/health")
async def health():
    """Health check endpoint."""
    return {
        "status": "ok",
        "service": APP_NAME,
        "version": APP_VERSION,
        "timestamp": datetime.utcnow().isoformat(),
    }


@app.post("/run/nmap", response_model=NmapJobResponse)
async def submit_nmap_job(
    request: NmapJobRequest, authorization: Optional[str] = Header(None)
):
    """
    Submit a nmap scan job.

    Requires Bearer token in Authorization header.
    Enforces consent=true in payload.
    """
    # ========== AUTH ==========
    if not AGENT_TOKEN:
        raise HTTPException(
            status_code=503, detail="Agent token not configured (MCP_AGENT_TOKEN)"
        )

    if not authorization:
        raise HTTPException(status_code=401, detail="Missing Authorization header")

    # Parse Bearer token
    parts = authorization.split()
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise HTTPException(status_code=401, detail="Invalid Authorization header format")

    token = parts[1]
    if token != AGENT_TOKEN:
        raise HTTPException(status_code=401, detail="Invalid token")

    # ========== CONSENT ==========
    if not request.consent:
        raise HTTPException(
            status_code=400,
            detail="Scan job requires explicit consent (consent: true in payload)",
        )

    # ========== VALIDATION ==========
    is_valid, error_msg = validate_target(request.target)
    if not is_valid:
        raise HTTPException(status_code=400, detail=f"Invalid target: {error_msg}")

    is_valid, error_msg = validate_ports(request.ports)
    if not is_valid:
        raise HTTPException(status_code=400, detail=f"Invalid ports: {error_msg}")

    # Check profile
    if request.profile not in ["safe", "normal", "aggressive"]:
        raise HTTPException(
            status_code=400, detail="Profile must be 'safe', 'normal', or 'aggressive'"
        )

    # Aggressive profile gating
    if request.profile == "aggressive" and not ALLOW_AGGRESSIVE:
        raise HTTPException(
            status_code=403,
            detail="Aggressive profile disabled. Set ALLOW_AGGRESSIVE=true to enable.",
        )

    # ========== SUBMIT JOB ==========
    job_id = generate_job_id()
    jobs[job_id] = {
        "status": "pending",
        "start_time": None,
        "xml_path": None,
        "error": None,
        "duration": None,
    }

    logger.info(
        f"[{job_id}] Job submitted: target={request.target} "
        f"ports={request.ports} profile={request.profile}"
    )

    # TODO: In production, enqueue this to a background worker (Celery, RQ, etc.)
    # For now, run synchronously (blocks response until scan completes).
    run_nmap_scan(job_id, request.target, request.ports, request.profile)

    return NmapJobResponse(
        job_id=job_id,
        status=jobs[job_id]["status"],
        message=f"Job {job_id} created and scan initiated",
    )


@app.get("/result/{job_id}", response_model=JobStatusResponse)
async def get_result(job_id: str, authorization: Optional[str] = Header(None)):
    """
    Fetch result for a completed job.

    If status is "completed", returns the XML file content in the response.
    If status is "pending" or "running", returns 202 Accepted.
    If status is "failed" or job not found, returns appropriate error.
    """
    # ========== AUTH ==========
    if not AGENT_TOKEN:
        raise HTTPException(
            status_code=503, detail="Agent token not configured (MCP_AGENT_TOKEN)"
        )

    if not authorization:
        raise HTTPException(status_code=401, detail="Missing Authorization header")

    parts = authorization.split()
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise HTTPException(status_code=401, detail="Invalid Authorization header format")

    token = parts[1]
    if token != AGENT_TOKEN:
        raise HTTPException(status_code=401, detail="Invalid token")

    # ========== JOB LOOKUP ==========
    if job_id not in jobs:
        raise HTTPException(status_code=404, detail=f"Job {job_id} not found")

    job = jobs[job_id]
    status = job["status"]

    # Return appropriate response based on status
    if status in ["pending", "running"]:
        # TODO: In production, return 202 with Retry-After header
        raise HTTPException(status_code=202, detail="Job still processing")

    # Build response
    response = JobStatusResponse(
        job_id=job_id,
        status=status,
        timestamp=datetime.utcnow().isoformat(),
        duration_seconds=job.get("duration"),
    )

    if status == "completed":
        xml_file = job.get("xml_path")
        if xml_file and Path(xml_file).exists():
            response.xml_file = xml_file
            logger.info(f"[{job_id}] Result retrieved by client")
        else:
            response.status = "failed"
            response.error = "XML file not found on disk"
    elif status == "failed":
        response.error = job.get("error", "Unknown error")

    return response


# ============================================================================
# MAIN
# ============================================================================

if __name__ == "__main__":
    import uvicorn

    logger.info(f"Starting {APP_NAME} v{APP_VERSION}")
    logger.info(f"Token configured: {bool(AGENT_TOKEN)}")
    logger.info(f"Output directory: {AGENT_OUTDIR}")
    logger.info(f"Aggressive profile allowed: {ALLOW_AGGRESSIVE}")

    uvicorn.run(app, host="0.0.0.0", port=8000, log_level="info")
