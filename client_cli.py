"""
CLI client for MCP Nmap Agent.

Submits scan jobs to the agent, polls for results, parses XML, saves outputs.
"""

import json
import logging
import re
import sys
import time
from pathlib import Path
from typing import Optional

import click
import requests

from parse_nmap import nmap_xml_to_json_file

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)
logger = logging.getLogger(__name__)


# ============================================================================
# VALIDATION HELPERS
# ============================================================================


def validate_agent_url(url: str) -> tuple[bool, str]:
    """Validate agent URL format."""
    if not url or len(url) > 500:
        return False, "Agent URL invalid (empty or too long)"

    if not (url.startswith("http://") or url.startswith("https://")):
        return False, "Agent URL must start with http:// or https://"

    return True, ""


def validate_token(token: str) -> tuple[bool, str]:
    """Validate token format (non-empty, reasonable length)."""
    if not token or len(token) < 8:
        return False, "Token must be non-empty and >= 8 chars"

    if len(token) > 500:
        return False, "Token too long (>500 chars)"

    return True, ""


def validate_target(target: str) -> tuple[bool, str]:
    """Validate target (IP or hostname)."""
    if not target or len(target) > 200:
        return False, "Target must be non-empty and <= 200 chars"

    # Allow alphanumerics, dots, hyphens, underscores, colons (for IPv6)
    if not re.match(r"^[a-zA-Z0-9.\-_:\[\]]+$", target):
        return False, "Target contains invalid characters"

    return True, ""


def validate_ports(ports: Optional[str]) -> tuple[bool, str]:
    """Validate ports specification."""
    if not ports:
        return True, ""

    if len(ports) > 100:
        return False, "Ports specification too long (>100 chars)"

    # Allow digits, commas, hyphens, colons
    if not re.match(r"^[\d,:\-]+$", ports):
        return False, "Ports must contain only digits, commas, hyphens, colons"

    return True, ""


# ============================================================================
# API INTERACTION
# ============================================================================


def submit_scan_job(
    agent_url: str,
    token: str,
    target: str,
    ports: Optional[str],
    profile: str,
    timeout: int,
) -> str:
    """
    Submit scan job to agent.

    Args:
        agent_url: base URL of agent
        token: bearer token
        target: target hostname/IP
        ports: optional ports specification
        profile: scan profile (safe, normal, aggressive)
        timeout: HTTP request timeout

    Returns:
        job_id if successful, raises exception otherwise
    """
    url = f"{agent_url}/run/nmap"
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
    }
    payload = {
        "target": target,
        "ports": ports,
        "profile": profile,
        "consent": True,
    }

    logger.info(f"Submitting scan job to {url}")
    logger.debug(f"Payload: {json.dumps(payload)}")

    try:
        resp = requests.post(url, json=payload, headers=headers, timeout=timeout)
        resp.raise_for_status()
        data = resp.json()
        job_id = data.get("job_id")
        if not job_id:
            raise ValueError("No job_id in response")
        logger.info(f"Job submitted successfully. Job ID: {job_id}")
        return job_id

    except requests.exceptions.RequestException as e:
        logger.error(f"Failed to submit job: {e}")
        if hasattr(e, "response") and e.response is not None:
            logger.error(f"Response: {e.response.text}")
        raise


def poll_result(
    agent_url: str,
    token: str,
    job_id: str,
    timeout: int,
    max_polls: int = 60,
    poll_interval: int = 5,
) -> tuple[str, dict]:
    """
    Poll agent for job result until completed.

    Args:
        agent_url: base URL of agent
        token: bearer token
        job_id: job ID to poll
        timeout: HTTP request timeout
        max_polls: maximum number of polls
        poll_interval: seconds between polls

    Returns:
        (xml_file_path, response_dict) if successful, raises exception otherwise
    """
    url = f"{agent_url}/result/{job_id}"
    headers = {"Authorization": f"Bearer {token}"}

    logger.info(
        f"Polling for result (max {max_polls} polls, interval {poll_interval}s)"
    )

    for poll_num in range(max_polls):
        try:
            resp = requests.get(url, headers=headers, timeout=timeout)

            if resp.status_code == 202:
                # Still processing
                logger.info(f"Poll {poll_num + 1}: Job still processing...")
                time.sleep(poll_interval)
                continue

            resp.raise_for_status()
            data = resp.json()

            if data.get("status") == "completed":
                xml_file = data.get("xml_file")
                logger.info(f"Job completed. XML file: {xml_file}")
                return xml_file, data

            elif data.get("status") == "failed":
                error = data.get("error", "Unknown error")
                raise RuntimeError(f"Job failed: {error}")

            else:
                logger.warning(f"Unexpected status: {data.get('status')}")
                time.sleep(poll_interval)

        except requests.exceptions.RequestException as e:
            logger.error(f"Poll {poll_num + 1} failed: {e}")
            if hasattr(e, "response") and e.response is not None:
                logger.debug(f"Response: {e.response.text}")
            time.sleep(poll_interval)

    raise TimeoutError(f"Job did not complete after {max_polls} polls")


def fetch_xml_from_agent(
    agent_url: str, xml_file_path: str, token: str, timeout: int = 30
) -> str:
    """
    Fetch XML file content from agent (if agent serves files directly).

    For this PoC, assumes agent exposes a /download endpoint or similar.
    Alternatively, agent could write to a shared filesystem.

    NOTE: In this PoC, the agent returns the path to the XML file on its own disk.
    For production, implement a /download/{job_id} endpoint or use shared storage.

    For now, we assume the XML is already available locally if agent and client
    are on the same machine, or we implement a download endpoint later.

    For this example, we'll return the path as-is and expect client to handle retrieval.
    """
    # TODO: Implement /download endpoint on agent to fetch XML by job_id
    logger.warning(
        "XML file path returned by agent; implementation of direct fetch TBD. "
        "Assuming shared filesystem or same machine."
    )
    return xml_file_path


# ============================================================================
# CLI COMMANDS
# ============================================================================


@click.group()
def cli():
    """MCP Nmap Agent CLI Client."""
    pass


@cli.command(name="scan")
@click.option(
    "--agent",
    required=True,
    help="Agent URL (e.g., http://127.0.0.1:8000)",
)
@click.option(
    "--token",
    required=True,
    help="Bearer token for agent authentication",
)
@click.option(
    "--target",
    required=True,
    help="Target hostname or IP address",
)
@click.option(
    "--ports",
    default=None,
    help="Ports specification (e.g., 22,80,443 or 1-1000)",
)
@click.option(
    "--profile",
    default="safe",
    type=click.Choice(["safe", "normal", "aggressive"]),
    help="Scan profile (default: safe)",
)
@click.option(
    "--consent",
    is_flag=True,
    required=True,
    help="Explicit consent flag (must be provided)",
)
@click.option(
    "--timeout",
    default=30,
    type=int,
    help="HTTP request timeout in seconds (default: 30)",
)
@click.option(
    "--output-dir",
    default="./outputs",
    help="Directory to save XML and JSON outputs (default: ./outputs)",
)
def scan_command(
    agent: str,
    token: str,
    target: str,
    ports: Optional[str],
    profile: str,
    consent: bool,
    timeout: int,
    output_dir: str,
):
    """Submit and monitor a nmap scan job."""

    # ========== VALIDATION ==========
    logger.info("Validating inputs...")

    is_valid, error = validate_agent_url(agent)
    if not is_valid:
        click.echo(f"❌ Invalid agent URL: {error}", err=True)
        sys.exit(1)

    is_valid, error = validate_token(token)
    if not is_valid:
        click.echo(f"❌ Invalid token: {error}", err=True)
        sys.exit(1)

    is_valid, error = validate_target(target)
    if not is_valid:
        click.echo(f"❌ Invalid target: {error}", err=True)
        sys.exit(1)

    is_valid, error = validate_ports(ports)
    if not is_valid:
        click.echo(f"❌ Invalid ports: {error}", err=True)
        sys.exit(1)

    if not consent:
        click.echo(
            "❌ You must provide explicit consent (--consent flag) to run a scan.",
            err=True,
        )
        sys.exit(1)

    # ========== SETUP ==========
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)
    logger.info(f"Output directory: {output_path}")

    # ========== SUBMIT JOB ==========
    try:
        job_id = submit_scan_job(agent, token, target, ports, profile, timeout)
    except Exception as e:
        click.echo(f"❌ Failed to submit job: {e}", err=True)
        sys.exit(1)

    # ========== POLL FOR RESULT ==========
    try:
        xml_file_path, result_data = poll_result(agent, token, job_id, timeout)
    except TimeoutError as e:
        click.echo(f"❌ {e}", err=True)
        sys.exit(1)
    except Exception as e:
        click.echo(f"❌ Error polling result: {e}", err=True)
        sys.exit(1)

    # ========== FETCH XML & PARSE ==========
    logger.info(f"Fetching XML output from agent...")

    # For this PoC, we assume xml_file_path is a file on the same filesystem
    # In a real scenario, you'd need an endpoint to download the file
    try:
        xml_path = Path(xml_file_path)
        if not xml_path.exists():
            # If agent is on different host, implement download logic here
            logger.warning(
                f"XML file {xml_file_path} not on local filesystem. "
                "Skipping parse (implement download endpoint on agent)."
            )
            click.echo(
                f"⚠️  XML file location: {xml_file_path}\n"
                "   (Stored on agent; download functionality not yet implemented)",
                err=True,
            )
            click.echo(f"✅ Scan completed. Job ID: {job_id}")
            return

        # Copy XML to output directory
        local_xml = output_path / f"nmap_{job_id}.xml"
        with open(xml_path, "rb") as src:
            with open(local_xml, "wb") as dst:
                dst.write(src.read())
        logger.info(f"XML saved to {local_xml}")

    except Exception as e:
        click.echo(f"❌ Failed to retrieve XML: {e}", err=True)
        sys.exit(1)

    # ========== PARSE XML TO JSON ==========
    try:
        logger.info("Parsing XML to JSON...")
        local_json = output_path / f"nmap_{job_id}.json"
        parsed, _ = nmap_xml_to_json_file(str(local_xml), str(local_json))

        logger.info(f"JSON saved to {local_json}")

    except Exception as e:
        click.echo(f"⚠️  Warning: Failed to parse XML: {e}", err=True)
        parsed = None

    # ========== SUMMARY OUTPUT ==========
    click.echo("\n" + "=" * 60)
    click.echo("SCAN SUMMARY")
    click.echo("=" * 60)
    click.echo(f"Job ID:        {job_id}")
    click.echo(f"Target:        {target}")
    click.echo(f"Profile:       {profile}")
    click.echo(
        f"Duration:      {result_data.get('duration_seconds', 'N/A'):.2f}s"
        if result_data.get("duration_seconds")
        else "Duration:      N/A"
    )
    click.echo(f"Status:        {result_data.get('status', 'unknown').upper()}")

    if parsed and "hosts" in parsed:
        for host in parsed["hosts"]:
            click.echo(f"\nHost: {host.get('ip', 'unknown')}")
            if host.get("hostnames"):
                click.echo(f"  Hostnames: {', '.join(host['hostnames'])}")
            click.echo(f"  Status: {host.get('status', 'unknown')}")
            click.echo(f"  Open Ports: {len([p for p in host.get('ports', []) if p.get('state') == 'open'])}")

            for port in host.get("ports", []):
                if port.get("state") == "open":
                    service = port.get("service", {})
                    service_str = service.get("name", "?")
                    if service.get("product"):
                        service_str += f" ({service.get('product')} {service.get('version', '')})"
                    click.echo(
                        f"    {port.get('port')}/{port.get('protocol', 'tcp')}: "
                        f"{service_str}"
                    )

    click.echo("\n" + "=" * 60)
    click.echo(f"✅ Files saved to: {output_path}")
    click.echo(f"   - XML: nmap_{job_id}.xml")
    click.echo(f"   - JSON: nmap_{job_id}.json")


@cli.command(name="health")
@click.option(
    "--agent",
    required=True,
    help="Agent URL (e.g., http://127.0.0.1:8000)",
)
@click.option(
    "--timeout",
    default=10,
    type=int,
    help="HTTP request timeout in seconds (default: 10)",
)
def health_command(agent: str, timeout: int):
    """Check agent health."""
    try:
        url = f"{agent}/health"
        logger.info(f"Checking health of {url}")
        resp = requests.get(url, timeout=timeout)
        resp.raise_for_status()
        data = resp.json()
        click.echo(f"✅ Agent is healthy")
        click.echo(json.dumps(data, indent=2))
    except Exception as e:
        click.echo(f"❌ Agent health check failed: {e}", err=True)
        sys.exit(1)


# ============================================================================
# MAIN
# ============================================================================

if __name__ == "__main__":
    cli()
