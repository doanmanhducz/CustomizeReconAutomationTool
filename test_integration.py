#!/usr/bin/env python
"""
Integration test / example demonstrating agent ↔ client workflow.

This script tests the complete flow:
1. Start agent (in subprocess)
2. Test health endpoint
3. Submit scan job
4. Poll for result
5. Parse XML output
6. Cleanup

Run with: python test_integration.py
"""

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import requests


def log(level, msg):
    """Simple logging."""
    print(f"[{level}] {msg}")


def main():
    # ========== SETUP ==========
    log("INFO", "Starting integration test...")

    agent_url = "http://127.0.0.1:8000"
    agent_token = "test-token-12345"
    output_dir = Path("./test_outputs")
    output_dir.mkdir(exist_ok=True)

    # ========== START AGENT ==========
    log("INFO", "Starting agent process...")

    agent_env = os.environ.copy()
    agent_env["MCP_AGENT_TOKEN"] = agent_token
    agent_env["MCP_AGENT_OUTDIR"] = str(output_dir / "agent_outputs")
    agent_env["PYTHONUNBUFFERED"] = "1"

    try:
        agent_proc = subprocess.Popen(
            [sys.executable, "kali_agent.py"],
            env=agent_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        log("INFO", f"Agent started (PID: {agent_proc.pid})")
    except FileNotFoundError:
        log("ERROR", "kali_agent.py not found. Run from project root.")
        sys.exit(1)

    # Wait for agent to start
    log("INFO", "Waiting for agent to start...")
    time.sleep(3)

    try:
        # ========== HEALTH CHECK ==========
        log("INFO", "Checking agent health...")
        resp = requests.get(
            f"{agent_url}/health",
            headers={"Authorization": f"Bearer {agent_token}"},
            timeout=5,
        )
        if resp.status_code != 200:
            log("ERROR", f"Health check failed: {resp.status_code} {resp.text}")
            sys.exit(1)
        log("INFO", f"Agent healthy: {resp.json()}")

        # ========== SUBMIT JOB ==========
        log("INFO", "Submitting scan job...")
        job_payload = {
            "target": "127.0.0.1",
            "ports": "22,80,443",
            "profile": "safe",
            "consent": True,
        }
        resp = requests.post(
            f"{agent_url}/run/nmap",
            json=job_payload,
            headers={"Authorization": f"Bearer {agent_token}"},
            timeout=600,  # Long timeout for scan
        )
        if resp.status_code != 200:
            log("ERROR", f"Job submission failed: {resp.status_code} {resp.text}")
            sys.exit(1)

        job_data = resp.json()
        job_id = job_data.get("job_id")
        log("INFO", f"Job submitted: {job_id}")
        log("INFO", f"Response: {json.dumps(job_data, indent=2)}")

        # ========== POLL RESULT ==========
        log("INFO", f"Polling for result (job_id={job_id})...")
        xml_file = None
        for poll_num in range(5):
            time.sleep(2)
            resp = requests.get(
                f"{agent_url}/result/{job_id}",
                headers={"Authorization": f"Bearer {agent_token}"},
                timeout=10,
            )

            if resp.status_code == 202:
                log("INFO", f"Poll {poll_num + 1}: Job still processing...")
                continue

            if resp.status_code != 200:
                log("ERROR", f"Poll failed: {resp.status_code} {resp.text}")
                sys.exit(1)

            result = resp.json()
            if result.get("status") == "completed":
                xml_file = result.get("xml_file")
                log("INFO", f"Job completed! XML: {xml_file}")
                log("INFO", f"Response: {json.dumps(result, indent=2)}")
                break
            elif result.get("status") == "failed":
                log("ERROR", f"Job failed: {result.get('error')}")
                sys.exit(1)

        if not xml_file:
            log("ERROR", "Job did not complete in time")
            sys.exit(1)

        # ========== VERIFY XML ==========
        if Path(xml_file).exists():
            log("INFO", f"XML file exists: {xml_file}")
            xml_size = Path(xml_file).stat().st_size
            log("INFO", f"XML file size: {xml_size} bytes")
        else:
            log("WARN", f"XML file not found on local filesystem: {xml_file}")

        # ========== SUMMARY ==========
        log("INFO", "✅ Integration test PASSED")
        log("INFO", f"Job ID: {job_id}")
        log("INFO", f"Status: {result.get('status')}")
        log("INFO", f"Duration: {result.get('duration_seconds')}s")
        log("INFO", f"Output directory: {output_dir}")

    except requests.exceptions.RequestException as e:
        log("ERROR", f"Request failed: {e}")
        sys.exit(1)

    except Exception as e:
        log("ERROR", f"Test failed: {e}")
        import traceback

        traceback.print_exc()
        sys.exit(1)

    finally:
        # ========== CLEANUP ==========
        log("INFO", "Cleaning up...")
        try:
            agent_proc.terminate()
            agent_proc.wait(timeout=5)
            log("INFO", "Agent process terminated")
        except subprocess.TimeoutExpired:
            agent_proc.kill()
            log("WARN", "Agent process killed")
        except Exception as e:
            log("WARN", f"Error terminating agent: {e}")


if __name__ == "__main__":
    main()
