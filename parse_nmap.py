"""
XML parser for nmap output.

Converts nmap XML to normalized JSON structure:
{
  "hosts": [
    {
      "ip": "...",
      "hostnames": [...],
      "status": "up|down",
      "ports": [
        {
          "port": 80,
          "protocol": "tcp",
          "state": "open",
          "service": {
            "name": "...",
            "product": "...",
            "version": "...",
            "extrainfo": "..."
          },
          "scripts": [
            {
              "id": "...",
              "output": "..."
            }
          ]
        }
      ]
    }
  ]
}
"""

import json
import logging
from pathlib import Path
from typing import Any, Optional
from xml.etree import ElementTree as ET

logger = logging.getLogger(__name__)


def parse_nmap_xml(xml_source: str) -> dict[str, Any]:
    """
    Parse nmap XML (from file path or raw XML string).

    Args:
        xml_source: file path (str) or raw XML string

    Returns:
        Normalized dict with structure defined above
    """
    try:
        # Determine if xml_source is a file path or raw XML
        if xml_source.strip().startswith("<"):
            # Assume raw XML string
            root = ET.fromstring(xml_source)
        else:
            # Assume file path
            tree = ET.parse(xml_source)
            root = tree.getroot()
    except Exception as e:
        logger.error(f"Failed to parse nmap XML: {e}")
        raise ValueError(f"Invalid nmap XML: {e}")

    # Extract host information
    hosts = []
    for host_elem in root.findall("host"):
        host_obj = _parse_host(host_elem)
        if host_obj:
            hosts.append(host_obj)

    return {"hosts": hosts}


def _parse_host(host_elem: ET.Element) -> Optional[dict[str, Any]]:
    """Parse a single <host> element."""
    host_obj: dict[str, Any] = {"ports": [], "hostnames": []}

    # Status
    status_elem = host_elem.find("status")
    if status_elem is not None:
        host_obj["status"] = status_elem.get("state", "unknown")

    # Address (IP)
    address_elem = host_elem.find("address[@addrtype='ipv4']")
    if address_elem is None:
        address_elem = host_elem.find("address[@addrtype='ipv6']")
    if address_elem is not None:
        host_obj["ip"] = address_elem.get("addr", "unknown")
    else:
        host_obj["ip"] = "unknown"

    # Hostnames
    hostnames_elem = host_elem.find("hostnames")
    if hostnames_elem is not None:
        for hostname_elem in hostnames_elem.findall("hostname"):
            name = hostname_elem.get("name")
            if name:
                host_obj["hostnames"].append(name)

    # Ports
    ports_elem = host_elem.find("ports")
    if ports_elem is not None:
        for port_elem in ports_elem.findall("port"):
            port_obj = _parse_port(port_elem)
            if port_obj:
                host_obj["ports"].append(port_obj)

    return host_obj


def _parse_port(port_elem: ET.Element) -> Optional[dict[str, Any]]:
    """Parse a single <port> element."""
    port_obj: dict[str, Any] = {}

    # Port number and protocol
    port_num = port_elem.get("portid")
    protocol = port_elem.get("protocol", "tcp")

    if not port_num:
        return None

    try:
        port_obj["port"] = int(port_num)
    except ValueError:
        logger.warning(f"Invalid port number: {port_num}")
        return None

    port_obj["protocol"] = protocol

    # State
    state_elem = port_elem.find("state")
    if state_elem is not None:
        port_obj["state"] = state_elem.get("state", "unknown")
    else:
        port_obj["state"] = "unknown"

    # Service info
    service_elem = port_elem.find("service")
    if service_elem is not None:
        service_obj = {
            "name": service_elem.get("name", ""),
            "product": service_elem.get("product", ""),
            "version": service_elem.get("version", ""),
            "extrainfo": service_elem.get("extrainfo", ""),
        }
        # Only include non-empty fields
        port_obj["service"] = {k: v for k, v in service_obj.items() if v}
    else:
        port_obj["service"] = {}

    # Scripts
    scripts = []
    for script_elem in port_elem.findall("script"):
        script_id = script_elem.get("id", "unknown")
        script_output = script_elem.get("output", "")
        scripts.append({"id": script_id, "output": script_output})

    if scripts:
        port_obj["scripts"] = scripts

    return port_obj


def nmap_xml_to_json_file(
    xml_file: str, json_file: Optional[str] = None
) -> tuple[dict[str, Any], str]:
    """
    Convert nmap XML file to normalized JSON file.

    Args:
        xml_file: path to nmap XML output file
        json_file: optional path to write JSON; if None, uses xml_file with .json ext

    Returns:
        (parsed_dict, json_file_path)
    """
    if not Path(xml_file).exists():
        raise FileNotFoundError(f"XML file not found: {xml_file}")

    parsed = parse_nmap_xml(xml_file)

    if json_file is None:
        json_file = str(Path(xml_file).with_suffix(".json"))

    with open(json_file, "w") as f:
        json.dump(parsed, f, indent=2)

    logger.info(f"Parsed nmap XML -> JSON: {json_file}")
    return parsed, json_file


if __name__ == "__main__":
    # Quick test
    import sys

    if len(sys.argv) < 2:
        print("Usage: python parse_nmap.py <xml_file>")
        sys.exit(1)

    xml_path = sys.argv[1]
    parsed, json_path = nmap_xml_to_json_file(xml_path)
    print(json.dumps(parsed, indent=2))
