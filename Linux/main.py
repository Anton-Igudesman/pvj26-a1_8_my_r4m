#!/usr/bin/env python3
"""
Authorized CTF/lab reconnaissance and credential-exposure auditor.

This tool does NOT:
- brute-force accounts
- submit passwords
- download files from SMB shares
- dump hashes or secrets
- execute Metasploit modules
- exploit targets

It identifies anonymously exposed resources and potential credential-bearing
locations for manual review in an authorized environment.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime
import ipaddress
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any


DEFAULT_PORTS = "22,80,139,443,445,8000,8080,8443"

DEFAULT_HTTP_PATHS = [
    "/",
    "/admin",
    "/login",
    "/signin",
    "/portal",
]

HTTP_PORTS = {
    80,
    443,
    8000,
    8080,
    8081,
    8443,
    8888,
}

TLS_PORTS = {
    443,
    8443,
    9443,
}

SUSPICIOUS_FILENAME_PATTERNS = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in [
        r"password",
        r"passwd",
        r"credential",
        r"secret",
        r"token",
        r"api[_-]?key",
        r"\.env$",
        r"id_rsa",
        r"id_ed25519",
        r"private[_-]?key",
        r"config",
        r"backup",
        r"database",
        r"\.kdbx$",
        r"\.pem$",
        r"\.pfx$",
        r"\.key$",
    ]
]

ALLOWED_IPV4_RANGES = [
    ipaddress.ip_network("100.80.5.0/24"),
    #ipaddress.ip_network("172.16.0.0/12"),
    #ipaddress.ip_network("192.168.0.0/16"),
    #ipaddress.ip_network("100.64.0.0/10"),
    #ipaddress.ip_network("127.0.0.0/8"),
    #ipaddress.ip_network("169.254.0.0/16"),
]


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req,
        fp,
        code,
        msg,
        headers,
        newurl,
    ):
        return None


def run_command(
    command: list[str],
    timeout: int | None = None,
) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as error:
        raise RuntimeError(
            f"Required command was not found: {command[0]}"
        ) from error
    except subprocess.TimeoutExpired as error:
        raise RuntimeError(
            f"Command timed out after {timeout} seconds: {' '.join(command)}"
        ) from error


def validate_networks(
    cidrs: list[str],
    allow_public: bool,
    allow_large: bool,
) -> list[ipaddress.IPv4Network]:
    networks = []

    for cidr in cidrs:
        try:
            network = ipaddress.ip_network(cidr, strict=False)
        except ValueError as error:
            raise ValueError(f"Invalid CIDR: {cidr}") from error

        if network.version != 4:
            raise ValueError("This version currently supports IPv4 only")

        if not allow_large and network.num_addresses > 4096:
            raise ValueError(
                f"{network} contains {network.num_addresses} addresses. "
                "Use --allow-large only if the full range is authorized."
            )

        allowed_scope = any(
            network.subnet_of(allowed)
            for allowed in ALLOWED_IPV4_RANGES
        )

        if not allowed_scope and not allow_public:
            raise ValueError(
                f"{network} is not in an RFC1918, loopback, link-local, "
                "or 100.64.0.0/10 shared range. Use --allow-public only "
                "for an explicitly authorized public range."
            )

        networks.append(network)

    return networks


def parse_live_hosts(xml_text: str) -> list[str]:
    root = ET.fromstring(xml_text)
    hosts = []

    for host in root.findall("host"):
        status = host.find("status")
        if status is None or status.get("state") != "up":
            continue

        for address in host.findall("address"):
            if address.get("addrtype") == "ipv4":
                hosts.append(address.get("addr"))
                break

    return sorted(set(hosts), key=ipaddress.ip_address)


def discover_hosts(
    cidrs: list[str],
    command_timeout: int,
) -> tuple[list[str], str]:
    command = [
        "nmap",
        "-sn",
        "-n",
        "-PS22,80,443,445",
        "-PA80,443",
        "-oX",
        "-",
        *cidrs,
    ]

    print(f"[+] Host discovery: {' '.join(cidrs)}")
    result = run_command(command, timeout=command_timeout)

    if result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip()
        raise RuntimeError(f"Nmap discovery failed:\n{detail}")

    return parse_live_hosts(result.stdout), result.stdout


def extract_cves(text: str) -> list[str]:
    return sorted(
        set(
            match.upper()
            for match in re.findall(
                r"CVE-\d{4}-\d{4,7}",
                text,
                flags=re.IGNORECASE,
            )
        )
    )


def parse_service_scan(xml_text: str) -> list[dict[str, Any]]:
    root = ET.fromstring(xml_text)
    parsed_hosts = []

    for host_node in root.findall("host"):
        status = host_node.find("status")
        if status is not None and status.get("state") != "up":
            continue

        ip = None
        for address in host_node.findall("address"):
            if address.get("addrtype") == "ipv4":
                ip = address.get("addr")
                break

        if not ip:
            continue

        hostname_node = host_node.find("hostnames/hostname")
        hostname = (
            hostname_node.get("name", "")
            if hostname_node is not None
            else ""
        )

        host_record = {
            "ip": ip,
            "hostname": hostname,
            "ports": [],
            "smb": None,
            "http": [],
        }

        for port_node in host_node.findall("ports/port"):
            state_node = port_node.find("state")
            state = (
                state_node.get("state", "unknown")
                if state_node is not None
                else "unknown"
            )

            if state != "open":
                continue

            service_node = port_node.find("service")
            scripts = []

            for script_node in port_node.findall("script"):
                scripts.append(
                    {
                        "id": script_node.get("id", ""),
                        "output": script_node.get("output", ""),
                    }
                )

            script_text = " ".join(
                script["output"] for script in scripts
            )

            host_record["ports"].append(
                {
                    "port": int(port_node.get("portid", "0")),
                    "protocol": port_node.get("protocol", "tcp"),
                    "state": state,
                    "service": (
                        service_node.get("name", "")
                        if service_node is not None
                        else ""
                    ),
                    "product": (
                        service_node.get("product", "")
                        if service_node is not None
                        else ""
                    ),
                    "version": (
                        service_node.get("version", "")
                        if service_node is not None
                        else ""
                    ),
                    "extra_info": (
                        service_node.get("extrainfo", "")
                        if service_node is not None
                        else ""
                    ),
                    "tunnel": (
                        service_node.get("tunnel", "")
                        if service_node is not None
                        else ""
                    ),
                    "scripts": scripts,
                    "cves": extract_cves(script_text),
                    "metasploit": None,
                }
            )

        parsed_hosts.append(host_record)

    return parsed_hosts


def merge_hosts(
    destination: dict[str, dict[str, Any]],
    hosts: list[dict[str, Any]],
) -> None:
    for host in hosts:
        ip = host["ip"]

        if ip not in destination:
            destination[ip] = host
            continue

        existing_ports = {
            (item["protocol"], item["port"])
            for item in destination[ip]["ports"]
        }

        for port in host["ports"]:
            key = (port["protocol"], port["port"])
            if key not in existing_ports:
                destination[ip]["ports"].append(port)


def run_service_scan(
    targets: list[str],
    ports: str,
    max_rate: int,
    host_timeout: int,
    command_timeout: int,
    safe_nse: bool,
) -> tuple[list[dict[str, Any]], list[str]]:
    if not targets:
        return [], []

    all_hosts: dict[str, dict[str, Any]] = {}
    raw_documents = []

    chunk_size = 128

    for offset in range(0, len(targets), chunk_size):
        chunk = targets[offset : offset + chunk_size]

        command = [
            "nmap",
            "-Pn",
            "-n",
            "--open",
            "-sV",
            "-p",
            ports,
            "--max-rate",
            str(max_rate),
            "--host-timeout",
            f"{host_timeout}s",
            "-oX",
            "-",
        ]

        if safe_nse:
            command.extend(
                [
                    "--script",
                    "banner,http-title,http-headers",
                ]
            )

        command.extend(chunk)

        print(
            f"[+] Service scan: hosts {offset + 1}-"
            f"{offset + len(chunk)} of {len(targets)}"
        )

        result = run_command(command, timeout=command_timeout)

        if result.returncode != 0:
            detail = result.stderr.strip() or result.stdout.strip()
            print(f"[!] Nmap service scan warning:\n{detail}")
            continue

        raw_documents.append(result.stdout)
        merge_hosts(all_hosts, parse_service_scan(result.stdout))

    ordered_hosts = sorted(
        all_hosts.values(),
        key=lambda item: ipaddress.ip_address(item["ip"]),
    )

    for host in ordered_hosts:
        host["ports"].sort(key=lambda item: item["port"])

    return ordered_hosts, raw_documents


def suspicious_filename(name: str) -> bool:
    return any(pattern.search(name) for pattern in SUSPICIOUS_FILENAME_PATTERNS)


def parse_smb_share_listing(stdout: str) -> list[dict[str, str]]:
    shares = []

    for line in stdout.splitlines():
        parts = line.split("|")

        if len(parts) < 2:
            continue

        share_type = parts[0].strip()
        share_name = parts[1].strip()
        comment = parts[2].strip() if len(parts) >= 3 else ""

        if share_type.lower() == "disk" and share_name:
            shares.append(
                {
                    "name": share_name,
                    "comment": comment,
                }
            )

    return shares


def list_anonymous_share_files(
    ip: str,
    share: str,
    timeout: int,
) -> dict[str, Any]:
    command = [
        "smbclient",
        "-N",
        "-g",
        f"//{ip}/{share}",
        "-c",
        "ls",
    ]

    result = run_command(command, timeout=timeout)

    filenames = []

    for line in result.stdout.splitlines():
        parts = line.split("|")
        candidate = parts[-1].strip() if parts else ""

        if not candidate or candidate in {".", ".."}:
            continue

        filenames.append(candidate)

    filenames = sorted(set(filenames))[:200]

    return {
        "accessible": result.returncode == 0,
        "suspicious_names": [
            filename
            for filename in filenames
            if suspicious_filename(filename)
        ],
        "file_count_observed": len(filenames),
        "error": (
            ""
            if result.returncode == 0
            else (result.stderr.strip() or result.stdout.strip())[:500]
        ),
    }


def audit_smb(
    ip: str,
    timeout: int,
    list_files: bool,
) -> dict[str, Any]:
    if shutil.which("smbclient") is None:
        return {
            "available": False,
            "error": "smbclient is not installed",
            "anonymous_listing": False,
            "shares": [],
        }

    command = [
        "smbclient",
        "-N",
        "-g",
        "-L",
        f"//{ip}",
    ]

    result = run_command(command, timeout=timeout)
    shares = parse_smb_share_listing(result.stdout)

    record = {
        "available": True,
        "anonymous_listing": result.returncode == 0 and bool(shares),
        "shares": [],
        "error": (
            ""
            if result.returncode == 0
            else (result.stderr.strip() or result.stdout.strip())[:500]
        ),
    }

    for share in shares[:20]:
        share_record = {
            "name": share["name"],
            "comment": share["comment"],
            "file_listing": None,
        }

        if list_files:
            share_record["file_listing"] = list_anonymous_share_files(
                ip,
                share["name"],
                timeout,
            )

        record["shares"].append(share_record)

    return record


def build_http_opener(insecure_tls: bool):
    if insecure_tls:
        context = ssl._create_unverified_context()
    else:
        context = ssl.create_default_context()

    return urllib.request.build_opener(
        NoRedirectHandler(),
        urllib.request.HTTPSHandler(context=context),
    )


def decode_body(data: bytes) -> str:
    return data.decode("utf-8", errors="ignore")


def analyze_html(body: str) -> dict[str, Any]:
    lower = body.lower()

    title_match = re.search(
        r"<title[^>]*>(.*?)</title>",
        body,
        flags=re.IGNORECASE | re.DOTALL,
    )

    title = ""
    if title_match:
        title = re.sub(r"\s+", " ", title_match.group(1)).strip()[:200]

    indicators = []

    for keyword in [
        "username",
        "password",
        "login",
        "sign in",
        "token",
        "api key",
        "secret",
    ]:
        if keyword in lower:
            indicators.append(keyword)

    login_form = bool(
        re.search(
            r'<input[^>]+type=["\']password["\']',
            body,
            flags=re.IGNORECASE,
        )
    )

    return {
        "title": title,
        "login_form_detected": login_form,
        "keyword_indicators": indicators,
    }


def request_http(
    ip: str,
    port: int,
    scheme: str,
    path: str,
    timeout: int,
    insecure_tls: bool,
) -> dict[str, Any]:
    url = f"{scheme}://{ip}:{port}{path}"

    request = urllib.request.Request(
        url,
        method="GET",
        headers={
            "User-Agent": "Authorized-CTF-Exposure-Auditor/1.0",
            "Accept": "text/html,application/xhtml+xml,*/*",
        },
    )

    opener = build_http_opener(insecure_tls)

    try:
        response = opener.open(request, timeout=timeout)
        status = response.status
        headers = response.headers
        body = decode_body(response.read(65536))
    except urllib.error.HTTPError as error:
        status = error.code
        headers = error.headers
        body = decode_body(error.read(65536))
    except Exception as error:
        return {
            "url": url,
            "reachable": False,
            "error": str(error),
        }

    analysis = analyze_html(body)

    return {
        "url": url,
        "reachable": True,
        "status": status,
        "server": headers.get("Server", ""),
        "content_type": headers.get("Content-Type", ""),
        "location": headers.get("Location", ""),
        "www_authenticate": headers.get("WWW-Authenticate", ""),
        **analysis,
    }


def audit_http_port(
    ip: str,
    port_record: dict[str, Any],
    paths: list[str],
    timeout: int,
    insecure_tls: bool,
) -> dict[str, Any]:
    port = port_record["port"]
    service = port_record["service"].lower()
    tunnel = port_record["tunnel"].lower()

    scheme = (
        "https"
        if port in TLS_PORTS or tunnel == "ssl" or "https" in service
        else "http"
    )

    checks = []

    for path in paths:
        checks.append(
            request_http(
                ip,
                port,
                scheme,
                path,
                timeout,
                insecure_tls,
            )
        )

    return {
        "port": port,
        "scheme": scheme,
        "checks": checks,
    }


def sanitize_msf_term(value: str) -> str:
    value = re.sub(r"[^A-Za-z0-9_.:/+\-]+", " ", value)
    return re.sub(r"\s+", " ", value).strip()[:150]


def search_metasploit(
    port_record: dict[str, Any],
    timeout: int,
) -> dict[str, Any]:
    if shutil.which("msfconsole") is None:
        return {
            "available": False,
            "modules": [],
            "error": "msfconsole is not installed",
        }

    terms = []

    if port_record["cves"]:
        terms.extend(port_record["cves"][:3])

    for value in [
        port_record["product"],
        port_record["version"],
        port_record["service"],
    ]:
        cleaned = sanitize_msf_term(value)
        if cleaned:
            terms.append(cleaned)

    terms = list(dict.fromkeys(terms))

    if not terms:
        return {
            "available": True,
            "modules": [],
            "confidence": "none",
            "query": "",
        }

    query = " ".join(terms)
    command_string = f"search {query}; exit -y"

    result = run_command(
        [
            "msfconsole",
            "-q",
            "-x",
            command_string,
        ],
        timeout=timeout,
    )

    output = re.sub(r"\x1b\[[0-9;]*m", "", result.stdout)

    modules = sorted(
        set(
            re.findall(
                r"\b(?:exploit|auxiliary|post|evasion)/"
                r"[A-Za-z0-9_./-]+",
                output,
            )
        )
    )[:25]

    if modules and port_record["cves"]:
        confidence = "high"
    elif modules and port_record["product"] and port_record["version"]:
        confidence = "medium"
    elif modules:
        confidence = "low"
    else:
        confidence = "none"

    return {
        "available": True,
        "query": query,
        "modules": modules,
        "confidence": confidence,
        "error": (
            ""
            if result.returncode == 0
            else (result.stderr.strip() or output.strip())[:500]
        ),
    }


def is_http_service(port_record: dict[str, Any]) -> bool:
    service = port_record["service"].lower()
    return (
        port_record["port"] in HTTP_PORTS
        or "http" in service
    )


def has_smb(host: dict[str, Any]) -> bool:
    return any(
        port["port"] in {139, 445}
        or port["service"].lower() in {"netbios-ssn", "microsoft-ds"}
        for port in host["ports"]
    )


def perform_application_audits(
    hosts: list[dict[str, Any]],
    paths: list[str],
    workers: int,
    request_timeout: int,
    smb_list_files: bool,
    insecure_tls: bool,
) -> None:
    future_map = {}

    with concurrent.futures.ThreadPoolExecutor(
        max_workers=workers
    ) as executor:
        for host in hosts:
            if has_smb(host):
                future = executor.submit(
                    audit_smb,
                    host["ip"],
                    request_timeout,
                    smb_list_files,
                )
                future_map[future] = (
                    "smb",
                    host,
                    None,
                )

            for port_record in host["ports"]:
                if is_http_service(port_record):
                    future = executor.submit(
                        audit_http_port,
                        host["ip"],
                        port_record,
                        paths,
                        request_timeout,
                        insecure_tls,
                    )
                    future_map[future] = (
                        "http",
                        host,
                        port_record,
                    )

        for future in concurrent.futures.as_completed(future_map):
            audit_type, host, _ = future_map[future]

            try:
                result = future.result()
            except Exception as error:
                result = {"error": str(error)}

            if audit_type == "smb":
                host["smb"] = result
            else:
                host["http"].append(result)

    for host in hosts:
        host["http"].sort(key=lambda item: item.get("port", 0))


def perform_metasploit_searches(
    hosts: list[dict[str, Any]],
    timeout: int,
) -> None:
    cache: dict[str, dict[str, Any]] = {}

    for host in hosts:
        for port_record in host["ports"]:
            key = json.dumps(
                {
                    "service": port_record["service"],
                    "product": port_record["product"],
                    "version": port_record["version"],
                    "cves": port_record["cves"],
                },
                sort_keys=True,
            )

            if key not in cache:
                print(
                    f'[+] Metasploit search: '
                    f'{port_record["product"] or port_record["service"]} '
                    f'{port_record["version"]}'
                )
                cache[key] = search_metasploit(
                    port_record,
                    timeout,
                )

            port_record["metasploit"] = cache[key]


def markdown_escape(value: Any) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def write_markdown(
    report: dict[str, Any],
    output_path: Path,
) -> None:
    lines = [
        "# Authorized Reconnaissance Report",
        "",
        f'- Generated: `{report["metadata"]["generated_at"]}`',
        f'- Targets: `{", ".join(report["metadata"]["targets"])}`',
        "",
        "## Open Services",
        "",
        "| IP | Hostname | Port | Service | Product | Version | CVEs |",
        "|---|---|---:|---|---|---|---|",
    ]

    for host in report["hosts"]:
        for port in host["ports"]:
            lines.append(
                "| "
                + " | ".join(
                    [
                        markdown_escape(host["ip"]),
                        markdown_escape(host["hostname"]),
                        markdown_escape(port["port"]),
                        markdown_escape(port["service"]),
                        markdown_escape(port["product"]),
                        markdown_escape(port["version"]),
                        markdown_escape(", ".join(port["cves"])),
                    ]
                )
                + " |"
            )

    lines.extend(
        [
            "",
            "## SMB Exposure Findings",
            "",
        ]
    )

    for host in report["hosts"]:
        smb = host.get("smb")

        if not smb:
            continue

        lines.append(f'### {host["ip"]}')
        lines.append("")
        lines.append(
            f'- Anonymous share listing: '
            f'`{smb.get("anonymous_listing", False)}`'
        )

        for share in smb.get("shares", []):
            lines.append(
                f'- Share: `{markdown_escape(share["name"])}`'
            )

            listing = share.get("file_listing")
            if listing:
                lines.append(
                    f'  - Anonymous file listing: '
                    f'`{listing.get("accessible", False)}`'
                )

                for name in listing.get("suspicious_names", []):
                    lines.append(
                        f'  - Potential credential-bearing filename: '
                        f'`{markdown_escape(name)}`'
                    )

        lines.append("")

    lines.extend(
        [
            "## HTTP Findings",
            "",
        ]
    )

    for host in report["hosts"]:
        for http_port in host.get("http", []):
            lines.append(
                f'### {host["ip"]}:{http_port.get("port")}'
            )
            lines.append("")

            for check in http_port.get("checks", []):
                lines.append(
                    f'- `{markdown_escape(check.get("url", ""))}`: '
                    f'status `{check.get("status", "error")}`, '
                    f'login form `{check.get("login_form_detected", False)}`'
                )

            lines.append("")

    output_path.write_text(
        "\n".join(lines) + "\n",
        encoding="utf-8",
    )


def print_table(report: dict[str, Any]) -> None:
    rows = []

    for host in report["hosts"]:
        for port in host["ports"]:
            rows.append(
                [
                    host["ip"],
                    host["hostname"] or "-",
                    str(port["port"]),
                    port["service"] or "-",
                    port["product"] or "-",
                    port["version"] or "-",
                ]
            )

    headers = [
        "IP",
        "Hostname",
        "Port",
        "Service",
        "Product",
        "Version",
    ]

    widths = [
        max(
            len(headers[index]),
            max(
                (len(row[index]) for row in rows),
                default=0,
            ),
        )
        for index in range(len(headers))
    ]

    print()
    print(
        "  ".join(
            headers[index].ljust(widths[index])
            for index in range(len(headers))
        )
    )
    print(
        "  ".join("-" * width for width in widths)
    )

    for row in rows:
        print(
            "  ".join(
                row[index].ljust(widths[index])
                for index in range(len(row))
            )
        )

    print()
    print(f"Hosts with open ports: {len(report['hosts'])}")


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Authorized CTF/lab reconnaissance and "
            "credential-exposure auditor"
        )
    )

    parser.add_argument(
        "cidr",
        nargs="+",
        help="Authorized IPv4 CIDR range(s)",
    )
    parser.add_argument(
        "--ports",
        default=DEFAULT_PORTS,
        help=f"TCP ports to scan; default: {DEFAULT_PORTS}",
    )
    parser.add_argument(
        "--assume-up",
        action="store_true",
        help="Skip host discovery and scan every address using -Pn",
    )
    parser.add_argument(
        "--max-rate",
        type=int,
        default=200,
        help="Nmap maximum packet rate; default: 200",
    )
    parser.add_argument(
        "--host-timeout",
        type=int,
        default=180,
        help="Nmap per-host timeout in seconds; default: 180",
    )
    parser.add_argument(
        "--command-timeout",
        type=int,
        default=3600,
        help="Maximum runtime for each Nmap command; default: 3600",
    )
    parser.add_argument(
        "--request-timeout",
        type=int,
        default=10,
        help="HTTP/SMB request timeout; default: 10",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=8,
        help="Concurrent HTTP/SMB checks; default: 8",
    )
    parser.add_argument(
        "--http-path",
        action="append",
        dest="http_paths",
        help=(
            "HTTP path to check. May be repeated. "
            "Defaults to /, /admin, /login, /signin, /portal"
        ),
    )
    parser.add_argument(
        "--smb-list-files",
        action="store_true",
        help=(
            "List filenames in anonymously readable SMB shares. "
            "Files are not downloaded."
        ),
    )
    parser.add_argument(
        "--safe-nse",
        action="store_true",
        help="Run banner, http-title, and http-headers NSE scripts",
    )
    parser.add_argument(
        "--metasploit-search",
        action="store_true",
        help=(
            "Search local Metasploit metadata only. "
            "No modules are executed."
        ),
    )
    parser.add_argument(
        "--metasploit-timeout",
        type=int,
        default=120,
        help="Timeout for each Metasploit metadata search",
    )
    parser.add_argument(
        "--insecure-tls",
        action="store_true",
        help="Permit self-signed TLS certificates during HTTP checks",
    )
    parser.add_argument(
        "--allow-public",
        action="store_true",
        help="Permit explicitly authorized public IPv4 ranges",
    )
    parser.add_argument(
        "--allow-large",
        action="store_true",
        help="Permit networks larger than 4096 addresses",
    )
    parser.add_argument(
        "--output",
        default="results",
        help="Output directory; default: results",
    )
    parser.add_argument(
        "--format",
        choices=["json", "markdown", "both", "table"],
        default="both",
        help="Report format; default: both",
    )

    args = parser.parse_args()

    if shutil.which("nmap") is None:
        parser.error("nmap is not installed")

    try:
        networks = validate_networks(
            args.cidr,
            args.allow_public,
            args.allow_large,
        )
    except ValueError as error:
        parser.error(str(error))

    cidrs = [str(network) for network in networks]
    output_dir = Path(args.output)
    output_dir.mkdir(parents=True, exist_ok=True)

    discovery_xml = ""

    if args.assume_up:
        scan_targets = cidrs
        print("[+] Host discovery skipped; using Nmap -Pn")
    else:
        try:
            discovered_hosts, discovery_xml = discover_hosts(
                cidrs,
                args.command_timeout,
            )
        except RuntimeError as error:
            print(f"[!] {error}", file=sys.stderr)
            return 1

        print(f"[+] Live hosts discovered: {len(discovered_hosts)}")

        if not discovered_hosts:
            print(
                "[!] No hosts responded to discovery probes.\n"
                "    In a VPN/CTF network, retry with --assume-up."
            )
            return 0

        scan_targets = discovered_hosts

    try:
        hosts, raw_scan_documents = run_service_scan(
            scan_targets,
            args.ports,
            args.max_rate,
            args.host_timeout,
            args.command_timeout,
            args.safe_nse,
        )
    except RuntimeError as error:
        print(f"[!] {error}", file=sys.stderr)
        return 1

    print(f"[+] Hosts with open scanned ports: {len(hosts)}")

    http_paths = args.http_paths or DEFAULT_HTTP_PATHS

    perform_application_audits(
        hosts,
        http_paths,
        args.workers,
        args.request_timeout,
        args.smb_list_files,
        args.insecure_tls,
    )

    if args.metasploit_search:
        perform_metasploit_searches(
            hosts,
            args.metasploit_timeout,
        )

    report = {
        "metadata": {
            "generated_at": datetime.datetime.now(
                datetime.timezone.utc
            ).isoformat(),
            "targets": cidrs,
            "ports": args.ports,
            "assume_up": args.assume_up,
            "safe_nse": args.safe_nse,
            "smb_file_listing": args.smb_list_files,
            "metasploit_search": args.metasploit_search,
            "note": (
                "This report records exposure indicators only. "
                "It does not contain harvested credentials."
            ),
        },
        "hosts": hosts,
    }

    if discovery_xml:
        (output_dir / "discovery.xml").write_text(
            discovery_xml,
            encoding="utf-8",
        )

    for index, xml_document in enumerate(
        raw_scan_documents,
        start=1,
    ):
        (output_dir / f"service-scan-{index}.xml").write_text(
            xml_document,
            encoding="utf-8",
        )

    if args.format in {"json", "both"}:
        json_path = output_dir / "credential_exposure_findings.json"
        json_path.write_text(
            json.dumps(report, indent=2),
            encoding="utf-8",
        )
        print(f"[+] JSON report: {json_path}")

    if args.format in {"markdown", "both"}:
        markdown_path = output_dir / "credential_exposure_findings.md"
        write_markdown(report, markdown_path)
        print(f"[+] Markdown report: {markdown_path}")

    if args.format == "table":
        print_table(report)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())