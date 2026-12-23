"""Cybersecurity Information MCP Server.

A minimal Model Context Protocol (MCP) server built with the official
MCP Python SDK (FastMCP) that exposes two read-only network lookup tools:
  1. get_domain_info - Retrieves basic DNS records for a domain name.
  2. get_ip_info     - Classifies an IP address and checks reverse DNS.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from typing import Any

import dns.exception
import dns.resolver
from mcp.server.fastmcp import FastMCP

# Initialize the MCP server with a clear, descriptive name.
mcp = FastMCP("Cybersecurity Information MCP Server")

# Basic RFC-compliant domain name pattern (e.g., example.com, sub.domain.org).
DOMAIN_PATTERN = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)

# DNS record types queried by get_domain_info.
RECORD_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "CNAME")


def _validate_domain(raw_domain: str) -> tuple[str | None, str | None]:
    """Validate and normalize a domain name.

    Returns (normalized_domain, error_message).
    """
    if not isinstance(raw_domain, str):
        return None, "Domain must be a string."

    domain = raw_domain.strip().lower().rstrip(".")
    if not domain:
        return None, "Domain name cannot be empty."

    if "://" in domain or "/" in domain or " " in domain:
        return (
            None,
            "Provide a plain domain name only (e.g., 'example.com'), without http://, paths, or spaces.",
        )

    # Reject raw IP addresses passed to the domain lookup tool.
    try:
        ipaddress.ip_address(domain)
        return (
            None,
            "Input is an IP address, not a domain name. Use 'get_ip_info' for IP lookups.",
        )
    except ValueError:
        pass

    if not DOMAIN_PATTERN.match(domain):
        return (
            None,
            f"Invalid domain format: '{raw_domain}'. Expected a valid domain like 'example.com'.",
        )

    return domain, None


def _classify_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    """Return a clear human-readable classification for an IP address."""
    if ip_obj.is_loopback:
        return "Loopback"
    if ip_obj.is_unspecified:
        return "Unspecified"
    if ip_obj.is_link_local:
        return "Link-Local"
    if ip_obj.is_multicast:
        return "Multicast"
    if ip_obj.is_private:
        return "Private (Internal / Non-Routable)"
    if ip_obj.is_reserved:
        return "Reserved"
    if ip_obj.is_global:
        return "Public (Global)"
    return "Special-Purpose"


@mcp.tool()
def get_domain_info(domain: str) -> dict[str, Any]:
    """Retrieve basic DNS information for a given domain name.

    Queries A (IPv4), AAAA (IPv6), MX (mail servers), NS (name servers),
    TXT (text/SPF/DMARC records), and CNAME (alias) records.

    Args:
        domain: A valid domain name without protocol or path (e.g., "example.com").

    Returns:
        A dictionary containing the normalized domain, retrieved DNS records,
        and a brief summary, or an error description if validation or lookup fails.
    """
    normalized_domain, error = _validate_domain(domain)
    if error or normalized_domain is None:
        return {
            "status": "error",
            "input": domain,
            "error": error,
        }

    resolver = dns.resolver.Resolver()
    resolver.timeout = 3.0
    resolver.lifetime = 6.0

    records: dict[str, list[str]] = {}
    errors: list[str] = []
    domain_not_found = False

    for record_type in RECORD_TYPES:
        try:
            answers = resolver.resolve(normalized_domain, record_type)
            records[record_type] = sorted(answer.to_text() for answer in answers)
        except dns.resolver.NXDOMAIN:
            domain_not_found = True
            break
        except dns.resolver.NoAnswer:
            records[record_type] = []
        except dns.resolver.NoNameservers:
            errors.append(f"{record_type}: no nameservers available")
            records[record_type] = []
        except dns.exception.Timeout:
            errors.append(f"{record_type}: DNS query timed out")
            records[record_type] = []
        except dns.exception.DNSException as exc:
            errors.append(f"{record_type}: {exc}")
            records[record_type] = []

    if domain_not_found:
        return {
            "status": "error",
            "domain": normalized_domain,
            "error": f"Domain '{normalized_domain}' does not exist (NXDOMAIN).",
        }

    total_records = sum(len(values) for values in records.values())
    has_mail_servers = any(
        mx.strip() not in ("0 .", ".") for mx in records.get("MX", [])
    )
    has_spf = any("v=spf1" in txt.lower() for txt in records.get("TXT", []))

    result: dict[str, Any] = {
        "status": "success" if total_records > 0 else "no_records_found",
        "domain": normalized_domain,
        "records": records,
        "summary": {
            "total_records_found": total_records,
            "ipv4_count": len(records.get("A", [])),
            "ipv6_count": len(records.get("AAAA", [])),
            "has_mail_servers": has_mail_servers,
            "has_spf_txt_record": has_spf,
        },
    }

    if errors:
        result["warnings"] = errors

    return result


@mcp.tool()
def get_ip_info(ip_address: str) -> dict[str, Any]:
    """Retrieve basic information, classification, and reverse DNS for an IP address.

    Validates an IPv4 or IPv6 address, classifies its network scope
    (public, private, loopback, multicast, reserved, etc.), and attempts
    a reverse DNS (PTR) lookup.

    Args:
        ip_address: A valid IPv4 or IPv6 address (e.g., "8.8.8.8" or "2001:4860:4860::8888").

    Returns:
        A dictionary with IP version, normalized form, classification flags,
        and reverse DNS details, or an error description if the input is invalid.
    """
    if not isinstance(ip_address, str) or not ip_address.strip():
        return {
            "status": "error",
            "input": ip_address,
            "error": "IP address cannot be empty.",
        }

    cleaned_ip = ip_address.strip()

    try:
        ip_obj = ipaddress.ip_address(cleaned_ip)
    except ValueError:
        return {
            "status": "error",
            "input": ip_address,
            "error": (
                f"Invalid IP address format: '{ip_address}'. "
                "Expected a valid IPv4 (e.g., '8.8.8.8') or IPv6 address."
            ),
        }

    reverse_dns_hostname: str | None = None
    reverse_dns_aliases: list[str] = []
    reverse_dns_status = "not_found"

    try:
        hostname, aliases, _ = socket.gethostbyaddr(str(ip_obj))
        reverse_dns_hostname = hostname
        reverse_dns_aliases = list(aliases)
        reverse_dns_status = "resolved"
    except socket.herror:
        reverse_dns_status = "no_ptr_record_found"
    except socket.gaierror:
        reverse_dns_status = "lookup_failed"
    except OSError as exc:
        reverse_dns_status = f"lookup_error: {exc}"

    return {
        "status": "success",
        "ip_address": str(ip_obj),
        "version": f"IPv{ip_obj.version}",
        "classification": _classify_ip(ip_obj),
        "flags": {
            "is_global": ip_obj.is_global,
            "is_private": ip_obj.is_private,
            "is_loopback": ip_obj.is_loopback,
            "is_link_local": ip_obj.is_link_local,
            "is_multicast": ip_obj.is_multicast,
            "is_reserved": ip_obj.is_reserved,
            "is_unspecified": ip_obj.is_unspecified,
        },
        "reverse_dns": {
            "status": reverse_dns_status,
            "hostname": reverse_dns_hostname,
            "aliases": reverse_dns_aliases,
        },
    }


if __name__ == "__main__":
    # Start the MCP server using the default stdio transport.
    mcp.run()
