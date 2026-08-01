"""Dependency-free DNS queries with explicit resolver selection."""

from __future__ import annotations

import ipaddress
import secrets
import socket
import struct
from dataclasses import dataclass
from typing import Any

QTYPE = {
    "A": 1,
    "NS": 2,
    "CNAME": 5,
    "SOA": 6,
    "PTR": 12,
    "MX": 15,
    "TXT": 16,
    "AAAA": 28,
    "SRV": 33,
    "CAA": 257
}
TYPE_NAME = {value: key for key, value in QTYPE.items()}
RCODE = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED"
}

class DNSQueryError(RuntimeError):
    """A DNS response could not be obtained or trusted."""

@dataclass(frozen=True)
class Endpoint:
    host: str
    port: int = 53

    @classmethod
    def parse(cls, value: str) -> "Endpoint":
        value = value.strip()
        
        if value.startswith("["):
            end = value.find("]")
            if end < 0:
                raise ValueError(f"invalid resolver endpoint: {value}")
            host = value[1:end]
            has_port = value[end + 1:].startswith(":")
            port = int(value[end + 2:]) if has_port else 53
        elif value.count(":") == 1:
            host, port_text = value.rsplit(":", 1)
            port = int(port_text)
        else:
            host, port = value, 53
            
        if not host or not (1 <= port <= 65535):
            raise ValueError(f"invalid resolver endpoint: {value}")
        
        return cls(host, port)

    def __str__(self) -> str:
        if ":" in self.host:
            return f"[{self.host}]:{self.port}"
        return f"{self.host}:{self.port}"

def canonical_name(name: str) -> str:
    name = name.strip().lower()
    
    if not name:
        raise ValueError("DNS name cannot be empty")
    
    if name == ".":
        return name
    
    labels = name.rstrip(".").split(".")
    
    try:
        
        # Convert Unicode domains to DNS-safe ASCII before applying wire-format limits.
        wire_labels = [label.encode("idna") for label in labels]
    except UnicodeError as exc:
        raise ValueError(f"invalid DNS name: {name}") from exc
    
    if any(not label or len(label) > 63 for label in wire_labels):
        raise ValueError(f"invalid DNS name: {name}")
    
    if sum(len(label) + 1 for label in wire_labels) + 1 > 255:
        raise ValueError(f"DNS name is too long: {name}")
    
    return b".".join(wire_labels).decode("ascii") + "."

def _encode_name(name: str) -> bytes:
    canonical = canonical_name(name)
    
    if canonical == ".":
        return b"\x00"
    
    encoded_labels = (
        bytes([len(label)]) + label.encode()
        for label in canonical[:-1].split(".")
    )
    
    return b"".join(encoded_labels) + b"\x00"

def _read_name(
    message: bytes,
    offset: int,
    seen: set[int] | None = None
) -> tuple[str, int]:
    labels: list[bytes] = []
    next_offset = offset
    jumped = False
    seen = set() if seen is None else seen
    
    while True:
        if offset >= len(message):
            raise DNSQueryError("truncated DNS name")
        
        length = message[offset]
        
        # DNS may reuse a domain name written earlier in the response
        # These two bytes point to where that name begins
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(message):
                raise DNSQueryError("truncated compression pointer")
            pointer = ((length & 0x3F) << 8) | message[offset + 1]
            
            if pointer >= len(message) or pointer in seen:
                raise DNSQueryError("invalid DNS compression pointer")
            seen.add(pointer)
            
            # Decoding follows the pointer, but parsing resumes after the pointer bytes.
            if not jumped:
                next_offset = offset + 2
                jumped = True
            
            offset = pointer
            
            continue
        
        if length & 0xC0:
            raise DNSQueryError("unsupported DNS label encoding")
        
        offset += 1
        
        if length == 0:
            if not jumped:
                next_offset = offset
            break
        
        if length > 63 or offset + length > len(message):
            raise DNSQueryError("invalid DNS label")
        labels.append(message[offset:offset + length])
        offset += length
    
    try:
        text = b".".join(labels).decode("ascii").lower()
    except UnicodeDecodeError as exc:
        raise DNSQueryError("non-ASCII DNS label in response") from exc
    
    decoded_name = text + "." if text else "."
    
    return decoded_name, next_offset

def _parse_rdata(
    message: bytes,
    rrtype: int,
    start: int,
    length: int
) -> str:
    end = start + length
    
    if end > len(message):
        raise DNSQueryError("truncated resource record")
    
    data = message[start:end]
    
    if rrtype == QTYPE["A"] and length == 4:
        return str(ipaddress.IPv4Address(data))
    
    if rrtype == QTYPE["AAAA"] and length == 16:
        return str(ipaddress.IPv6Address(data))
    
    if rrtype in (QTYPE["NS"], QTYPE["CNAME"], QTYPE["PTR"]):
        name, _ = _read_name(message, start)
        return name
    
    if rrtype == QTYPE["MX"]:
        if length < 3:
            raise DNSQueryError("invalid MX record")
        preference = struct.unpack_from("!H", message, start)[0]
        exchange, _ = _read_name(message, start + 2)
        
        return f"{preference} {exchange}"
    
    if rrtype == QTYPE["TXT"]:
        parts: list[str] = []
        cursor = 0
        
        # TXT records contain one or more length-prefixed chunks.
        while cursor < len(data):
            size = data[cursor]
            cursor += 1
            if cursor + size > len(data):
                raise DNSQueryError("invalid TXT record")
            
            text = data[cursor:cursor + size].decode("utf-8", "backslashreplace")
            parts.append(text)
            cursor += size
        
        # Join TXT chunks for CLI display
        return "".join(parts)
    
    if rrtype == QTYPE["SOA"]:
        mname, cursor = _read_name(message, start)
        rname, cursor = _read_name(message, cursor)
        
        if cursor + 20 > end:
            raise DNSQueryError("invalid SOA record")
        
        values = struct.unpack_from("!IIIII", message, cursor)
        numbers = " ".join(str(item) for item in values)
        
        return f"{mname} {rname} {numbers}"
    
    if rrtype == QTYPE["SRV"]:
        if length < 7:
            raise DNSQueryError("invalid SRV record")
        
        priority, weight, port = struct.unpack_from("!HHH", message, start)
        target, _ = _read_name(message, start + 6)
        
        return f"{priority} {weight} {port} {target}"
    
    if rrtype == QTYPE["CAA"]:
        if length < 2:
            raise DNSQueryError("invalid CAA record")
        
        flags, tag_len = data[0], data[1]
        
        if 2 + tag_len > len(data):
            raise DNSQueryError("invalid CAA record")
        
        tag = data[2:2 + tag_len].decode("ascii", "backslashreplace").lower()
        value = data[2 + tag_len:].decode("utf-8", "backslashreplace")
        
        return f"{flags} {tag} {value}"
    
    return data.hex()

def _parse_response(
    message: bytes,
    txid: int,
    qname: str,
    qtype: str
) -> dict[str, Any]:
    if len(message) < 12:
        raise DNSQueryError("truncated DNS header")
    
    header = struct.unpack_from("!HHHHHH", message)
    response_id, flags, qdcount, ancount, nscount, arcount = header
    
    # Reject responses that do not belong to the query we sent
    if response_id != txid:
        raise DNSQueryError("DNS transaction ID mismatch")
    
    if not flags & 0x8000 or ((flags >> 11) & 0xF) != 0:
        raise DNSQueryError("packet is not a standard DNS response")
    
    if qdcount != 1:
        raise DNSQueryError("response does not contain exactly one question")
    
    cursor = 12
    returned_name, cursor = _read_name(message, cursor)
    
    if cursor + 4 > len(message):
        raise DNSQueryError("truncated DNS question")
    
    returned_type, returned_class = struct.unpack_from("!HH", message, cursor)
    cursor += 4
    question_changed = (
        returned_name != canonical_name(qname)
        or returned_type != QTYPE[qtype]
        or returned_class != 1
    )
    
    if question_changed:
        raise DNSQueryError("DNS question mismatch")
    
    records: list[dict[str, Any]] = []
    sections = (
        ("answer", ancount),
        ("authority", nscount),
        ("additional", arcount)
    )
    
    # Parse every section to advance safely, but only retain Answer-section IN records
    for section, count in sections:
        for _ in range(count):
            owner, cursor = _read_name(message, cursor)
            if cursor + 10 > len(message):
                raise DNSQueryError("truncated resource record header")
            rrtype, rrclass, ttl, rdlength = struct.unpack_from(
                "!HHIH",
                message,
                cursor
            )
            cursor += 10
            value = _parse_rdata(message, rrtype, cursor, rdlength)
            cursor += rdlength
            
            if section == "answer" and rrclass == 1:
                records.append({
                    "name": owner,
                    "type": TYPE_NAME.get(rrtype, f"TYPE{rrtype}"),
                    "value": value,
                    "ttl": ttl # keep TTL as evidence
                })
    return {
        "name": canonical_name(qname),
        "type": qtype,
        "rcode": RCODE.get(flags & 0xF, f"RCODE{flags & 0xF}"),
        "answers": records,
        "flags": {
            "aa": bool(flags & 0x0400),
            "tc": bool(flags & 0x0200),
            "ra": bool(flags & 0x0080),
            "ad": bool(flags & 0x0020)
        }
    }

def _recv_exact(sock: socket.socket, size: int) -> bytes:
    chunks = bytearray()
    
    while len(chunks) < size:
        chunk = sock.recv(size - len(chunks))
        if not chunk:
            raise DNSQueryError("DNS TCP connection closed early")
        chunks.extend(chunk)
    
    return bytes(chunks)

def query(
    name: str,
    qtype: str,
    resolver: str,
    timeout: float = 2.0
) -> dict[str, Any]:
    """Query one resolver and return a normalized observation."""
    qtype = qtype.upper()
    
    if qtype not in QTYPE:
        raise ValueError(f"unsupported record type: {qtype}")
    
    endpoint = Endpoint.parse(resolver)
    txid = secrets.randbits(16)
    
    # RD requests recursion from the selected resolver
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    question = _encode_name(name) + struct.pack("!HH", QTYPE[qtype], 1)
    packet = header + question
    family = socket.AF_INET6 if ":" in endpoint.host else socket.AF_INET
    
    if family == socket.AF_INET6:
        address: tuple[Any, ...] = (endpoint.host, endpoint.port, 0, 0)
    else:
        address = (endpoint.host, endpoint.port)
    
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(packet, address)
            response, source = sock.recvfrom(65535)
            
            if source[0] != endpoint.host:
                raise DNSQueryError("response came from an unexpected address")
        
        parsed = _parse_response(response, txid, name, qtype)
        
        # A truncated UDP response must be retried over TCP
        if parsed["flags"]["tc"]:
            with socket.socket(family, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout)
                sock.connect(address)
                sock.sendall(struct.pack("!H", len(packet)) + packet)
                length = struct.unpack("!H", _recv_exact(sock, 2))[0]
                response = _recv_exact(sock, length)
                parsed = _parse_response(response, txid, name, qtype)
    except (OSError, struct.error) as exc:
        raise DNSQueryError(f"query to {endpoint} failed: {exc}") from exc
    
    parsed["resolver"] = str(endpoint)
    
    return parsed

def system_resolvers(path: str = "/etc/resolv.conf") -> list[str]:
    result: list[str] = []
    
    try:
        with open(path, encoding="utf-8") as handle:
            for line in handle:
                fields = line.split()
                if len(fields) >= 2 and fields[0] == "nameserver":
                    try:
                        result.append(str(Endpoint.parse(fields[1])))
                    except ValueError:
                        continue
    except OSError:
        pass
    return result
