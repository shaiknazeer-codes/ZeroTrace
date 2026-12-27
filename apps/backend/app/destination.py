import ipaddress
import re

import dns.exception
import dns.resolver
from fastapi import HTTPException


def hostname(raw):
    host = raw.lower()
    labels = host.split(".")
    if (not raw.isascii() or len(host) > 242 or len(labels) < 2
            or not re.fullmatch("[a-z]{2,63}", labels[-1])
            or labels[-1] in {"localhost", "local", "internal", "invalid", "test",
                              "example", "onion", "arpa", "home", "lan"}
            or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", s)
                   for s in labels)):
        raise HTTPException(422, "Use a public hostname only")
    return host


def lookup(name, kind):
    try:
        answer = dns.resolver.resolve(name + ".", kind, search=False, lifetime=3)
        if kind == "TXT":
            if answer.canonical_name != answer.qname:
                return []
            return [b"".join(rr.strings) for rr in answer]
        return [rr.address for rr in answer]
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return []
    except dns.exception.DNSException:
        raise HTTPException(503, "DNS unavailable") from None


def verify_dns(host, challenge):
    hostname(host)
    if challenge.encode() not in lookup("_zerotrace." + host, "TXT"):
        raise HTTPException(409, "TXT record missing or incorrect")
    return public_addresses(host)


def public_addresses(host):
    hostname(host)
    ipv4 = lookup(host, "A")
    addresses = list(ipv4)
    # DNS64 may mirror A records in the RFC 6052 well-known prefix.
    # Never connect to a translation address. Validate its native twin below.
    nat64 = ipaddress.IPv6Network("64:ff9b::/96")
    for value in lookup(host, "AAAA"):
        ip = ipaddress.IPv6Address(value)
        if ip in nat64:
            native = str(ipaddress.IPv4Address(ip.packed[-4:]))
            if native not in ipv4:
                raise HTTPException(422, "Unmatched translated destination")
            continue
        addresses.append(value)
    if not addresses:
        raise HTTPException(422, "No public destination")
    for value in addresses:
        ip = ipaddress.ip_address(value)
        if (not ip.is_global or ip.is_multicast or ip.is_reserved
                or ip == ipaddress.ip_address("168.63.129.16")
                or (ip.version == 6 and (ip.ipv4_mapped or ip.sixtofour or ip.teredo
                    or ip not in ipaddress.ip_network("2000::/3")))):
            raise HTTPException(422, "Non-public destination")
    return tuple(addresses)
