from __future__ import annotations

import ipaddress
import secrets
import socket
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import TYPE_CHECKING
from urllib.parse import urljoin, urlparse

import dns.resolver
import httpx

if TYPE_CHECKING:
    from app.models.target import Target

_HTTP_SCHEMES = frozenset({"http", "https"})
_FETCH_TIMEOUT = 10.0
_DNS_TIMEOUT = 10.0
_MAX_REDIRECTS = 5
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_VERIFICATION_FAILURE = (
    "Verification failed. We could not find the token via File, DNS, or Meta Tag."
)


class SSRFBlocked(Exception):
    """Raised when a URL fails the SSRF guard."""


@dataclass(frozen=True)
class VerificationResult:
    ok: bool
    reason: str | None = None


class _VerificationMetaParser(HTMLParser):
    def __init__(self, token: str) -> None:
        super().__init__()
        self.token = token
        self.in_head = False
        self.found = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.casefold()
        if tag == "head":
            self.in_head = True
        elif tag == "meta" and self.in_head:
            attributes = {name.casefold(): value for name, value in attrs}
            name = attributes.get("name") or ""
            if (
                name.casefold() == "vulnscope-site-verification"
                and attributes.get("content") == self.token
            ):
                self.found = True

    def handle_endtag(self, tag: str) -> None:
        if tag.casefold() == "head":
            self.in_head = False


def generate_token() -> str:
    return secrets.token_urlsafe(32)


def extract_host(url: str) -> str:
    parsed = urlparse(url)
    if parsed.hostname:
        return parsed.hostname
    fallback = urlparse("//" + url)
    return fallback.hostname or url


def _is_disallowed_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip.is_loopback
        or ip.is_private
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
        or not ip.is_global
    )


def _reject_if_disallowed(ip_str: str) -> None:
    ip = ipaddress.ip_address(ip_str)
    if _is_disallowed_ip(ip):
        raise SSRFBlocked(f"resolves to non-public address {ip_str}")


def _resolve_host(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, None)
    return [info[4][0] for info in infos]


def assert_public_url(url: str) -> None:
    """Reject non-http(s) schemes and hosts that resolve to non-public addresses.

    This must be called before every outbound fetch to enforce the SSRF guard.
    """
    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    if scheme not in _HTTP_SCHEMES:
        raise SSRFBlocked(f"scheme not allowed: {scheme or '(none)'}")

    host = parsed.hostname
    if not host:
        raise SSRFBlocked("missing host")

    try:
        literal_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = (
            ipaddress.ip_address(host)
        )
    except ValueError:
        literal_ip = None

    if literal_ip is not None:
        _reject_if_disallowed(str(literal_ip))
        return

    try:
        resolved_ips = _resolve_host(host)
    except socket.gaierror as exc:
        raise SSRFBlocked(f"host could not be resolved: {host}") from exc

    if not resolved_ips:
        raise SSRFBlocked(f"host did not resolve: {host}")

    for ip_str in resolved_ips:
        _reject_if_disallowed(ip_str)


def build_file_urls(target: Target) -> list[str]:
    host = extract_host(target.url)
    token = target.verification_token
    return [f"https://{host}/{token}.txt", f"http://{host}/{token}.txt"]


def _resolve_dns_txt(record_name: str) -> list[str]:
    """Resolve DNS TXT records for a given name."""
    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = _DNS_TIMEOUT
        resolver.lifetime = _DNS_TIMEOUT
        answers = resolver.resolve(record_name, "TXT")
        return [str(rdata) for rdata in answers]
    except (
        dns.resolver.NXDOMAIN,
        dns.resolver.NoAnswer,
        dns.resolver.Timeout,
        dns.exception.DNSException,
    ):
        return []


def build_verification_instructions(target: Target) -> tuple[str, str]:
    """Return (verification_url, human_instructions) for a target."""
    host = extract_host(target.url)
    token = target.verification_token
    if target.verification_method == "dns":
        verification_url = f"_vulnscope.{host}"
        instructions = (
            f"Create a DNS TXT record named '_vulnscope.{host}' with the exact value: {token}. "
            "Then trigger verification."
        )
        return verification_url, instructions

    verification_url = f"https://{host}/{token}.txt"
    instructions = (
        f"Publish a text file at '{verification_url}' (served over HTTPS, HTTP is also tried) "
        f"whose entire body is exactly: {token}. Then trigger verification."
    )
    return verification_url, instructions


def _fetch(url: str) -> httpx.Response:
    current_url = url
    with httpx.Client(timeout=_FETCH_TIMEOUT, follow_redirects=False) as client:
        for redirect_count in range(_MAX_REDIRECTS + 1):
            assert_public_url(current_url)
            response = client.get(current_url)
            location = response.headers.get("location")
            if response.status_code not in _REDIRECT_STATUSES or not location:
                return response

            if redirect_count == _MAX_REDIRECTS:
                response.close()
                raise httpx.TooManyRedirects("Maximum redirect count exceeded.")

            next_url = urljoin(current_url, location)
            response.close()
            current_url = next_url

    raise httpx.TooManyRedirects("Maximum redirect count exceeded.")


def _verify_dns(target: Target) -> VerificationResult:
    """Verify ownership via DNS TXT record."""
    host = extract_host(target.url)
    token = target.verification_token
    record_name = f"_vulnscope.{host}"

    try:
        assert_public_url(f"https://{host}/")
    except SSRFBlocked as exc:
        return VerificationResult(ok=False, reason=f"ssrf_blocked: {exc}")

    txt_records = _resolve_dns_txt(record_name)
    if not txt_records:
        return VerificationResult(ok=False, reason=f"no TXT records found for {record_name}")

    # TXT records come back with quotes, strip them
    for record in txt_records:
        cleaned = record.strip('"')
        if cleaned == token:
            return VerificationResult(ok=True)

    return VerificationResult(ok=False, reason="token mismatch in DNS TXT record")


def _verify_file(target: Target) -> VerificationResult:
    reason = "verification failed"
    for url in build_file_urls(target):
        try:
            assert_public_url(url)
            response = _fetch(url)
        except SSRFBlocked as exc:
            return VerificationResult(ok=False, reason=f"ssrf_blocked: {exc}")
        except httpx.HTTPError as exc:
            reason = f"request failed: {exc}"
            continue

        if response.status_code != 200:
            reason = f"unexpected status {response.status_code} from {url}"
            continue

        if response.text != target.verification_token:
            reason = "token mismatch"
            continue

        return VerificationResult(ok=True)

    return VerificationResult(ok=False, reason=reason)


def _verify_meta_tag(target: Target) -> VerificationResult:
    host = extract_host(target.url)
    url = f"https://{host}/"

    try:
        assert_public_url(url)
        response = _fetch(url)
    except SSRFBlocked as exc:
        return VerificationResult(ok=False, reason=f"ssrf_blocked: {exc}")
    except httpx.HTTPError as exc:
        return VerificationResult(ok=False, reason=f"request failed: {exc}")

    if response.status_code != 200:
        return VerificationResult(
            ok=False,
            reason=f"unexpected status {response.status_code} from {url}",
        )

    parser = _VerificationMetaParser(target.verification_token)
    parser.feed(response.text)
    if parser.found:
        return VerificationResult(ok=True)

    return VerificationResult(ok=False, reason="verification meta tag not found")


def verify_ownership(target: Target) -> VerificationResult:
    for verify_method in (_verify_file, _verify_dns, _verify_meta_tag):
        result = verify_method(target)
        if result.ok:
            return result

    return VerificationResult(ok=False, reason=_VERIFICATION_FAILURE)
