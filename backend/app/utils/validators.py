import ipaddress
import re
from urllib.parse import ParseResult, urlparse

DOMAIN_REGEX = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.[A-Za-z]{2,63}$"
)
GITHUB_REPO_REGEX = re.compile(r"^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(\.git)?/?$")


def _validate_public_parsed_url(raw_input: str, allowed_schemes: set[str], default_scheme: str = "https") -> tuple[str, ParseResult]:
    """Parse URL and validate public hostname constraints (no raw IPs, localhost, or internal suffixes)."""
    raw = raw_input.strip()
    if not raw:
        raise ValueError("URL cannot be empty.")

    if "://" not in raw:
        raw = f"{default_scheme}://{raw}"

    parsed = urlparse(raw)
    if parsed.scheme.lower() not in allowed_schemes:
        allowed_str = " and ".join(sorted(allowed_schemes))
        raise ValueError(f"Only {allowed_str} URLs are supported.")

    if parsed.username or parsed.password:
        raise ValueError("Embedded credentials in URLs are prohibited.")

    hostname = (parsed.hostname or "").lower().rstrip(".")
    if not hostname:
        raise ValueError("Invalid domain hostname.")

    # Reject raw IP addresses by default so direct private/metadata IPs cannot bypass DNS checks
    try:
        ipaddress.ip_address(hostname)
        raise ValueError("Direct IP address URLs are disallowed; supply a public domain name.")
    except ValueError as exc:
        if "Direct IP address" in str(exc):
            raise

    if hostname == "localhost" or hostname.endswith(".local") or hostname.endswith(".internal"):
        raise ValueError("Localhost and internal domain suffixes are prohibited.")

    if not DOMAIN_REGEX.match(hostname):
        raise ValueError(f"Invalid domain name format: {hostname}")

    return hostname, parsed


def normalize_domain_or_url(raw_input: str) -> tuple[str, str]:
    """Return (domain_hostname, normalized_https_or_http_url) or raise ValueError."""
    hostname, parsed = _validate_public_parsed_url(raw_input, allowed_schemes={"http", "https"})
    port_part = f":{parsed.port}" if parsed.port else ""
    normalized_url = f"{parsed.scheme.lower()}://{hostname}{port_part}"
    return hostname, normalized_url


def validate_webhook_url(raw_url: str) -> str:
    """Validate an outbound HTTPS webhook URL, preserving path/query while blocking internal hosts."""
    if "://" not in raw_url.strip():
        raise ValueError("Webhook URL must include https:// scheme.")
    hostname, parsed = _validate_public_parsed_url(raw_url, allowed_schemes={"https"})
    port_part = f":{parsed.port}" if parsed.port else ""
    path_part = parsed.path or ""
    query_part = f"?{parsed.query}" if parsed.query else ""
    return f"https://{hostname}{port_part}{path_part}{query_part}"


def mask_webhook_url(raw_url: str) -> str:
    """Mask secret webhook path tokens while keeping the provider host identifiable."""
    parsed = urlparse(raw_url)
    host = parsed.netloc
    path = parsed.path or ""
    if not path or path == "/":
        return f"{parsed.scheme}://{host}"
    segments = [seg for seg in path.split("/") if seg]
    if len(segments) <= 1:
        seg = segments[0]
        masked_seg = f"{seg[:2]}***{seg[-2:]}" if len(seg) > 6 else "***"
        return f"{parsed.scheme}://{host}/{masked_seg}"
    prefix = segments[0]
    tail = segments[-1]
    masked_tail = f"***{tail[-4:]}" if len(tail) > 6 else "***"
    return f"{parsed.scheme}://{host}/{prefix}/.../{masked_tail}"


def validate_github_url(url: str) -> str:
    cleaned = url.strip()
    if not GITHUB_REPO_REGEX.match(cleaned):
        raise ValueError("Only public https://github.com/<owner>/<repo> URLs are permitted.")
    return cleaned.rstrip("/")
