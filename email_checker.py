import argparse
import ipaddress
import json
import re
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlparse


URL_PATTERN = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
SHORTENER_DOMAINS = {
    "bit.ly",
    "buff.ly",
    "is.gd",
    "ow.ly",
    "t.co",
    "tinyurl.com",
}


class LinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.href = ""
        self.text: list[str] = []
        self.links: list[tuple[str, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "a":
            return
        self.href = (dict(attrs).get("href") or "").strip()
        self.text = []

    def handle_data(self, data: str) -> None:
        if self.href:
            self.text.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "a" and self.href:
            if self.href.lower().startswith(("http://", "https://")):
                self.links.append((self.href, "".join(self.text).strip()))
            self.href = ""
            self.text = []


def _address(header, label: str) -> dict:
    if header.defects or len(header.addresses) != 1:
        raise ValueError(f"{label} must contain one valid address")
    address = header.addresses[0]
    if not address.username or not address.domain:
        raise ValueError(f"{label} must contain a complete email address")
    return {
        "display_name": address.display_name,
        "email_address": address.addr_spec,
        "domain": address.domain.lower(),
    }


def check_sender(message: EmailMessage) -> dict:
    from_headers = message.get_all("From", [])
    if len(from_headers) != 1:
        raise ValueError("Expected exactly one From header")

    sender = _address(from_headers[0], "From")
    reply_headers = message.get_all("Reply-To", [])
    result = {
        "sender": sender,
        "reply_to_domain": None,
        "findings": [],
        "risk_points": 0,
    }
    if not reply_headers:
        return result
    if len(reply_headers) != 1:
        raise ValueError("Expected at most one Reply-To header")

    reply_to = _address(reply_headers[0], "Reply-To")
    result["reply_to_domain"] = reply_to["domain"]
    if reply_to["domain"] != sender["domain"]:
        result["findings"].append(
            {
                "code": "reply_to_domain_mismatch",
                "points": 10,
                "reason": (
                    f"From uses {sender['domain']}, but Reply-To uses "
                    f"{reply_to['domain']}."
                ),
            }
        )
    result["risk_points"] = sum(item["points"] for item in result["findings"])
    return result


def extract_links(message: EmailMessage) -> list[tuple[str, str]]:
    links: list[tuple[str, str]] = []
    for part in message.walk():
        if part.get_content_disposition() == "attachment":
            continue
        content_type = part.get_content_type()
        if content_type not in {"text/plain", "text/html"}:
            continue
        try:
            content = part.get_content()
        except (LookupError, UnicodeError):
            content = (part.get_payload(decode=True) or b"").decode("utf-8", "replace")
        if content_type == "text/html":
            parser = LinkParser()
            parser.feed(content)
            links.extend(parser.links)
        else:
            links.extend((match.group(0).rstrip(".,);]"), "") for match in URL_PATTERN.finditer(content))
    return list(dict.fromkeys(links))


def _host(url: str) -> str:
    return (urlparse(url).hostname or "").lower().strip(".")


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def check_link(href: str, display_text: str = "") -> dict:
    host = _host(href)
    displayed_match = URL_PATTERN.search(display_text)
    displayed_host = _host(displayed_match.group(0)) if displayed_match else ""
    findings = []

    if _is_ip(host):
        findings.append({"code": "ip_address", "points": 40, "reason": "IP address used"})
    if host in SHORTENER_DOMAINS or any(host.endswith(f".{domain}") for domain in SHORTENER_DOMAINS):
        findings.append({"code": "shortened_url", "points": 25, "reason": "Shortened URL"})
    if href.lower().startswith("http://"):
        findings.append({"code": "plain_http", "points": 20, "reason": "Uses HTTP"})
    if displayed_host and displayed_host != host:
        findings.append(
            {"code": "display_mismatch", "points": 40, "reason": "Displayed URL mismatch"}
        )

    score = min(sum(item["points"] for item in findings), 100)
    rating = "HIGH" if score >= 70 else "MEDIUM" if score >= 30 else "LOW"
    return {
        "url": href,
        "display_text": display_text,
        "risk": rating,
        "risk_points": score,
        "findings": findings,
    }


def analyze_email(raw_email: bytes) -> dict:
    message = BytesParser(policy=policy.default).parsebytes(raw_email)
    sender = check_sender(message)
    links = [check_link(href, text) for href, text in extract_links(message)]
    highest_link_score = max((link["risk_points"] for link in links), default=0)
    score = min(sender["risk_points"] + highest_link_score, 100)
    rating = "HIGH" if score >= 70 else "MEDIUM" if score >= 30 else "LOW"
    return {
        "risk": rating,
        "risk_points": score,
        "sender_check": sender,
        "link_checks": links,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Check an .eml file's sender and links.")
    parser.add_argument("email", type=Path, help="Path to the .eml file")
    args = parser.parse_args()
    try:
        print(json.dumps(analyze_email(args.email.read_bytes()), indent=2))
    except (OSError, ValueError) as error:
        parser.exit(1, f"Could not analyze email: {error}\n")


if __name__ == "__main__":
    main()
