import argparse
import ipaddress
import json
import re
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import parse_qsl, urlparse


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

    # save the sender info and any warnings we find
    result = {
        "sender": sender,
        "reply_to_domain": None,
        "return_path_domain": None,
        "authentication_results": [],
        "findings": [],
        "received_headers": [],
        "risk_points": 0,
    }

    # check for an email address in senders display name
    display_addresses = re.findall(
        r"[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}",
        sender["display_name"],
        flags=re.IGNORECASE,
    )

    for displayed_address in display_addresses:
        displayed_domain = displayed_address.rsplit("@", 1)[1].lower()

        if displayed_domain != sender["domain"]:
            result["findings"].append(
                {
                    "code": "display_name_domain_mismatch",
                    "points": 20,
                    "reason": (
                        "The sender's display name contains an email address "
                        f"from {displayed_domain}, but the actual sender "
                        f"address uses {sender['domain']}."
                    ),
                }
            )
            break

    # collect the mail-routing headers that came with the message
    received_headers = message.get_all("Received", [])
    result["received_headers"] = [
        str(header) for header in received_headers
    ]

    # a message with a long chain should be reviewed
    if len(received_headers) > 15:
        result["findings"].append(
            {
                "code": "many_received_headers",
                "points": 5,
                "reason": (
                    f"The message contains {len(received_headers)} Received "
                    "headers. Review the routing chain if needed."
                ),
            }
        )

    # check if the "reply-to" domain is different from "from"
    reply_headers = message.get_all("Reply-To", [])
    if len(reply_headers) > 1:
        raise ValueError("Expected at most one Reply-To header")

    if reply_headers:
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

    # check if the "return-path" domain is different from "from"
    return_path_headers = message.get_all("Return-Path", [])
    if len(return_path_headers) > 1:
        raise ValueError("Expected at most one Return-Path header")

    if return_path_headers:
        return_path_text = str(return_path_headers[0]).strip()

        # empty return-path is allowed
        if return_path_text != "<>":
            _, return_path_address = parseaddr(return_path_text)

            if "@" not in return_path_address:
                raise ValueError("Invalid Return-Path address")

            return_path_domain = return_path_address.split("@", 1)[1].lower()

            if not return_path_domain:
                raise ValueError("Return-Path must contain a domain")

            result["return_path_domain"] = return_path_domain

            if return_path_domain != sender["domain"]:
                result["findings"].append(
                    {
                        "code": "return_path_domain_mismatch",
                        "points": 5,
                        "reason": (
                            f"From uses {sender['domain']}, but Return-Path uses "
                            f"{return_path_domain}. This can also happen "
                            "with legitimate mailing services."
                        ),
                    }
                )

        # Read reported SPF, DKIM, and DMARC results.
    auth_headers = message.get_all("Authentication-Results", [])

    for header in auth_headers:
        header_text = str(header)

        auth_result = {
            "header": header_text,
            "spf": [],
            "dkim": [],
            "dmarc": [],
        }

        # Look for results such as "spf=pass" or "dmarc=fail".
        for method, value in re.findall(
            r"\b(spf|dkim|dmarc)\s*=\s*([a-zA-Z]+)",
            header_text,
            flags=re.IGNORECASE,
        ):
            auth_result[method.lower()].append(value.lower())

        result["authentication_results"].append(auth_result)

    result["risk_points"] = sum(
        finding["points"] for finding in result["findings"]
    )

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

    # check for an @ in urls
    parsed_url = urlparse(href)

    # check for a url in common redirect parameters
    redirect_parameters = {
        "redirect",
        "redirect_uri",
        "return",
        "returnurl",
        "next",
        "url",
    }

    for name, value in parse_qsl(parsed_url.query, keep_blank_values=True):
        if name.lower() not in redirect_parameters:
            continue

        destination = urlparse(value)

        if (
            destination.scheme.lower() in {"http", "https"}
            and destination.hostname
            and destination.hostname.lower() != host
        ):
            findings.append(
                {
                    "code": "external_redirect_parameter",
                    "points": 20,
                    "reason": (
                        "A URL parameter points to a different domain: "
                        f"{destination.hostname.lower()}."
                    ),
                }
            )
            break

    if parsed_url.username is not None or parsed_url.password is not None:
        findings.append(
            {
                "code": "url_userinfo",
                "points": 40,
                "reason": (
                    "URL contains user information before an @ symbol. "
                    "This may be disguising the actual destination."
                ),
            }
        )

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

def classify_email(message: EmailMessage, sender: dict, links: list) -> dict:
    # Collect the warning codes found by the existing checks.
    finding_codes = {
        finding["code"]
        for finding in sender["findings"]
    }

    for link in links:
        for finding in link["findings"]:
            finding_codes.add(finding["code"])

    # These link indicators can suggest an attempt to disguise a destination.
    phishing_codes = {"url_userinfo", "display_mismatch"}

def classify_email(message: EmailMessage, score: int) -> dict:
    # classify high and medium risk messages using local score
    if score >= 70:
        return {
            "category": "Phishing",
            "reason": f"The local risk score is {score}/100, which is high.",
        }

    if score >= 30:
        return {
            "category": "Needs review",
            "reason": f"The local risk score is {score}/100, which is medium.",
        }

    # low risk messages continue to the existing spam check

    # Combine the subject and readable message text for simple phrase checks.
    text_parts = [str(message.get("Subject", ""))]

    for part in message.walk():
        if part.get_content_disposition() == "attachment":
            continue

        if part.get_content_type() != "text/plain":
            continue

        try:
            text_parts.append(part.get_content())
        except (LookupError, UnicodeError):
            text_parts.append(
                (part.get_payload(decode=True) or b"").decode("utf-8", "replace")
            )

    message_text = " ".join(text_parts).lower()

    # Look for a small set of common promotional phrases.
    spam_phrases = [
        "limited time offer",
        "buy now",
        "exclusive deal",
        "act now and save",
        "unsubscribe",
    ]

    matched_phrases = [
        phrase for phrase in spam_phrases
        if phrase in message_text
    ]

    if len(matched_phrases) >= 2:
        return {
            "category": "Spam",
            "reason": (
                "The message contains multiple promotional phrases: "
                + ", ".join(matched_phrases)
            ),
        }

    return {
        "category": "Regular Mail",
        "reason": "The current category rules found no phishing or spam indicators.",
    }

def analyze_email(raw_email: bytes) -> dict:
    message = BytesParser(policy=policy.default).parsebytes(raw_email)
    try:
        sender = check_sender(message)
    except ValueError as error:
        # continue analyzing the email even if the sender headers are messed up
        sender = {
            "sender": {
                "display_name": "",
                "email_address": "Unavailable",
                "domain": "",
            },
            "reply_to_domain": None,
            "return_path_domain": None,
            "authentication_results": [],
            "findings": [
                {
                    "code": "sender_header_error",
                    "points": 30,
                    "reason": f"Sender headers could not be checked: {error}",
                }
            ],
            "risk_points": 30,
            "header_error": True,
        }
    links = [check_link(href, text) for href, text in extract_links(message)]

    highest_link_score = max((link["risk_points"] for link in links), default=0)
    score = min(sender["risk_points"] + highest_link_score, 100)
    rating = "HIGH" if score >= 70 else "MEDIUM" if score >= 30 else "LOW"

    # choose the local category after calculating score
    classification = classify_email(message, score)
    
    return {
        "risk": rating,
        "risk_points": score,
        "classification": classification,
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
