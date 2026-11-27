"""In-memory Email Parser for raw RFC-2822 EML and Gmail API message payloads."""

from __future__ import annotations

import base64
import email
from email import policy
from email.utils import parseaddr
from typing import Any, Dict, List

from .models import AttachmentMeta, EmailInput


def _decode_b64url(data: str) -> str:
    if not data:
        return ""
    padded = data + "=" * ((4 - len(data) % 4) % 4)
    try:
        return base64.urlsafe_b64decode(padded.encode("utf-8")).decode("utf-8", errors="replace")
    except Exception:
        return ""


def parse_raw_eml(raw_eml: str, message_id: str = "manual-eml", source: str = "manual_paste") -> EmailInput:
    """Parse raw RFC-2822 email text strictly in RAM."""
    msg = email.message_from_string(raw_eml, policy=policy.default)
    headers: Dict[str, str] = {}
    for key, val in msg.items():
        lk = key.lower()
        if lk in headers:
            headers[lk] = f"{headers[lk]}\n{str(val)}"
        else:
            headers[lk] = str(val)

    display_name, sender_addr = parseaddr(headers.get("from", ""))
    _, reply_to_addr = parseaddr(headers.get("reply-to", ""))

    body_text_parts: List[str] = []
    body_html_parts: List[str] = []
    attachments: List[AttachmentMeta] = []

    if msg.is_multipart():
        for part in msg.walk():
            content_type = part.get_content_type()
            disposition = (part.get_content_disposition() or "").lower()
            filename = part.get_filename()
            if filename or disposition == "attachment":
                payload_bytes = part.get_payload(decode=True) or b""
                attachments.append(
                    AttachmentMeta(
                        filename=filename or "unnamed_attachment",
                        mime_type=content_type,
                        size_bytes=len(payload_bytes),
                    )
                )
            elif content_type == "text/plain":
                try:
                    body_text_parts.append(part.get_content())
                except Exception:
                    raw = part.get_payload(decode=True) or b""
                    body_text_parts.append(raw.decode("utf-8", errors="replace"))
            elif content_type == "text/html":
                try:
                    body_html_parts.append(part.get_content())
                except Exception:
                    raw = part.get_payload(decode=True) or b""
                    body_html_parts.append(raw.decode("utf-8", errors="replace"))
    else:
        ctype = msg.get_content_type()
        raw_content = ""
        try:
            raw_content = msg.get_content()
        except Exception:
            raw_bytes = msg.get_payload(decode=True) or b""
            raw_content = raw_bytes.decode("utf-8", errors="replace")
        if ctype == "text/html":
            body_html_parts.append(raw_content)
        else:
            body_text_parts.append(raw_content)

    return EmailInput(
        message_id=message_id,
        sender=sender_addr or headers.get("from", "unknown@unknown"),
        sender_display_name=display_name,
        recipient=headers.get("to", ""),
        reply_to=reply_to_addr or headers.get("reply-to", ""),
        subject=headers.get("subject", "(No Subject)"),
        received_at=headers.get("date", ""),
        body_text="\n".join(body_text_parts).strip(),
        body_html="\n".join(body_html_parts).strip(),
        headers=headers,
        attachments=attachments,
        labels=["MANUAL"],
        source=source,
    )


def parse_gmail_api_message(payload_json: Dict[str, Any], source: str = "live_gmail") -> EmailInput:
    """Parse a Gmail API users.messages.get(format='full') JSON response in RAM."""
    message_id = str(payload_json.get("id", "unknown"))
    labels = list(payload_json.get("labelIds", []))
    payload = payload_json.get("payload") or {}
    raw_headers = payload.get("headers") or []

    headers: Dict[str, str] = {}
    for h in raw_headers:
        name = str(h.get("name", "")).lower()
        val = str(h.get("value", ""))
        if not name:
            continue
        if name in headers:
            headers[name] = f"{headers[name]}\n{val}"
        else:
            headers[name] = val

    display_name, sender_addr = parseaddr(headers.get("from", ""))
    _, reply_to_addr = parseaddr(headers.get("reply-to", ""))

    body_text_parts: List[str] = []
    body_html_parts: List[str] = []
    attachments: List[AttachmentMeta] = []

    def walk_parts(part: Dict[str, Any]) -> None:
        mime_type = str(part.get("mimeType", "text/plain")).lower()
        filename = str(part.get("filename", "") or "")
        body = part.get("body") or {}
        size = int(body.get("size", 0) or 0)
        data = body.get("data")

        if filename:
            attachments.append(AttachmentMeta(filename=filename, mime_type=mime_type, size_bytes=size))
        elif mime_type == "text/plain" and data:
            body_text_parts.append(_decode_b64url(data))
        elif mime_type == "text/html" and data:
            body_html_parts.append(_decode_b64url(data))

        for child in part.get("parts") or []:
            walk_parts(child)

    walk_parts(payload)

    if not body_text_parts and not body_html_parts and payload_json.get("snippet"):
        body_text_parts.append(str(payload_json.get("snippet", "")))

    return EmailInput(
        message_id=message_id,
        sender=sender_addr or headers.get("from", "unknown@unknown"),
        sender_display_name=display_name,
        recipient=headers.get("to", ""),
        reply_to=reply_to_addr or headers.get("reply-to", ""),
        subject=headers.get("subject", "(No Subject)"),
        received_at=headers.get("date", ""),
        body_text="\n".join(body_text_parts).strip(),
        body_html="\n".join(body_html_parts).strip(),
        headers=headers,
        attachments=attachments,
        labels=labels,
        source=source,
    )


def email_input_from_dict(data: Dict[str, Any]) -> EmailInput:
    """Convert a JSON dictionary into EmailInput safely."""
    if data.get("raw_eml"):
        return parse_raw_eml(
            str(data["raw_eml"]),
            message_id=str(data.get("message_id", "manual-eml")),
            source=str(data.get("source", "manual_paste")),
        )
    if data.get("gmail_payload"):
        return parse_gmail_api_message(
            data["gmail_payload"],
            source=str(data.get("source", "live_gmail")),
        )

    attachments = [
        AttachmentMeta(
            filename=str(a.get("filename", "unnamed")),
            mime_type=str(a.get("mime_type", "application/octet-stream")),
            size_bytes=int(a.get("size_bytes", 0) or 0),
        )
        for a in (data.get("attachments") or [])
    ]

    headers = {str(k).lower(): str(v) for k, v in (data.get("headers") or {}).items()}
    sender_raw = str(data.get("sender", ""))
    parsed_name, parsed_addr = parseaddr(sender_raw)
    display_name = str(data.get("sender_display_name") or parsed_name or "")
    sender_addr = parsed_addr or sender_raw

    return EmailInput(
        message_id=str(data.get("message_id", "msg-ram")),
        sender=sender_addr,
        sender_display_name=display_name,
        recipient=str(data.get("recipient", headers.get("to", ""))),
        reply_to=str(data.get("reply_to", headers.get("reply-to", ""))),
        subject=str(data.get("subject", headers.get("subject", "(No Subject)"))),
        received_at=str(data.get("received_at", headers.get("date", ""))),
        body_text=str(data.get("body_text", "")),
        body_html=str(data.get("body_html", "")),
        headers=headers,
        attachments=attachments,
        labels=[str(x) for x in (data.get("labels") or ["INBOX"])],
        source=str(data.get("source", "live_gmail")),
        qr_payloads=[str(x) for x in (data.get("qr_payloads") or [])],
    )
