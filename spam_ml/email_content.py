from email import policy
from email.parser import BytesParser


def extract_message_text(raw_message):
    """Extract readable text from plain-text, HTML, and multipart email messages."""
    message = BytesParser(policy=policy.default).parsebytes(raw_message)
    parts = message.walk() if message.is_multipart() else [message]
    extracted = []
    for part in parts:
        if part.get_content_maintype() != "text":
            continue
        try:
            content = part.get_content()
        except (LookupError, UnicodeError):
            payload = part.get_payload(decode=True)
            if not payload:
                continue
            charset = part.get_content_charset() or "utf-8"
            try:
                content = payload.decode(charset, errors="replace")
            except LookupError:
                content = payload.decode("utf-8", errors="replace")
        if content.strip():
            extracted.append(content)
    return "\n".join(extracted)
