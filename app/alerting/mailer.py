"""Build and send emails over SMTP (Mailpit in development).

`Mailer` is just "something that sends an EmailMessage", so tests pass a fake that
records messages instead of touching the network.
"""

import smtplib
import ssl
from collections.abc import Callable
from email.message import EmailMessage
from email.utils import formatdate

from app.config import Settings

Mailer = Callable[[EmailMessage], None]
MESSAGE_ID_DOMAIN = "threatlens.local"


class MailError(Exception):
    """An email could not be sent. The message is safe to store and display."""


def build_message(
    *, sender: str, recipient: str, subject: str, text: str, html: str, alert_id: int
) -> EmailMessage:
    """A multipart email (plain text first, HTML alternative).

    EmailMessage refuses header values containing line breaks, which blocks header
    injection even if a bad value ever got past validation.
    """
    message = EmailMessage()
    message["From"] = sender
    message["To"] = recipient
    message["Subject"] = subject
    message["Date"] = formatdate(localtime=False, usegmt=True)
    # The same alert keeps the same Message-ID across retries, so a mail server or
    # client can recognise a duplicate if one ever gets through.
    message["Message-ID"] = f"<threatlens-alert-{alert_id}@{MESSAGE_ID_DOMAIN}>"
    message["Auto-Submitted"] = "auto-generated"  # RFC 3834: please don't auto-reply
    message.set_content(text)
    message.add_alternative(html, subtype="html")
    return message


class SmtpMailer:
    """Sends through the SMTP server in settings, with a timeout and optional STARTTLS."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    def __call__(self, message: EmailMessage) -> None:
        s = self.settings
        try:
            with smtplib.SMTP(s.smtp_host, s.smtp_port, timeout=s.smtp_timeout_seconds) as smtp:
                if s.smtp_starttls:
                    smtp.starttls(context=ssl.create_default_context())
                if s.smtp_username and s.smtp_password:
                    smtp.login(s.smtp_username, s.smtp_password.get_secret_value())
                smtp.send_message(message)
        except (OSError, smtplib.SMTPException) as exc:
            # Only the exception type: SMTP replies can echo addresses or credentials.
            raise MailError(f"SMTP delivery failed ({exc.__class__.__name__})") from exc
