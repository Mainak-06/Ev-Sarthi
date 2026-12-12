"""
EV Sarathi India — Premium Gmail SMTP Mailer
Uses SMTP_EMAIL and SMTP_APP_PASSWORD from .env to send:
  (a) Instant "New Pilot Inquiry" alert to evsarathi9046@gmail.com
  (b) Branded EV Sarathi confirmation auto-reply to the submitting user
  (c) Premium 6-digit Email Verification OTP emails with embedded EV Sarathi logo (CID)
Supports Port 465 (SSL) with automatic Port 587 (STARTTLS) fallback.
"""
from __future__ import annotations

import html
import os
import smtplib
from email.message import EmailMessage
from typing import Dict, Optional, Tuple

OFFICIAL_EMAIL = "evsarathi9046@gmail.com"
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOGO_PATH = os.path.join(BASE_DIR, "assets", "ev_sarathi_logo.png")


def _load_logo_bytes() -> Optional[bytes]:
    if os.path.exists(LOGO_PATH):
        try:
            with open(LOGO_PATH, "rb") as f:
                return f.read()
        except Exception:
            return None
    return None


def _send_gmail(
    to_email: str,
    subject: str,
    plain_body: str,
    html_body: str,
    inline_logo: bool = False,
) -> Tuple[bool, str]:
    smtp_email = os.environ.get("SMTP_EMAIL", OFFICIAL_EMAIL).strip()
    smtp_pass = os.environ.get("SMTP_APP_PASSWORD", "").replace(" ", "").strip()
    if not smtp_email or not smtp_pass:
        return False, "SMTP_APP_PASSWORD not set in .env"

    msg = EmailMessage()
    msg["From"] = f"EV Sarathi India <{smtp_email}>"
    msg["To"] = to_email
    msg["Subject"] = subject
    msg.set_content(plain_body)
    msg.add_alternative(html_body, subtype="html")

    if inline_logo:
        logo_bytes = _load_logo_bytes()
        if logo_bytes:
            html_part = msg.get_payload()[1]
            html_part.add_related(
                logo_bytes,
                maintype="image",
                subtype="png",
                cid="<evsarathi_logo>",
                filename="ev_sarathi_logo.png",
            )

    last_err = ""
    try:
        with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=12) as server:
            server.login(smtp_email, smtp_pass)
            server.send_message(msg)
        return True, "sent"
    except smtplib.SMTPAuthenticationError:
        return False, "Gmail auth failed: check 16-char SMTP_APP_PASSWORD in .env"
    except Exception as exc:
        last_err = f"{type(exc).__name__}: {exc}"

    try:
        with smtplib.SMTP("smtp.gmail.com", 587, timeout=12) as server:
            server.ehlo()
            server.starttls()
            server.ehlo()
            server.login(smtp_email, smtp_pass)
            server.send_message(msg)
        return True, "sent"
    except smtplib.SMTPAuthenticationError:
        return False, "Gmail auth failed: check 16-char SMTP_APP_PASSWORD in .env"
    except Exception as exc2:
        return False, f"SMTP error ({last_err or type(exc2).__name__})"


def send_pilot_inquiry_emails(inquiry: Dict[str, str]) -> Dict[str, str]:
    safe_name = html.escape(inquiry["name"])
    safe_org = html.escape(inquiry["organization"])
    safe_role = html.escape(inquiry["role"])
    safe_hubs = html.escape(inquiry.get("planned_hubs") or "Not specified")
    safe_email = html.escape(inquiry["email"])
    safe_city = html.escape(inquiry.get("city") or "-")
    safe_state = html.escape(inquiry.get("state") or "-")
    safe_ts = html.escape(inquiry.get("created_at") or "")

    owner_plain = (
        f"New Pilot Inquiry on EV Sarathi India\n\n"
        f"Name: {inquiry['name']}\n"
        f"Organization / CPO: {inquiry['organization']}\n"
        f"Role: {inquiry['role']}\n"
        f"Planned Hubs: {inquiry.get('planned_hubs') or 'Not specified'}\n"
        f"Email: {inquiry['email']}\n"
        f"Location: {inquiry.get('city') or '-'}, {inquiry.get('state') or '-'}\n"
        f"Submitted At: {inquiry.get('created_at')}\n"
    )
    owner_html = f"""
    <div style="font-family:Segoe UI,Arial,sans-serif;max-width:600px;margin:0 auto;border:1px solid #E2E8F0;border-radius:14px;overflow:hidden;">
      <div style="background:#0F172A;color:#FFFFFF;padding:20px 24px;">
        <div style="font-size:11px;letter-spacing:1.5px;color:#38BDF8;font-weight:700;">EV SARATHI INDIA · OWNER ALERT</div>
        <h2 style="margin:6px 0 0 0;font-size:20px;">New Pilot &amp; Demo Inquiry Received</h2>
      </div>
      <div style="padding:22px 24px;background:#FCFBF8;color:#0F172A;">
        <table style="width:100%;border-collapse:collapse;font-size:14px;">
          <tr><td style="padding:7px 0;color:#64748B;width:160px;"><strong>Name</strong></td><td>{safe_name}</td></tr>
          <tr><td style="padding:7px 0;color:#64748B;"><strong>Organization / CPO</strong></td><td>{safe_org}</td></tr>
          <tr><td style="padding:7px 0;color:#64748B;"><strong>Role</strong></td><td>{safe_role}</td></tr>
          <tr><td style="padding:7px 0;color:#64748B;"><strong>Planned Hubs</strong></td><td>{safe_hubs}</td></tr>
          <tr><td style="padding:7px 0;color:#64748B;"><strong>Email</strong></td><td><a href="mailto:{safe_email}">{safe_email}</a></td></tr>
          <tr><td style="padding:7px 0;color:#64748B;"><strong>City / State</strong></td><td>{safe_city}, {safe_state}</td></tr>
          <tr><td style="padding:7px 0;color:#64748B;"><strong>Timestamp (UTC)</strong></td><td>{safe_ts}</td></tr>
        </table>
      </div>
    </div>
    """
    owner_ok, owner_msg = _send_gmail(
        OFFICIAL_EMAIL,
        f"New Pilot Inquiry: {inquiry['organization']} ({inquiry['name']})",
        owner_plain,
        owner_html,
    )

    user_plain = (
        f"Hello {inquiry['name']},\n\n"
        f"Thank you for reaching out to EV Sarathi India! We have received your pilot inquiry for {inquiry['organization']}.\n\n"
        f"Summary of your request:\n"
        f"- Role: {inquiry['role']}\n"
        f"- Planned Hubs: {inquiry.get('planned_hubs') or 'Pilot discussion'}\n"
        f"- Region: {inquiry.get('city') or '-'}, {inquiry.get('state') or '-'}\n\n"
        f"Our infrastructure intelligence team will prepare a tailored corridor & PM E-DRIVE subsidy walkthrough and reply within 24 hours.\n\n"
        f"Warm regards,\n"
        f"EV Sarathi India Team\n"
        f"{OFFICIAL_EMAIL}\n"
    )
    user_html = f"""
    <div style="font-family:Segoe UI,Arial,sans-serif;max-width:600px;margin:0 auto;border:1px solid #E2E8F0;border-radius:14px;overflow:hidden;">
      <div style="background:linear-gradient(135deg,#0F172A,#1E3A8A);color:#FFFFFF;padding:24px;">
        <div style="font-size:11px;letter-spacing:1.5px;color:#F59E0B;font-weight:700;">EV SARATHI INDIA · GUIDING INDIA'S ELECTRIC JOURNEY</div>
        <h2 style="margin:8px 0 0 0;font-size:21px;">We've received your Pilot Inquiry, {safe_name}!</h2>
      </div>
      <div style="padding:24px;background:#FFFFFF;color:#1E293B;line-height:1.6;font-size:14px;">
        <p style="margin-top:0;">Thank you for connecting with <strong>EV Sarathi India</strong>. Our team has logged your pilot request for <strong>{safe_org}</strong> ({safe_role}).</p>
        <div style="background:#F8FAFC;border:1px solid #E2E8F0;border-radius:10px;padding:14px 16px;margin:16px 0;">
          <div><strong>Planned Hubs:</strong> {safe_hubs}</div>
          <div><strong>Region:</strong> {safe_city}, {safe_state}</div>
          <div><strong>Reference Contact:</strong> {OFFICIAL_EMAIL}</div>
        </div>
        <p>We will share your tailored EV corridor analysis, 36-state charging insights, and PM E-DRIVE 80% subsidy readiness walkthrough within 24 hours.</p>
        <p style="margin-bottom:0;color:#64748B;font-size:12px;">Warm regards,<br><strong>EV Sarathi India Team</strong> · <a href="mailto:{OFFICIAL_EMAIL}">{OFFICIAL_EMAIL}</a></p>
      </div>
    </div>
    """
    user_ok, user_msg = _send_gmail(
        inquiry["email"],
        "EV Sarathi India — Your Pilot Inquiry is Confirmed",
        user_plain,
        user_html,
    )

    return {
        "owner_alert": "sent" if owner_ok else owner_msg,
        "user_autoreply": "sent" if user_ok else user_msg,
    }


def send_otp_email(to_email: str, code: str) -> Tuple[bool, str]:
    safe_code = html.escape(code)
    has_logo = os.path.exists(LOGO_PATH)
    logo_html = (
        '<img src="cid:evsarathi_logo" alt="EV Sarathi Logo" width="52" height="52" '
        'style="display:block;width:52px;height:52px;border-radius:50%;border:2px solid rgba(255,255,255,0.28);background:#0B1120;" />'
        if has_logo
        else '<div style="width:48px;height:48px;border-radius:50%;background:#1D4ED8;color:#FFFFFF;font-weight:800;font-size:18px;line-height:48px;text-align:center;">EV</div>'
    )

    plain = (
        f"EV Sarathi India — Guiding India's Electric Journey\n\n"
        f"Your 6-digit email verification OTP is: {code}\n"
        f"This code is valid for 10 minutes. Please do not share it with anyone.\n\n"
        f"About EV Sarathi India:\n"
        f"EV Sarathi India is India's EV Charging Infrastructure Intelligence OS — mapping 52,718+ verified public charging stations "
        f"across 36 States & UTs, 724 districts, 18 national highway corridors, and PM E-DRIVE 80% subsidy & site ROI tools for CPOs, "
        f"investors, urban planners, and EV drivers.\n\n"
        f"Need help? Write to us at {OFFICIAL_EMAIL}\n"
    )

    html_body = f"""
    <!DOCTYPE html>
    <html>
    <body style="margin:0;padding:24px 12px;background-color:#F4F1EA;font-family:'Segoe UI',Arial,Helvetica,sans-serif;color:#0F172A;">
      <table role="presentation" cellpadding="0" cellspacing="0" width="100%" style="max-width:560px;margin:0 auto;background:#FFFFFF;border-radius:20px;overflow:hidden;border:1px solid #E6E1D6;box-shadow:0 12px 32px rgba(15,23,42,0.08);">
        <!-- Branded Header with EV Sarathi Website Logo -->
        <tr>
          <td style="background:linear-gradient(135deg,#0B132B 0%,#14388A 62%,#C8643B 100%);padding:26px 28px;">
            <table role="presentation" cellpadding="0" cellspacing="0" width="100%">
              <tr>
                <td width="64" valign="middle">{logo_html}</td>
                <td valign="middle">
                  <div style="font-size:20px;font-weight:800;color:#FFFFFF;letter-spacing:-0.2px;line-height:1.2;">EV Sarathi India</div>
                  <div style="font-size:11px;font-weight:700;color:#FDE68A;letter-spacing:1.3px;text-transform:uppercase;margin-top:4px;">Guiding India's Electric Journey</div>
                </td>
              </tr>
            </table>
          </td>
        </tr>

        <!-- OTP Verification Body -->
        <tr>
          <td style="padding:30px 28px 22px 28px;background:#FCFBF8;">
            <div style="font-size:11px;font-weight:700;letter-spacing:1.4px;color:#2563EB;text-transform:uppercase;margin-bottom:8px;">Email Verification</div>
            <h1 style="margin:0 0 10px 0;font-size:23px;font-weight:800;color:#111827;line-height:1.25;">Verify your EV Sarathi account</h1>
            <p style="margin:0 0 22px 0;font-size:14px;line-height:1.6;color:#475569;">
              Welcome to <strong>EV Sarathi India</strong>. Use the 6-digit verification code below to complete your account registration and unlock your EV intelligence workspace.
            </p>

            <!-- Premium OTP Box -->
            <div style="background:#FFFFFF;border:1.5px solid #DBEAFE;border-radius:16px;padding:22px 18px;text-align:center;margin:0 0 18px 0;">
              <div style="font-size:11px;font-weight:700;color:#64748B;letter-spacing:1.4px;text-transform:uppercase;margin-bottom:10px;">Your 6-Digit Verification OTP</div>
              <div style="font-size:36px;font-weight:800;letter-spacing:10px;color:#105EC2;font-family:'Segoe UI',Roboto,monospace;padding-left:10px;">{safe_code}</div>
              <div style="display:inline-block;margin-top:12px;padding:4px 12px;border-radius:999px;background:#FEF3C7;color:#92400E;font-size:11px;font-weight:700;">
                Valid for 10 minutes · One-time use
              </div>
            </div>

            <p style="margin:0 0 22px 0;font-size:12.5px;line-height:1.55;color:#64748B;">
              For your account security, never share this code with anyone. If you did not request this verification code, you can safely ignore this email.
            </p>

            <!-- About EV Sarathi India Card -->
            <div style="background:#F8FAFC;border:1px solid #E2E8F0;border-left:4px solid #2563EB;border-radius:12px;padding:16px 18px;">
              <div style="font-size:12px;font-weight:800;color:#0F172A;letter-spacing:0.3px;margin-bottom:6px;">About EV Sarathi India</div>
              <p style="margin:0 0 10px 0;font-size:12.5px;line-height:1.55;color:#475569;">
                <strong>EV Sarathi India</strong> is India's unified EV Charging Infrastructure Intelligence OS built for Charge Point Operators (CPOs), investors, urban planners, and EV drivers.
              </p>
              <table role="presentation" cellpadding="0" cellspacing="0" width="100%" style="font-size:12px;color:#334155;">
                <tr>
                  <td style="padding:3px 0;">&#9889; <strong>52,718+ Verified Stations</strong> across 36 States &amp; UTs and 724 districts</td>
                </tr>
                <tr>
                  <td style="padding:3px 0;">&#128739; <strong>18 National Highway Corridors</strong> with route &amp; distance range planning</td>
                </tr>
                <tr>
                  <td style="padding:3px 0;">&#128202; <strong>PM E-DRIVE 80% Subsidy &amp; ROI Suite</strong> with downloadable state PDF dossiers</td>
                </tr>
              </table>
            </div>
          </td>
        </tr>

        <!-- Official Footer -->
        <tr>
          <td style="padding:18px 28px;background:#0F172A;color:#94A3B8;font-size:11.5px;line-height:1.6;text-align:center;">
            <div style="color:#E2E8F0;font-weight:700;margin-bottom:3px;">EV Sarathi India · India EV Infrastructure OS</div>
            <div>Official Support: <a href="mailto:{OFFICIAL_EMAIL}" style="color:#60A5FA;text-decoration:none;font-weight:600;">{OFFICIAL_EMAIL}</a> &nbsp;&middot;&nbsp; Made in India</div>
          </td>
        </tr>
      </table>
    </body>
    </html>
    """
    return _send_gmail(to_email, f"EV Sarathi India — Your Verification Code: {code}", plain, html_body, inline_logo=True)
