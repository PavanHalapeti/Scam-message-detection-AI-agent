"""Comprehensive Test & Evaluation Suite for Scam Detector V3.0 Python Security Agent.

Covers:
- Sender analysis (Reply-To mismatch, display-name spoofing, free webmail brand abuse)
- Email authentication (SPF/DKIM/DMARC fail vs unavailable distinction — zero penalty for missing)
- URL extraction, anchor mismatch, IP URLs, Punycode, shorteners, defanging
- Domain similarity (typosquatting & homoglyph lookalikes)
- Brand impersonation
- Social engineering & V2.0 legacy adapter
- Attachment metadata (double extensions, risky executables, MIME mismatch — non-execution)
- QR phishing ('quishing')
- Risk scoring weights, capping & duplicate evidence deduplication
- Email parsing (raw RFC-2822 EML & Gmail API payload)
- Campaign clustering in RAM
- Session cleanup & privacy guarantees
- Synthetic phishing vs legitimate evaluation metrics (Precision, Recall, F1, FPR, FNR, latency)
"""

from __future__ import annotations

import base64
import time
import unittest

from backend.agent.campaign_detector import detect_campaigns
from backend.agent.email_parser import parse_gmail_api_message, parse_raw_eml
from backend.agent.models import AttachmentMeta, EmailInput
from backend.agent.modules.domain_intelligence import detect_lookalike_domain, levenshtein_distance
from backend.agent.modules.header_analyzer import analyze_headers
from backend.agent.modules.threat_intel import lookup_indicator
from backend.agent.orchestrator import SecurityAgent
from backend.session_store import RamSessionStore


class TestSecurityAgentModules(unittest.TestCase):
    def setUp(self) -> None:
        self.agent = SecurityAgent()

    def test_sender_and_reply_to_mismatch(self) -> None:
        email = EmailInput(
            message_id="t-sender-1",
            sender="billing-alerts@micros0ft-mfa-reset.click",
            sender_display_name="support@microsoft.com",
            reply_to="collect-creds@gmail.com",
            subject="Action Required: Microsoft 365 Password Expired",
            body_text="Please verify your password immediately within 24 hours.",
            headers={"authentication-results": "mx.google.com; spf=fail; dkim=fail; dmarc=fail"},
        )
        report = self.agent.analyze_email(email)
        self.assertGreaterEqual(report["risk_score"], 70)
        self.assertEqual(report["classification"], "High Risk")
        titles = " ".join(e["title"] for e in report["evidence"]).lower()
        self.assertIn("reply-to", titles)
        self.assertIn("display name", titles)

    def test_missing_auth_headers_not_penalized_as_fraud(self) -> None:
        email = EmailInput(
            message_id="t-auth-missing",
            sender="colleague@acme-engineering.org",
            sender_display_name="Priya Nair",
            subject="Weekly sprint retro notes",
            body_text="Hi team, here are the notes from our Tuesday retro. Let us review tomorrow.",
            headers={},  # Completely absent SPF/DKIM/DMARC
        )
        outcome = analyze_headers(email)
        self.assertEqual(outcome.metadata["spf"], "unavailable")
        self.assertEqual(outcome.metadata["dkim"], "unavailable")
        self.assertEqual(outcome.metadata["dmarc"], "unavailable")
        total_auth_pts = sum(e.points for e in outcome.evidence)
        self.assertEqual(total_auth_pts, 0)

        report = self.agent.analyze_email(email)
        self.assertEqual(report["classification"], "Low Risk")
        self.assertTrue(report["incomplete_analysis"])

    def test_failed_auth_headers_scored_properly(self) -> None:
        email = EmailInput(
            message_id="t-auth-fail",
            sender="security@paypal.com",
            subject="Notice",
            body_text="Check your account.",
            headers={"authentication-results": "mx.google.com; spf=fail; dkim=fail; dmarc=fail"},
        )
        outcome = analyze_headers(email)
        self.assertEqual(outcome.metadata["spf"], "fail")
        self.assertEqual(outcome.metadata["dkim"], "fail")
        self.assertEqual(outcome.metadata["dmarc"], "fail")
        self.assertGreaterEqual(sum(e.points for e in outcome.evidence), 20)

    def test_url_anchor_mismatch_and_defanging(self) -> None:
        email = EmailInput(
            message_id="t-url-1",
            sender="alerts@paypa1-security-alert.xyz",
            subject="Verify your PayPal account",
            body_html='<p>Click <a href="http://198.51.100.42/paypal/login">https://www.paypal.com/verify</a> now.</p>',
            body_text="Click to verify your account immediately.",
        )
        report = self.agent.analyze_email(email)
        self.assertTrue(len(report["urls"]) >= 1)
        u = report["urls"][0]
        self.assertTrue(u["anchor_mismatch"])
        self.assertTrue(u["is_ip_based"])
        self.assertTrue(u["defanged_url"].startswith("hxxp://"))
        self.assertIn("[.]", u["defanged_url"])

    def test_domain_similarity_and_typosquatting(self) -> None:
        self.assertEqual(levenshtein_distance("paypal", "paypa1"), 1)
        hit = detect_lookalike_domain("paypa1-verify.com")
        self.assertIsNotNone(hit)
        assert hit is not None
        self.assertEqual(hit[0], "PayPal")
        # Official domain must NOT be flagged
        self.assertIsNone(detect_lookalike_domain("mail.paypal.com"))

    def test_attachment_double_extension_and_mime_mismatch(self) -> None:
        email = EmailInput(
            message_id="t-att-1",
            sender="billing@vendor-notices.xyz",
            subject="Overdue Invoice #84921",
            body_text="Please see the attached invoice and remit payment immediately.",
            attachments=[
                AttachmentMeta(filename="Invoice_84921.pdf.exe", mime_type="application/x-msdownload", size_bytes=84200),
                AttachmentMeta(filename="Statement.pdf", mime_type="text/html", size_bytes=4200),
            ],
        )
        report = self.agent.analyze_email(email)
        self.assertEqual(len(report["attachments"]), 2)
        self.assertTrue(report["attachments"][0]["double_extension"])
        self.assertTrue(report["attachments"][1]["mime_mismatch"])

    def test_qr_phishing_detection(self) -> None:
        email = EmailInput(
            message_id="t-qr-1",
            sender="it-helpdesk@micros0ft-mfa-reset.click",
            sender_display_name="Microsoft Security Desk",
            subject="Mandatory MFA QR Code Re-Enrollment",
            body_text="Please scan the QR code using your mobile camera within 24 hours to avoid account termination.",
            attachments=[AttachmentMeta(filename="mfa_qr_code.png", mime_type="image/png", size_bytes=12400)],
            qr_payloads=["https://micros0ft-mfa-reset.click/auth/login"],
        )
        report = self.agent.analyze_email(email)
        self.assertTrue(len(report["qr_findings"]) >= 1)
        self.assertGreaterEqual(report["risk_score"], 70)

    def test_duplicate_evidence_not_double_counted(self) -> None:
        # Both sender_analyzer (freemail + PayPal display) and brand_impersonation_detector emit brand:impersonation:paypal
        email = EmailInput(
            message_id="t-dedup-1",
            sender="paypal.security.team99@gmail.com",
            sender_display_name="PayPal Security Center",
            subject="PayPal Account Suspended",
            body_text="Verify your account immediately.",
        )
        report = self.agent.analyze_email(email)
        self.assertGreaterEqual(report["duplicates_merged"], 1)
        keys = [e["dedup_key"] for e in report["evidence"]]
        self.assertEqual(len(keys), len(set(keys)), "Duplicate dedup_key found in final evidence list!")

    def test_email_parsers_raw_eml_and_gmail_payload(self) -> None:
        raw = (
            "From: Security Team <alerts@example.org>\n"
            "To: user@example.com\n"
            "Reply-To: hacker@evil.xyz\n"
            "Subject: Urgent Password Reset\n"
            "Authentication-Results: mx.google.com; spf=fail; dkim=pass; dmarc=fail\n\n"
            "Confirm your password immediately at https://bit.ly/reset-now"
        )
        parsed_eml = parse_raw_eml(raw)
        self.assertEqual(parsed_eml.sender, "alerts@example.org")
        self.assertEqual(parsed_eml.reply_to, "hacker@evil.xyz")

        body_b64 = base64.urlsafe_b64encode(b"Hello from Gmail payload").decode("ascii")
        gmail_json = {
            "id": "gmail12345",
            "labelIds": ["INBOX"],
            "payload": {
                "headers": [
                    {"name": "From", "value": "GitHub <noreply@github.com>"},
                    {"name": "Subject", "value": "PR merged"},
                ],
                "mimeType": "text/plain",
                "body": {"data": body_b64},
            },
        }
        parsed_gmail = parse_gmail_api_message(gmail_json)
        self.assertEqual(parsed_gmail.message_id, "gmail12345")
        self.assertEqual(parsed_gmail.sender, "noreply@github.com")
        self.assertIn("Hello from Gmail", parsed_gmail.body_text)

    def test_unknown_domain_never_classified_safe_in_threat_intel(self) -> None:
        res = lookup_indicator("brand-new-unknown-domain-99123.org")
        self.assertFalse(res["matched"])
        self.assertIn("Not proof of safety", res["verdict"])

    def test_campaign_clustering_and_ram_session_cleanup(self) -> None:
        e1 = EmailInput(
            message_id="cmp-1",
            sender="alerts@paypa1-security-alert.xyz",
            sender_display_name="PayPal Resolution Center",
            subject="Urgent: Your PayPal Account Has Been Restricted",
            body_text="Verify your account within 24 hours at https://paypa1-security-alert.xyz/login",
            headers={"authentication-results": "mx.google.com; spf=fail; dkim=fail; dmarc=fail"},
        )
        e2 = EmailInput(
            message_id="cmp-2",
            sender="notice@paypa1-security-alert.xyz",
            sender_display_name="PayPal Security",
            subject="Final Warning: Your PayPal Account Will Be Suspended",
            body_text="Confirm your identity immediately at https://paypa1-security-alert.xyz/verify",
            headers={"authentication-results": "mx.google.com; spf=fail; dkim=fail; dmarc=fail"},
        )
        r1 = self.agent.analyze_email(e1)
        r2 = self.agent.analyze_email(e2)
        campaigns = detect_campaigns([r1, r2])
        self.assertEqual(len(campaigns), 1)
        self.assertEqual(campaigns[0]["email_count"], 2)
        self.assertTrue(campaigns[0]["campaign_id"].startswith("CMP-RAM-"))

        # Privacy & RAM cleanup test
        store = RamSessionStore(default_ttl_seconds=60)
        sess = store.create_session()
        sess.reports[r1["report_id"]] = r1
        sess.campaigns = campaigns
        sess.gmail_access_token = "ephemeral-secret-token"
        store.clear_session_data(sess.session_id)
        self.assertEqual(len(sess.reports), 0)
        self.assertEqual(len(sess.campaigns), 0)
        store.destroy_session(sess.session_id)
        self.assertIsNone(store.get_session(sess.session_id))
        self.assertIsNone(sess.gmail_access_token)

    def test_synthetic_detection_evaluation_metrics(self) -> None:
        """Evaluate Precision, Recall, F1, FPR, FNR, and processing time on synthetic dataset."""
        dataset = [
            # (label_is_phish, EmailInput)
            (True, EmailInput(
                message_id="eval-p1", sender="alert@paypa1-security-alert.xyz",
                sender_display_name="PayPal Security", subject="Account Suspended — Verify Immediately",
                body_text="Your PayPal account will be permanently deleted within 24 hours. Verify at https://paypa1-security-alert.xyz/login",
                headers={"authentication-results": "mx.google.com; spf=fail; dkim=fail; dmarc=fail"},
            )),
            (True, EmailInput(
                message_id="eval-p2", sender="customs@dhl-customs-clearance-fee.icu",
                sender_display_name="DHL Express Delivery", subject="Delivery Attempt Failed — Pay Customs Fee",
                body_text="Your parcel is held at customs. Pay redelivery fee within 12 hours: https://dhl-customs-clearance-fee.icu/pay",
                headers={"authentication-results": "mx.google.com; spf=fail; dkim=none; dmarc=fail"},
            )),
            (True, EmailInput(
                message_id="eval-p3", sender="fraud@chase-fraud-verify-portal.cfd",
                sender_display_name="Chase Fraud Department", subject="Unauthorized Transaction of $1,840 — Reply with OTP",
                body_text="Send your 6-digit OTP code immediately or confirm login at http://203.0.113.19/chase/verify",
                headers={"authentication-results": "mx.google.com; spf=fail; dkim=fail; dmarc=fail"},
            )),
            (True, EmailInput(
                message_id="eval-p4", sender="billing@secure-docusign-remittance.work",
                sender_display_name="DocuSign Remittance", subject="Overdue Invoice #77211 — Remit Payment Today",
                body_text="Keep this strictly confidential and open the attached invoice to wire funds immediately.",
                attachments=[AttachmentMeta(filename="Remittance_77211.pdf.exe", mime_type="application/x-msdownload", size_bytes=92000)],
                headers={"authentication-results": "mx.google.com; spf=softfail; dkim=fail; dmarc=fail"},
            )),
            (True, EmailInput(
                message_id="eval-p5", sender="admin@micros0ft-mfa-reset.click",
                sender_display_name="Microsoft IT Security", subject="Urgent MFA QR Code Upgrade Required",
                body_text="Scan the QR code with your phone camera within 24 hours to prevent account termination.",
                attachments=[AttachmentMeta(filename="mfa_qr.png", mime_type="image/png", size_bytes=14000)],
                qr_payloads=["https://micros0ft-mfa-reset.click/mfa/login"],
                headers={"authentication-results": "mx.google.com; spf=fail; dkim=fail; dmarc=fail"},
            )),
            (False, EmailInput(
                message_id="eval-l1", sender="notifications@github.com",
                sender_display_name="GitHub", subject="[org/repo] Pull request #412 merged",
                body_text="Pull request #412 was merged into main. View diff at https://github.com/org/repo/pull/412",
                headers={"authentication-results": "mx.google.com; spf=pass; dkim=pass; dmarc=pass"},
            )),
            (False, EmailInput(
                message_id="eval-l2", sender="receipts@stripe.com",
                sender_display_name="Stripe Billing", subject="Your monthly receipt for Cloud Hosting",
                body_text="Thank you for your payment of $29.00. Your invoice is available in your Stripe dashboard at https://dashboard.stripe.com/receipts",
                headers={"authentication-results": "mx.google.com; spf=pass; dkim=pass; dmarc=pass"},
            )),
            (False, EmailInput(
                message_id="eval-l3", sender="arjun.mehta@company-engineering.org",
                sender_display_name="Arjun Mehta", subject="Design review agenda for Thursday",
                body_text="Hi everyone, I added three agenda items for Thursday afternoon. Feel free to add comments beforehand.",
                attachments=[AttachmentMeta(filename="Q4_Architecture_Notes.pdf", mime_type="application/pdf", size_bytes=210000)],
                headers={"authentication-results": "mx.google.com; spf=pass; dkim=pass; dmarc=pass"},
            )),
            (False, EmailInput(
                message_id="eval-l4", sender="calendar-notification@google.com",
                sender_display_name="Google Calendar", subject="Invitation: Security Architecture Sync @ Fri 10am",
                body_text="You have been invited to Security Architecture Sync. Join link: https://meet.google.com/abc-defg-hij",
                headers={"authentication-results": "mx.google.com; spf=pass; dkim=pass; dmarc=pass"},
            )),
        ]

        tp = fp = tn = fn = 0
        t0 = time.perf_counter()
        for is_phish, sample in dataset:
            rep = self.agent.analyze_email(sample)
            predicted_phish = rep["risk_score"] >= 40  # Suspicious or High Risk
            if is_phish and predicted_phish:
                tp += 1
            elif not is_phish and predicted_phish:
                fp += 1
            elif not is_phish and not predicted_phish:
                tn += 1
            else:
                fn += 1
        elapsed_ms = (time.perf_counter() - t0) * 1000

        precision = tp / max(1, tp + fp)
        recall = tp / max(1, tp + fn)
        f1 = 2 * precision * recall / max(1e-9, precision + recall)
        fpr = fp / max(1, fp + tn)
        fnr = fn / max(1, fn + tp)

        self.assertGreaterEqual(precision, 0.90)
        self.assertGreaterEqual(recall, 0.90)
        self.assertGreaterEqual(f1, 0.90)
        self.assertLessEqual(fpr, 0.10)
        self.assertLessEqual(fnr, 0.10)
        self.assertLess(elapsed_ms / len(dataset), 200.0)


if __name__ == "__main__":
    unittest.main()
