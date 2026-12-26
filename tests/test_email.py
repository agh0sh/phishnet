from phishnet.email_analysis import analyze_email

PHISH = """From: PayPal Security <alerts@paypa1-secure.xyz>
Reply-To: support@evil-replies.example.com
Return-Path: <bounce@evil-replies.example.com>
Subject: Urgent: Your account has been suspended - verify immediately
Authentication-Results: mx.google.com; spf=fail; dkim=fail; dmarc=fail
Content-Type: text/plain

Dear customer,

Unusual activity was detected. Your account has been suspended.
Verify your account within 24 hours or it will be closed:
http://paypal-secure-login.verify-account.xyz/signin
"""

LEGIT = """From: GitHub <notifications@github.com>
Subject: [agh0sh/phishnet] Build succeeded
Authentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass
DKIM-Signature: v=1; a=rsa-sha256; d=github.com; s=pf2023; bh=abc; b=def
Content-Type: text/plain

Your build succeeded. View it at https://github.com/agh0sh/phishnet/actions
"""


def test_phishing_email_scores_high():
    report = analyze_email(PHISH)
    assert report.band == "phishing"
    assert report.risk_score >= 60
    descriptions = " ".join(s["description"] for s in report.signals)
    assert "SPF" in descriptions
    assert "Reply-To" in descriptions
    assert len(report.links) == 1


def test_legit_email_scores_low():
    report = analyze_email(LEGIT)
    assert report.band == "safe"
    assert report.risk_score < 30


def test_links_scored_with_model_stub():
    class V:
        risk_score, band = 95, "phishing"
    report = analyze_email(PHISH, url_scorer=lambda u: V())
    assert report.links[0]["band"] == "phishing"
    assert any("Link scored as phishing" in s["description"]
               for s in report.signals)
