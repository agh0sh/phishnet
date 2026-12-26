import pytest

from phishnet.model import MODEL_PATH, PhishNetModel, band_for


def test_band_thresholds():
    assert band_for(0) == "safe"
    assert band_for(39) == "safe"
    assert band_for(40) == "suspicious"
    assert band_for(69) == "suspicious"
    assert band_for(70) == "phishing"
    assert band_for(100) == "phishing"


@pytest.mark.skipif(not MODEL_PATH.exists(), reason="model not trained")
class TestTrainedModel:
    @pytest.fixture(scope="class")
    def model(self):
        return PhishNetModel.load()

    def test_legit_urls_score_low(self, model):
        for url in ["https://www.google.com",
                    "https://github.com/agh0sh",
                    "https://www.ufl.edu",
                    "https://en.wikipedia.org/wiki/Phishing"]:
            v = model.score_url(url)
            assert v.band == "safe", (url, v.risk_score)

    def test_phishing_urls_score_high(self, model):
        for url in ["http://paypal-secure-login.verify-account.xyz/signin",
                    "http://192.168.4.21/bank/login.php",
                    "http://apple-id-verify.suspended-account.top/login"]:
            v = model.score_url(url)
            assert v.band in ("suspicious", "phishing"), (url, v.risk_score)

    def test_verdict_shape_and_signals(self, model):
        v = model.score_url("http://paypal-secure-login.verify-account.xyz/signin")
        d = v.to_dict()
        assert 0 <= d["risk_score"] <= 100
        assert d["signals"], "expected explained signals"
        assert all("description" in s for s in d["signals"])
