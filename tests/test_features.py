from phishnet.features import FEATURE_NAMES, extract_features, feature_vector


def test_feature_vector_length_and_order():
    vec = feature_vector("https://www.google.com/search?q=test")
    assert len(vec) == len(FEATURE_NAMES)
    assert all(isinstance(v, float) or isinstance(v, int) for v in vec)


def test_ip_host_detected():
    f = extract_features("http://192.168.1.50/login.php")
    assert f["is_ip_host"] == 1
    assert f["has_https"] == 0


def test_brand_impersonation():
    f = extract_features("http://paypal-secure-login.verify-account.xyz/signin")
    assert f["brand_impersonation_count"] >= 1
    assert f["suspicious_tld"] == 1
    assert f["lure_keyword_count"] >= 2


def test_real_brand_domain_not_impersonation():
    f = extract_features("https://www.paypal.com/signin")
    assert f["brand_impersonation_count"] == 0


def test_at_symbol_and_shortener():
    assert extract_features("http://google.com@evil.example.com/")["has_at_symbol"] == 1
    assert extract_features("https://bit.ly/3abcXYZ")["is_shortener"] == 1


def test_punycode():
    assert extract_features("https://xn--pypal-4ve.com/")["has_punycode"] == 1


def test_subdomains_and_hyphens():
    f = extract_features("http://a.b.c.d.example.com/")
    assert f["subdomain_count"] == 4
    f2 = extract_features("http://secure-login-verify-now.example.com/")
    assert f2["hyphen_count_host"] >= 3


def test_missing_scheme_normalized():
    f = extract_features("www.example.com/path")
    assert f["host_length"] > 0
