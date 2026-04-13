from pymlsec.purl import purl_pypi


def test_purl_with_version():
    assert purl_pypi("Requests", "2.31.0") == "pkg:pypi/requests@2.31.0"


def test_purl_no_version():
    assert purl_pypi("scikit-learn") == "pkg:pypi/scikit-learn"

