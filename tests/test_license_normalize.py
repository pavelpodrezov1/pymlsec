from pymlsec.licenses import normalize_to_spdx


def test_mit():
    assert normalize_to_spdx("MIT License") == "MIT"


def test_apache():
    assert normalize_to_spdx("Apache License 2.0") == "Apache-2.0"


def test_gpl3():
    assert normalize_to_spdx("GNU GPLv3") == "GPL-3.0-only"

