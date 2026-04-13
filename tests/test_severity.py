from pymlsec.config import severity_rank


def test_severity_rank():
    assert severity_rank("unknown") < severity_rank("low") < severity_rank("medium") < severity_rank("high") < severity_rank("critical")

