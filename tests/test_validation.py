import pytest

from scanner_de_portas.validation import (
    ValidationError,
    expand_targets,
    validate_banner_timeout,
    validate_concurrency,
    validate_retries,
    validate_timeout,
)


def test_localhost_does_not_need_authorization():
    targets = expand_targets(["localhost"], confirm_authorized=False, allow_large_scan=False)
    assert targets[0].target == "localhost"


def test_loopback_ip_does_not_need_authorization():
    targets = expand_targets(["127.0.0.1"], confirm_authorized=False, allow_large_scan=False)
    assert targets[0].resolved_ip == "127.0.0.1"


def test_external_target_requires_authorization():
    with pytest.raises(ValidationError):
        expand_targets(["192.168.1.10"], confirm_authorized=False, allow_large_scan=False)


def test_external_target_with_authorization_is_allowed():
    targets = expand_targets(["192.168.1.10"], confirm_authorized=True, allow_large_scan=False)
    assert targets[0].resolved_ip == "192.168.1.10"


def test_cidr_expands_hosts_with_limit():
    targets = expand_targets(["192.168.1.0/30"], confirm_authorized=True, allow_large_scan=False)
    assert [target.target for target in targets] == ["192.168.1.1", "192.168.1.2"]


def test_large_cidr_requires_extra_flag():
    with pytest.raises(ValidationError):
        expand_targets(["10.0.0.0/23"], confirm_authorized=True, allow_large_scan=False)


def test_global_cidr_is_blocked():
    with pytest.raises(ValidationError):
        expand_targets(["0.0.0.0/0"], confirm_authorized=True, allow_large_scan=True)


def test_timeout_limits():
    assert validate_timeout(1.0, allow_slow_scan=False) == 1.0
    with pytest.raises(ValidationError):
        validate_timeout(0.01, allow_slow_scan=False)
    with pytest.raises(ValidationError):
        validate_timeout(11.0, allow_slow_scan=False)
    assert validate_timeout(11.0, allow_slow_scan=True) == 11.0


def test_banner_timeout_must_not_exceed_connect_timeout():
    assert validate_banner_timeout(0.5, connect_timeout=1.0) == 0.5
    with pytest.raises(ValidationError):
        validate_banner_timeout(2.0, connect_timeout=1.0)


def test_concurrency_and_retries_limits():
    assert validate_concurrency(100) == 100
    assert validate_retries(2) == 2
    with pytest.raises(ValidationError):
        validate_concurrency(0)
    with pytest.raises(ValidationError):
        validate_concurrency(1001)
    with pytest.raises(ValidationError):
        validate_retries(-1)
    with pytest.raises(ValidationError):
        validate_retries(6)
