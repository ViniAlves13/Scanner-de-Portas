import pytest

from scanner_de_portas.ports import PortParseError, parse_ports, ports_for_profile


def test_parse_ports_accepts_single_list_range_and_combination():
    assert parse_ports("22,80,8000-8002,80") == [22, 80, 8000, 8001, 8002]


@pytest.mark.parametrize("spec", ["", "0", "65536", "abc", "10-5", "1,,2", "1-2-3"])
def test_parse_ports_rejects_invalid_specs(spec):
    with pytest.raises(PortParseError):
        parse_ports(spec)


def test_profiles_return_ports():
    assert 80 in ports_for_profile("quick")
    assert 443 in ports_for_profile("default")
    assert ports_for_profile("full")[0] == 1
    assert ports_for_profile("full")[-1] == 65_535
