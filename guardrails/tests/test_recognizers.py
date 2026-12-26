import pytest

from guardrails.validation import is_valid_br_phone, is_valid_cnpj, is_valid_cpf


@pytest.mark.parametrize(
    "cpf,expected",
    [
        ("529.982.247-25", True),
        ("52998224725", True),
        ("111.111.111-11", False),
        ("123.456.789-00", False),
        ("123", False),
    ],
)
def test_cpf_checksum(cpf: str, expected: bool) -> None:
    assert is_valid_cpf(cpf) is expected


@pytest.mark.parametrize(
    "cnpj,expected",
    [
        ("04.252.011/0001-10", True),
        ("04252011000110", True),
        ("11.111.111/1111-11", False),
        ("00000000000000", False),
    ],
)
def test_cnpj_checksum(cnpj: str, expected: bool) -> None:
    assert is_valid_cnpj(cnpj) is expected


@pytest.mark.parametrize(
    "phone,expected",
    [
        ("(11) 98765-4321", True),
        ("+55 21 3333-4444", True),
        ("11987654321", True),
        ("123", False),
        ("(00) 90000-0000", False),
    ],
)
def test_br_phone(phone: str, expected: bool) -> None:
    assert is_valid_br_phone(phone) is expected