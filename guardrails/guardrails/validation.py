"""Shared validation helpers (also used by unit tests without Presidio)."""

from __future__ import annotations

import re
from typing import List


def only_digits(value: str) -> str:
    return re.sub(r"\D", "", value)


def is_valid_cpf(raw: str) -> bool:
    digits = only_digits(raw)
    if len(digits) != 11 or digits == digits[0] * 11:
        return False

    def calc_check(numbers: str, weights: List[int]) -> int:
        total = sum(int(n) * w for n, w in zip(numbers, weights))
        remainder = total % 11
        return 0 if remainder < 2 else 11 - remainder

    first = calc_check(digits[:9], list(range(10, 1, -1)))
    if first != int(digits[9]):
        return False
    second = calc_check(digits[:10], list(range(11, 1, -1)))
    return second == int(digits[10])


def is_valid_cnpj(raw: str) -> bool:
    digits = only_digits(raw)
    if len(digits) != 14 or digits == digits[0] * 14:
        return False

    weights_1 = [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]
    weights_2 = [6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]

    def calc(numbers: str, weights: List[int]) -> int:
        total = sum(int(n) * w for n, w in zip(numbers, weights))
        remainder = total % 11
        return 0 if remainder < 2 else 11 - remainder

    first = calc(digits[:12], weights_1)
    if first != int(digits[12]):
        return False
    second = calc(digits[:13], weights_2)
    return second == int(digits[13])


def is_valid_br_phone(raw: str) -> bool:
    digits = only_digits(raw)
    if len(digits) < 10 or len(digits) > 13:
        return False
    if digits.startswith("55"):
        digits = digits[2:]
    if len(digits) not in (10, 11):
        return False
    ddd = int(digits[:2])
    return 11 <= ddd <= 99


def is_valid_iban(raw: str) -> bool:
    s = re.sub(r"\s+", "", raw.upper())
    if len(s) < 15 or len(s) > 34:
        return False
    if not re.match(r"^[A-Z]{2}\d{2}[A-Z0-9]+$", s):
        return False
    rearranged = s[4:] + s[:4]
    digits_parts: list[str] = []
    for ch in rearranged:
        if ch.isdigit():
            digits_parts.append(ch)
        else:
            digits_parts.append(str(ord(ch) - ord("A") + 10))
    num = "".join(digits_parts)
    return int(num) % 97 == 1


def is_valid_pt_nif(raw: str) -> bool:
    digits = only_digits(raw)
    if len(digits) != 9:
        return False
    if digits[0] not in "1235689":
        return False
    weights = [9, 8, 7, 6, 5, 4, 3, 2]
    total = sum(int(d) * w for d, w in zip(digits[:8], weights))
    check = 11 - (total % 11)
    if check >= 10:
        check = 0
    return check == int(digits[8])


def is_valid_es_dni(raw: str) -> bool:
    s = raw.strip().upper()
    m = re.match(r"^(\d{8})([A-Z])$", s.replace(" ", ""))
    if not m:
        return False
    letters = "TRWAGMYFPDXBNJZSQVHLCKE"
    return letters[int(m.group(1)) % 23] == m.group(2)


def is_valid_es_nie(raw: str) -> bool:
    s = raw.strip().upper().replace(" ", "")
    m = re.match(r"^([XYZ])(\d{7})([A-Z])$", s)
    if not m:
        return False
    prefix = {"X": "0", "Y": "1", "Z": "2"}[m.group(1)]
    return is_valid_es_dni(prefix + m.group(2) + m.group(3))


def is_valid_de_tax_id(raw: str) -> bool:
    digits = only_digits(raw)
    return len(digits) == 11 and digits != digits[0] * 11