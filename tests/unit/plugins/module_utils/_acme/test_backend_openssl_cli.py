# Copyright (c) Ansible Project
# GNU General Public License v3.0+ (see LICENSES/GPL-3.0-or-later.txt or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

import datetime
import pathlib
import typing as t
from unittest.mock import (
    MagicMock,
)

import pytest
from freezegun import freeze_time

from ansible_collections.community.crypto.plugins.module_utils._acme.backend_openssl_cli import (
    OpenSSLCLIBackend,
    _extract_pkey_key,
    _extract_rsa_key,
)
from ansible_collections.community.crypto.plugins.module_utils._time import (
    UTC,
    ensure_utc_timezone,
)

from .backend_data import (
    TEST_CERT,
    TEST_CERT_DAYS,
    TEST_CERT_INFO,
    TEST_CERT_OPENSSL_OUTPUT,
    TEST_CSRS,
    TEST_INTERPOLATE_TIMESTAMP,
    TEST_KEYS,
    TEST_PARSE_ACME_TIMESTAMP,
    load_fixture,
)

if t.TYPE_CHECKING:  # pragma: no cover
    from ansible_collections.community.crypto.plugins.module_utils._acme.backends import (
        CertificateInformation,
    )

    from .backend_data import DatetimeKwarg


# from ..test_time import TIMEZONES


TEST_IPS = [
    ("0:0:0:0:0:0:0:1", "::1"),
    ("1::0:2", "1::2"),
    ("0000:0001:0000:0000:0000:0000:0000:0001", "0:1::1"),
    ("0000:0001:0000:0000:0001:0000:0000:0001", "0:1::1:0:0:1"),
    ("0000:0001:0000:0001:0000:0001:0000:0001", "0:1:0:1:0:1:0:1"),
    ("0.0.0.0", "0.0.0.0"),
    ("2001:d88:ac10:fe01:0:0:0:0", "2001:d88:ac10:fe01::"),
    ("0000:0000:0000:0000:0000:0000:0000:0000", "::"),
]


@pytest.mark.parametrize("pem, result, openssl_output", TEST_KEYS)
def test_eckeyparse_openssl(
    pem: str, result: dict[str, t.Any], openssl_output: str, tmp_path: pathlib.Path
) -> None:
    fn = tmp_path / "test.key"
    fn.write_text(pem)
    module = MagicMock()
    module.run_command = MagicMock(return_value=(0, openssl_output, 0))
    backend = OpenSSLCLIBackend(module=module, openssl_binary="openssl")
    key = backend.parse_key(key_file=str(fn))
    key.pop("key_file")
    assert key == result


@pytest.mark.parametrize("csr, result, openssl_output", TEST_CSRS)
def test_csridentifiers_openssl(
    csr: str, result: set[tuple[str, str]], openssl_output: str, tmp_path: pathlib.Path
) -> None:
    fn = tmp_path / "test.csr"
    fn.write_text(csr)
    module = MagicMock()
    module.run_command = MagicMock(return_value=(0, openssl_output, 0))
    backend = OpenSSLCLIBackend(module=module, openssl_binary="openssl")
    identifiers = backend.get_csr_identifiers(csr_filename=str(fn))
    assert identifiers == result


@pytest.mark.parametrize("ip, result", TEST_IPS)
def test_normalize_ip(ip: str, result: str) -> None:
    module = MagicMock()
    backend = OpenSSLCLIBackend(module=module, openssl_binary="openssl")
    assert backend._normalize_ip(ip) == result  # pylint: disable=protected-access


@pytest.mark.parametrize("timezone, now, expected_days", TEST_CERT_DAYS)
def test_certdays_cryptography(
    timezone: datetime.timedelta,
    now: datetime.datetime,
    expected_days: int,
    tmp_path: pathlib.Path,
) -> None:
    with freeze_time("2024-02-03 04:05:06", tz_offset=timezone):
        fn = tmp_path / "test-cert.pem"
        fn.write_text(TEST_CERT)
        module = MagicMock()
        module.run_command = MagicMock(return_value=(0, TEST_CERT_OPENSSL_OUTPUT, 0))
        backend = OpenSSLCLIBackend(module=module, openssl_binary="openssl")
        days = backend.get_cert_days(cert_filename=str(fn), now=now)
        assert days == expected_days
        days = backend.get_cert_days(cert_content=TEST_CERT, now=now)
        assert days == expected_days


@pytest.mark.parametrize(
    "cert_content, expected_cert_info, openssl_output", TEST_CERT_INFO
)
def test_get_cert_information(
    cert_content: str,
    expected_cert_info: CertificateInformation,
    openssl_output: str,
    tmp_path: pathlib.Path,
) -> None:
    fn = tmp_path / "test-cert.pem"
    fn.write_text(cert_content)
    module = MagicMock()
    module.run_command = MagicMock(return_value=(0, openssl_output, 0))
    backend = OpenSSLCLIBackend(module=module, openssl_binary="openssl")

    expected_cert_info = expected_cert_info._replace(
        not_valid_after=ensure_utc_timezone(expected_cert_info.not_valid_after),
        not_valid_before=ensure_utc_timezone(expected_cert_info.not_valid_before),
    )

    cert_info = backend.get_cert_information(cert_filename=str(fn))
    assert cert_info == expected_cert_info
    cert_info = backend.get_cert_information(cert_content=cert_content)
    assert cert_info == expected_cert_info


# @pytest.mark.parametrize("timezone", TIMEZONES)
# Due to a bug in freezegun (https://github.com/spulec/freezegun/issues/348, https://github.com/spulec/freezegun/issues/553)
# this only works with timezone = UTC if CRYPTOGRAPHY_TIMEZONE is truish
@pytest.mark.parametrize("timezone", [datetime.timedelta(hours=0)])
def test_now(timezone: datetime.timedelta) -> None:
    with freeze_time("2024-02-03 04:05:06", tz_offset=timezone):
        module = MagicMock()
        backend = OpenSSLCLIBackend(module=module, openssl_binary="openssl")
        now = backend.get_now()
        assert now.tzinfo is not None
        assert now == datetime.datetime(2024, 2, 3, 4, 5, 6, tzinfo=UTC)


@pytest.mark.parametrize("timezone, timestamp_str, expected", TEST_PARSE_ACME_TIMESTAMP)
def test_parse_acme_timestamp(
    timezone: datetime.timedelta, timestamp_str: str, expected: DatetimeKwarg
) -> None:
    with freeze_time("2024-02-03 04:05:06", tz_offset=timezone):
        module = MagicMock()
        backend = OpenSSLCLIBackend(module=module, openssl_binary="openssl")
        ts_expected = backend.get_utc_datetime(**expected)
        timestamp = backend.parse_acme_timestamp(timestamp_str)
        assert ts_expected == timestamp


@pytest.mark.parametrize(
    "timezone, start, end, percentage, expected", TEST_INTERPOLATE_TIMESTAMP
)
def test_interpolate_timestamp(
    timezone: datetime.timedelta,
    start: DatetimeKwarg,
    end: DatetimeKwarg,
    percentage: float,
    expected: DatetimeKwarg,
) -> None:
    with freeze_time("2024-02-03 04:05:06", tz_offset=timezone):
        module = MagicMock()
        backend = OpenSSLCLIBackend(module=module, openssl_binary="openssl")
        ts_start = backend.get_utc_datetime(**start)
        ts_end = backend.get_utc_datetime(**end)
        ts_expected = backend.get_utc_datetime(**expected)
        timestamp = backend.interpolate_timestamp(
            ts_start, ts_end, percentage=percentage
        )
        assert ts_expected == timestamp


def test_openssl400() -> None:
    expected = {
        "key_file": None,
        "type": "rsa",
        "alg": "RS256",
        "jwk": {
            "kty": "RSA",
            "e": "AQAB",
            "n": (
                "6BmwR60bTQqo7-zlFBz6GJwnL5LhXNVcI_1eRF-_oKIfdQw-w3Ze-RUBNk5skJx3qDzdn"
                "09RXA3XT7XUzdS2HoObcPyQNL996Gag9Vf7JYw9pWf_2jvPVqT349QAG2KyNpARDlFxwR"
                "g2DE6vi4I1XS9dLj4p7Jl265gc96y9cd7XcIw-hqvQ6Cx4HNptbp4TPi_NSt4yMudSF1U"
                "NQvpRRHztBkaeUBhFpfhcXmlmX3h_Wwqu2gqUyzclnWTTU79SQMBNrIzw9Dpa66_X49nJ"
                "o1ZHPu6U-uEnfcBa12Xt07fV3tnHxxKR--kiU38hhH-JcrqeZT7kxRQHEmKlNmo7fT2E3"
                "gcbBrsuWN5eUJc56PYBs4nf3wrxYspKpmc37Yp3ifat9VTzQVnBXLG87XgHlkQcPd1BdE"
                "V8-Hexc3GNMCLnj1e87rDGiQaH55vK6aabS5ci9gq6FgEcJpfrV00pHao0ne66JIO2tck"
                "5Nw1pUk4lfZJ2mezmOa3FvnbuTwnpT2oUY4BiHu0HDuWrYH08z07XyNH8Rdr88PE8SW5M"
                "ciOta4SyLR2bxazM9NgvVKoKCunDVTV-EcfeV9CN_jJQaHu-r9F7euCuUuFAZLFvG5Glc"
                "AiKgZcZSaLBRPk54Qz4lK-KEvkKlnw3mHPcX98y9Vg9v-rMw20O6C_KQJaYGvU"
            ),
        },
        "hash": "sha256",
    }
    pk1 = load_fixture("privatekey_2-3.6.2.txt")
    pk1parsed = _extract_rsa_key(pk1)
    print(repr(pk1parsed))
    assert pk1parsed == expected
    pk2 = load_fixture("privatekey_2-4.0.0.txt")
    pk2parsed = _extract_rsa_key(pk2)
    print(repr(pk2parsed))
    assert pk2parsed == expected


def test_ml_dsa_44() -> None:
    expected = {
        "key_file": None,
        "type": "ml-dsa",
        "alg": "ML-DSA-44",
        "jwk": {
            "kty": "AKP",
            "alg": "ML-DSA-44",
            "pub": (
                "BZVKB2tONZZmMRrihULLNwcaH5n9ne4LbVXLVv27lcjj7nAvaFrCf3JnIlNvt-mENlqCT"
                "rNIImS-BqSqOUKOEO62Ekx3yV-VR6f8L0F73xSVaqd5lD0CABs-lqtH1j_TA2Nip7HpRZ"
                "yG5zyt5Z4diE_BsORqvEHoWE8Nh6xg1lcQXiuQxKsuo0_jy72v-iwx5A2DwxkImaf9nhX"
                "0Ma0C9GAReLaoKl5-ek5EhO3r4ID512wFwe57WoYdNbzxpljI8AgxmK4LiadAPXBS4bOU"
                "XhNVvFgnw0wNOKzIS9iwh6f9jBO5AI28SlydV2LHCBNGtkj3OQuzIYgzJPoYWbn9x5aWx"
                "wiRT4PXztwFbuV2TvRAgCFzMsEkFKtEwWdn50v9BJYHYrqNz0jTJ1ogs7BHJzT_8-K9Mk"
                "UKEfK6K5b9ZjIVWuClPzbk1RDFap0Gm4nbgKb0d5O33FBMPZP-rUXwRmUhfUZkCcB-3I_"
                "t7zswm38qc9p59GnBiZHUcSvIUk-EGucVd0bozGZ2qhBbRW_CFQE0DvUldbAvTeRnKKH6"
                "esQHA4Ld4PhtEx_koDWaa6TYqurtRuwVSFHZctmHTxq9Yoq6LNdSEj0rkr34AP6Bhg2NR"
                "PKTEEzHFKL4furyFY2Re68VeqdJDGv65AA2FvvpsEiYm3ayWXnXGZHv7JmEfNjHFdWJl9"
                "0zmIGHRM184eZ82xY0VqFBjf2g8LxydVLuDu9NBGWtqGjRZpqtt48sGWf8cs8oEEUF0QV"
                "qDFjUYc5QQIsXU3sHBGhZx9lPFFDJ-RylusgUUmxXVNPyLY38269e0lKBbv2w5Rv21jAQ"
                "De5n2SpeGYhyCeEX4Mc5O1L6ki-MuwJWYKI099UYBLVafRxRaXoHdPQyiX2FKZSMYHoaX"
                "lxQW7xVZdQ6fI5bfdjZelrBphjZ5lCpX086bEV5oNXe-1MI7zOt9V-OBjQGMvkn7AGMN9"
                "6GJSruh6Px34TT7Qnmekrbwg7n4rqILoIaIm0Ujx1a4UFrR6Xd7iCO8mGeX54cQEjwGbi"
                "46wl49vIB_WR6sV5VFZjUEL4T4qx1lHj7hTqzrwhi8eaQhvQQRGaNppnYoWewZNrsXsR7"
                "48qypcfbWQnP0vsCvLu3Wbsgy2qKCLSBgUJLO-7o0Z4acy4vp3cJLPzha7HGw7oltPWbB"
                "wJ6XsLezMpAjBfvgiQ19Jf1yReNcBWmzp2CSGtP9PDOXwM16vc8BdUhwL1HLGkLQC-JkQ"
                "gUQQBQ173wfTxgI_4WleoZpHbxI6BQSGfUuVgSZ_kiLxFXk33QasA86MSCgucxX8AgQUo"
                "PN_H8fyrMoe2kclWDg03jswQVlYsYgHOZf7TEvaZ3AY8bqGHrXO2T4w0t9pXLpfTBXOtq"
                "N8g0KgYGgpp8U00tdAtYyZqus_u_EG-na8xN9u9B-n0FUniSXxybBkH6EVi-YsBjjxMJF"
                "NmOa46Ij6UwlQG1eNgDspsaABTTJaKxr4pb6hhPO8hhxWLzwkGOI7Zwa4FW7PhZ47Dm23"
                "W9LAO_xVpWxzzrY-pYHabElYylqYw4zC1T6MrCHl93bSYB0UPJ8hdqK7lnK7a4juiKkj6"
                "NDwgIdR4fQ3HHTh5ljg_FBlRcf2j6yJ8fo5pZ8KM_m6Vzb5wflBndipS2zpA5a7SCJxNT"
                "gLHN_qNkkC3XND6wykp791-3-xcAQJtJfzLhRCVYvLcxYzGEtZVvIUI2Jsoyrd3rjlQvF"
                "YcTkeao8fYdh_A4dzYSsc5W-Q"
            ),
        },
    }
    pk = load_fixture("privatekey_3.txt")
    pkparsed = _extract_pkey_key(pk)
    print(repr(pkparsed))
    assert pkparsed == expected


def test_ml_dsa_65() -> None:
    expected = {
        "key_file": None,
        "type": "ml-dsa",
        "alg": "ML-DSA-65",
        "jwk": {
            "kty": "AKP",
            "alg": "ML-DSA-65",
            "pub": (
                "ONFrmaO7UFyD6VrUOadqvBAWLUUapNdWtdNujAwosoU25qtF4G6cQa1X6QT5F6H06a8JI"
                "gesKqKoqYkFmxyzs2ftkXTKYPWOSieyZdMfq8_nz_fgPVomuJtg4CU7VkTwI5EnoLSa6v"
                "kIQUmt_c7mAoKf2clkG_Ceqp30qwz1RBqVX9EkSztaG0fx1CsjtltpgYh55rYD1oJ28hX"
                "Q81r0o-2Q6nD9_tU8rQcuQ5fYVtFxrolkeSI-g20ff33OJLMvrBT1EmdK7MCKMhCAzDPa"
                "Of0Flyh9b7M53ShTDNjy8QNcOubTWjE3bJzjks7Gw210m5PMNZ2aaw3fqHbot6s8TkCdq"
                "DfAq0N5YeLH8NI_Ouo13NwuU69mXb2b652AxNeRcZKtwtZ-WJ8-ZinlosNuv0bFx63y7q"
                "BQT_ZPN3Pys8UEciEf17bvXes6wZIfjZY9Z1kFh1xVjRh0E7yAR4OEYnFqYxL9aOvELAj"
                "a8Qw9nobnqpVyeQN1bIknGwpK1tzZDAED1FVaAl-uuhXUlqGk_aDLkboqcaFD_VBrsYAV"
                "EiYeZ5C3wtbstJUZdtZLZHyzTPoEKzuqnnZvGv4Gci5E3b1ougJlCSJeDULO3Zs2ItVdK"
                "tDFIz-3CWrtzV2fO0uxyJpNx26jvL59oVFXjLRHvYvjmhV05ZTZmYPwF6dluynJonJWWW"
                "Q0RG3b5Qs3T0TlfEYFvoqh6xDYn0m6z2zTiOdkYIrbKjHKUKmpx-Jo9cQnbV8Y6lOFrWE"
                "JeCzJkW4g31j-A9QSK7PdDdiAxp0Uf4Ec9taCZJMn--h5WW9-09Jbs_5qugNjJFesqwbN"
                "jEuxYnSJin61dmMyGmko_oWyg0IfXgaA_xwNj0rv6--StYK1hYtsJ5YwhcJmJCH9g5hXd"
                "6QJWja6CeN7BLaZxF43upUGOpjJmo6_mj8rsNwkN2lCi689sxWgpYvTL3pXiFTYZL6ZmN"
                "KYFRKXWE5QE6PZmoVdJ_zjIvaSaRz6EdqGftt-5FVBGUkOSmCFEz22o9l2xA0LvSmQhR7"
                "ioyCxK_D0UvUcUgfT8JbY4rqq7XH1lZ0Kb7hBUjsDRinVnq4bTq8gU7jHneZsyHKpZ46f"
                "wtkKk4HJxbP-wzXd49yW4AmmE4QljNFxkTcJf48H7LZlANTKEHgbCiLQqumzYstg4a-8c"
                "JkxIn__I4BPjKoZU4Fj0oWt2SrA448_b6D17o-8rHNaB9wVof5zfFpsfXwLnGF7aaB6Sr"
                "KBWP4rGH_TOUKGJTDEukAGLNBjG5C6ydQo6JmUhw_-SUwowts-HJRkSRrYpJ1S-GW1Vl5"
                "2BhKFUgqUH11Zn5-7OXaU3_qp5xI4cgjKhc9QazSCOvG2NHq99hlUPovWKxl79Anm0el0"
                "0tQUU6MgFdYY-1y2QQl7Hj-wQI5qLqhGAifs2CIbRAlXQVUzjrfSvs3Ku9h2fR81-Au16"
                "trlc66ajZqSOXLp6GVhtDG7kVI51BwoEupNlwxGBrorXrGK5YOSPp15Yy5MfFhBl68KdE"
                "n5-A-Ht49t7PPT8LyM0kVB8nF1V2axOcJ_8jqVzJattcZWV2FuHPX8O8UjrbtJuhtgJGp"
                "I071fWQy5xJb1zzoXXzRgNP57Un0XjtQHrhcrZHg8X8UA0eAlClcXddA4e4RjmvvGesmt"
                "v3G7mFkoEqnBj0vL2PKBVwSDI7OdF8KK1_1FEDtLsNycWZ9K3T4O8viOkOX6GLW3pMBDg"
                "_1z_Dtk3eWtkgu8CqLFE_GoFtsEhHhI8xAajVvW9-JELay4hfFANKu4icQNG8yYCrWpVE"
                "NHZ-8ktEwebwJesGkbbrisR11WH7jWcxINEdQPy0nqRrLZVlKAAI4AItAOmgxuOk7n7lf"
                "tRmuSVhUmi8U-lRfevKijUuJRkF-xHy7Ex60P1Ge1UDZfb33gYcLczH06FqhqElUyvyBG"
                "xL6kBovVCpP4dNJWvcKy59a7cDRm1V1QvqwdFcH8VtUNop3W230-PW46r8OKruNAx-JyY"
                "EZefvdXNRIxwe3xR8LB9M62xzwYeLMXeCC1dFhUaaWO9Ulzwx1OfjyncOICmV930GGpKk"
                "kF0gzcus2gO-BO8xsz8Gkj5AYEG4il5LMQLNCrHMF5LGO0VMimZFxBPGJlEo2CDVfl-qO"
                "41OZTZDSiC35DPBKxnDzIe3KIY5M3EoeAaO8Hqsrf5c6ExoLvMCjK3bTQ3R52nhj1rK6j"
                "SUvIUGggKod_xoZ-lPR3-McX_hPaT4GjrrTPFD_bBGDcfWvKv1co2nWiuGpROX5FBP1vm"
                "RkEXBPBclT1MUvAxlxkpcBXYf2F6z6kAZHlF_APjM64Fg7RnuPUmFg6h-PM_TZGQAB7cs"
                "k_6873pCgHOCeFwv6LAZ9K65Rn6MG4EmWitnWPLNuI-IXn4hPvYMqY-C64j4oofazuo5o"
                "CBHD5lfhjfSJgum5IEN5X0_9ebIGDSkRDpo4zaSez8T6kiNZhPJXiBvdBAH-ttnQKUNEm"
                "oJFAkp1vbCX8hzOGVPhwXa7ke48xe7o99m5EX-x7qIiKRgzyhktn--5SrpCmj5jyCspxq"
                "kptPkAi109eEyjAyP4Vj77BRpLstjv165cAP79L61euGVxyG-k"
            ),
        },
    }
    pk = load_fixture("privatekey_4.txt")
    pkparsed = _extract_pkey_key(pk)
    print(repr(pkparsed))
    assert pkparsed == expected


def test_ml_dsa_87() -> None:
    expected = {
        "key_file": None,
        "type": "ml-dsa",
        "alg": "ML-DSA-87",
        "jwk": {
            "kty": "AKP",
            "alg": "ML-DSA-87",
            "pub": (
                "BTH-WJhwN2w3yXkH2MebGt1k95g-xpUBmx1kX47Qzl_tfHkwYTcxSuNxq0BtlPlYVMmjf"
                "FxHdX8idoAuirEDHwcbDYuVW4gql8Hol7Ar5NsRrWh7wh6gtAvAqbZSmQNrse2xNNuNNt"
                "9N0bwe2ZSROnw888SNQ9llg4zkHzhjezWZravN3goLjqH55h7Yl-jPG_KhmjdGSm-tf3u"
                "J3xpSqmyFG4SQXPurUn_BDKeYg6TNI4ZDetHGVZ39yM_cnFnm-GxUi9X_k2S_I6MoMzkA"
                "B_FsnUy_n5Ywvg7xk81jikRlId1FO5-UXGiNjKvGP0cCsvpyqOhSVpTFtAH9lHyy_Hsre"
                "w_DBiXmqaR6j31JCMxRJH8C4u5OxipOAoTdcpZWSJDWKndx91gVyJk6gKIEw5-oiJrVhV"
                "MZ2Vo2EGnIlnH7E7BVKQQsVt6DZHVjXUb94RYqyGVNqGKcUT-0xTeqqLTuUE3JYVChgdv"
                "zASkcufOKyVNfVbVAD3pTPqoITJsjYIb9QIcwIP_MuwGs2kJcr0N9jpAZRmAWga76KB_z"
                "93G_1D6XGHd4JCSD8muz9EDFR2w6T3ffGcpJimnX-cPxlGOKqEwOfRJqVrbdvjsWbun4-"
                "5wbWRR2Zot7b0tN55GnNyNTAdcyk5WBJNMMvyf9n1jMdH3bCLfmcFc7gQioL2hzZhTKmK"
                "wRfUtuv5gLUw1ZIlHQAWSqP36F1_YhuFDGO02SkOMEdxluC5MkL7CQkV6Zrwx3mbFmcfy"
                "HIb7PknGDOJOowR9JyDhTTVb_kesvucirO8sMYnaJ--JW0LFjNKdfJf0mv9e2wOu7ezVn"
                "8lqzBfzE2lw8zEcF94kCgd80ZSOr7CUmPMYu693fEH-e-qZGq8V74m8NI6cFVmV9Cpn9E"
                "q_AaCp75TlvtFR6OZgNioZ4c9PAxf7Txm7NJHxg1VKbjnyBp8GkcRgdN_bpzs_bN6MIZe"
                "8_DKR5OtJXQltkiFGYN4dLfYuekKwNzcS-Ojg_T1uRjK_PU1eDd7BrkfypwDCTzTr9KA8"
                "3mmeOzDhZXKgG8VLBMmdpzUswgVp5JGBwVTqgmo_EaRfstHCzlU3eHskGZ0WndncciklW"
                "nTT_ZqOVunG5V4C1QLHBuTO-whhg9Bke0wBVCRgMJtn12zM7it_xSE9TEks0--xsFkHb8"
                "HS5afJ18qfw9UEiDFkxKhEEbWVB7_n1bV5gyS0F7URvvoRwdMLPsWmyDVtCIbwM9XVhx9"
                "j2gxK9I_HybuZc5Wgd7_GxfIPlYhYswr60j7V32hG6Qe74dBw0Mvbe6jzAviUwFRTD9Yd"
                "qu9mXRGF3UgWnWulVRbJYmKJQ4mJrSAgM7rpuIcfnW_Gxd0QO3aMhQ4CxC3E9rpA7tjZN"
                "o7tKhNdnCRLqNNeb7EiZ8yA-gLqzMfVE7h6aPoYaygO7i1_A7M0EVTUlPaTNH620QCgA8"
                "rnfGCNw4smYYQxpaOPjjlLSvDcQgfMTQWQ6pmg3zn986GU_wIFusbxnT_v5nh9MTSAPSS"
                "7aumPy4IBLQQlIAmaq1FCcwxGKaC_325y-dkFA2kT9WUGIDXRrWd3eAh2St6LGQXu8zed"
                "xOb2L-gDACcJKzCPb2srQIHj7Pvln-Yu_C5hkBRqXa6pKofw_e3NOsIXujBEgIw7Wvl_q"
                "tttsPIlBil5dlipRYX48quVcGLW3wMD8pcXFpqU-Z1qdx9Bi7pD2JY71b9ReWIKMeDpvj"
                "F0meQsKbsfNxuxAa3GYShCJvP9IdHd7VFTzjNAy2l5YsTH1CzKKMV-3IZyxlfVEWZNwKz"
                "F0Fbr9RDl1VMEzWeurUakQvSqC6UIPnSJ4kMQBjmRwMFIOBWTnCTFRfcc1zPs3rApzLMu"
                "xZl4Hv9BhzFjKeavKDggc1cYOtXPu4ywvWWvvxA3I7BQGarGQYkWb4oxxLm24LS86jEyM"
                "iQuFolG45G6CToxxlORaCiErPffhKbGFIVD5nFaL_CJ3beyG22ZoYFMSl5n3drnqUzkth"
                "JRfPIFVIyBJxO_4bIyv1vA_ZkIpmZw6tGYUs_YtC79AKROmQyTUEF1J2sA1CLe1TfD1Lp"
                "KZPnHHPXp8__HxTjB2DE4TcHgwhQzHUp7xe2HjRG_hIx91-h1ANT91vuZhrQMjbbHSWip"
                "cpa3bLuwRwUumF5p_e_2rT2rgnhgZY3SlNPZQvdC--9wrywI6Sge2Qo45v-NyE5PxOIHC"
                "CNl1jf-KiQwhdgWaLc7RvOGo5pExWOBjbJKABj7FEboWJjh0dN6ZXSuAkzv1k9y5hKFiE"
                "9R44YnRgxMwzdShbk3eGdeSLtiOqjOqd19XNk7FLslPbUmH1a6DuI5IUO6xSodtKl7LfW"
                "U0Vv_h-fC5C_p3C0V0ectsBqHu0TAYw4CxmjasEVZXp6-2fOmwR_ND_syxF4MrKNeqDCg"
                "OSV9PsXphEtLRGkEnHLv1xNXNiHqGZNS4XDkPS5q-_MqL_Jnkp5yn_eRteGwe1ECn7fBc"
                "Oi-S-2XoLWZutK1wsEoVRxRUq3zQOiqZ37XRzoWIwCf_aenVl_7tkgBWbjAIO9COFPDWX"
                "5CaOmoKq2Hsx7uqVD89wsLkvCWxoPZaHcyc01dS_4uVvcXDoeSAA2cySayJ52C9qusdxy"
                "inWqaK9016eSgqqqN9qlFFh7dmP0m3ZhFIgThu_2jsdhJ2QZ_MHrcTR2u8Qf0jvFIM3e9"
                "R-Q-LF7orL9iDWbAmg4w5G3y0BF7PkQxqLsINBwwxIAPT8OBvEpZY9B2tkOL9fqTNtJV5"
                "MxOoGzxoFjTUjXRWFpuZJ88teCrwawhZqblYTyK8eG8fc2cmbGHal_AaeY3sRyLIRoarS"
                "Z2ULu8IlHjrarL9Jj3dmqasxR0HqO8PdGpacL-tHVmRS0yTHluZXQAtPrxQ8xX7eyp3bC"
                "c5DAK7F9ySVR3-qDIwjQ_rTC4pP9Pf-oQJhlgZ_K4Cu2wwP5w6x7sSoSHYTBhPR3rz4Cc"
                "b9S826V9SSMg7HE1XIW6uauUfmOjy21A6iMStgcaIHmEU2BYnv7JpLWR7qpiddYj9JXYk"
                "fmb8w5qOZ94Hkodgn_KmlXPAUe8ES_AlT8H9BBN5zbEtlgwlyjzqgPrG8D4RXIe6pFMHO"
                "WRqTAkiRO3s9fS_RMjsqcRhvDC-FbVGeB87lEfY3uG2Ep6V5tbW_Qgwvano8YP4HdyG6K"
                "XBXdCxWVvU5kWccO9y0jRAmgHo3xJ68uxSpIPx6DGMA1pC-OmztDk8i53wxjKWbnUXrq2"
                "y_zngvXyRcBTMFFOzbA3EOqxmUUCihn58-Q2RUa9kzOfRjygV5wHHX-wlouKE1lrPr3Wh"
                "8Goaw2Jcd6ZqOUjorfYp2EIQTsGXrBIvt6PABDjKllHZXJozmrzYjTw5adqf3A4VpxLqk"
                "d02uzkVXBA7MiclqXc_JmCaqhLdUE-Gh5H93dGhlKEH9CYYQp7z_Zjsk5Sc5Xb3JOOMjq"
                "jSKS0r"
            ),
        },
    }
    pk = load_fixture("privatekey_5.txt")
    pkparsed = _extract_pkey_key(pk)
    print(repr(pkparsed))
    assert pkparsed == expected
