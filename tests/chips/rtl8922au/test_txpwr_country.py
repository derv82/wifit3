"""rtl8922au: the country in the EFUSE picks the TX power limits, the US without one."""
import pytest

from wifit3.chips.rtl8922au import txpwr
from wifit3.chips.rtl8922au.constants import RTW89_BAND_2G, RTW89_BAND_5G, RTW89_WW
from wifit3.chips.rtl8922au.transport import RTL8922AUTransport

ETSI, FCC, MKK = 1, 2, 3       # enum rtw89_regulation_type. core.h


@pytest.mark.parametrize("country_code, regd", [
    (b"US", FCC), (b"DE", ETSI), (b"JP", MKK), (b"00", FCC), (b"\xff\xff", FCC), (b"", FCC),
])
def test_the_efuse_country_picks_the_limits_and_us_without_one(country_code, regd, mocker):
    t = RTL8922AUTransport(mocker.Mock())
    t.country_code = country_code
    assert [txpwr._regd_get(t, band) for band in (RTW89_BAND_2G, RTW89_BAND_5G)] == [regd, regd]


def test_a_default_country_the_table_lacks_gives_the_worldwide_limits(mocker, monkeypatch):
    monkeypatch.setattr(txpwr, "DEFAULT_COUNTRY", b"00")
    assert txpwr._regd_get(RTL8922AUTransport(mocker.Mock()), RTW89_BAND_5G) == RTW89_WW
