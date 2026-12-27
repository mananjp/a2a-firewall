"""Every time that the models write by themselves has a time zone.

The database driver takes a time without one as local time, so on a server that is not set
to UTC all records would be hours off.
"""

from datetime import datetime

import pytest

from a2a_firewall.db.models import Base

COLUMNS = [
    pytest.param(default, id=f"{column}")
    for table in Base.metadata.tables.values()
    for column in table.columns
    for default in (column.default, column.onupdate)
    if default is not None and default.is_callable
]


@pytest.mark.parametrize("default", COLUMNS)
def test_generated_times_have_a_time_zone(default):
    value = default.arg(None)
    if isinstance(value, datetime):
        assert value.tzinfo is not None


def test_the_models_generate_times():
    assert sum(isinstance(p.values[0].arg(None), datetime) for p in COLUMNS) > 50
