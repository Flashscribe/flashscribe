#!/usr/bin/env python3
"""Writes the Parquet fixtures for S3 Select's tests (`pip install pyarrow`).

One file per compression codec, each with the same three records: integer,
text (with a null), decimal, timestamp, date, boolean and double columns, a
list, a struct and a map.

    python3 crates/fs-s3/src/select/testdata/gen_parquet.py
"""
import datetime as dt
import decimal
import os

import pyarrow as pa
import pyarrow.parquet as pq

HERE = os.path.dirname(os.path.abspath(__file__))

schema = pa.schema([
    ("id", pa.int64()),
    ("name", pa.string()),
    ("price", pa.decimal128(9, 2)),
    ("ts", pa.timestamp("ms", tz="UTC")),
    ("day", pa.date32()),
    ("flag", pa.bool_()),
    ("score", pa.float64()),
    ("tags", pa.list_(pa.string())),
    ("addr", pa.struct([("city", pa.string()), ("zip", pa.int32())])),
    ("attrs", pa.map_(pa.string(), pa.int64())),
])
utc = dt.timezone.utc
table = pa.table({
    "id": [1, 2, 3],
    "name": ["Ann", None, "Cy"],
    "price": [decimal.Decimal("12.50"), decimal.Decimal("-0.99"), decimal.Decimal("1000.00")],
    "ts": [dt.datetime(2024, 1, 2, 3, 4, 5, tzinfo=utc),
           dt.datetime(2024, 6, 30, 12, 0, 0, 250000, tzinfo=utc),
           dt.datetime(1999, 12, 31, 23, 59, 59, tzinfo=utc)],
    "day": [dt.date(2024, 1, 2), dt.date(2024, 6, 30), dt.date(1999, 12, 31)],
    "flag": [True, False, True],
    "score": [0.5, 2.25, -1.0],
    "tags": [["a", "b"], [], ["c"]],
    "addr": [{"city": "Paris", "zip": 75001}, {"city": "Rome", "zip": 100}, {"city": "Oslo", "zip": 150}],
    "attrs": [[("x", 1)], [("y", 2), ("z", 3)], []],
}, schema=schema)

for codec in ["snappy", "gzip", "zstd", "lz4", "brotli", "none"]:
    pq.write_table(table, os.path.join(HERE, f"people-{codec}.parquet"), compression=codec)
