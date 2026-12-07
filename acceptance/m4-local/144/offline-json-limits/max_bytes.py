"""Measure four valid JSON documents at the public byte ceiling."""
import json
from pathlib import Path
from time import perf_counter

from fuzzy1337.openapi import DecodeApiDocument, MAX_OPENAPI_BYTES

prefix = '{"openapi":"3.1.0","paths":{},"x-text":"'
suffix = '"}'
measurements = []
for name, encoded, decoded in (
    ("plain", "a", "a"),
    ("punctuation", "[", "["),
    ("escaped-quote", '\\"', '"'),
    ("multibyte", "ы", "ы"),
):
    length = (MAX_OPENAPI_BYTES - len(prefix + suffix)) // len(encoded.encode())
    document = prefix + encoded * length + suffix
    start = perf_counter()
    result = DecodeApiDocument(document)[0]
    elapsed = round((perf_counter() - start) * 1000, 1)
    assert result["x-text"] == decoded * length
    assert len(document.encode()) == MAX_OPENAPI_BYTES
    measurements.append({"content": name, "utf8_bytes": MAX_OPENAPI_BYTES, "elapsed_ms": elapsed})
Path('_build/acceptance/max-byte-inputs.json').write_text(json.dumps(measurements, indent=2) + '\n')
