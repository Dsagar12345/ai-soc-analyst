"""One JSON file for each alert. The program that watches and the page both read and write them."""
import json
import os
import pathlib
import secrets
import time
from datetime import datetime

from .logs import Event


def read(file):
    return json.loads(pathlib.Path(file).read_text(encoding="utf-8"))


def write(file, result):
    """Another program sees either the old file or the new one, and never half of it."""
    new = pathlib.Path(file).with_suffix(f".{secrets.token_hex(4)}.new")
    new.write_text(json.dumps(result, indent=1, ensure_ascii=False, default=str), encoding="utf-8")
    for patience in range(20, -1, -1):
        try:
            return os.replace(new, file)
        except PermissionError:             # Windows doesn't replace a file while somebody reads it
            if not patience:
                raise
            time.sleep(0.05)


def events(result):
    """What the address did, as it was saved together with an alert."""
    return [Event(**event | {"time": datetime.fromisoformat(event["time"])}) for event in result.get("events", [])]
