"""One JSON file for each alert. The program that watches and the page both read and write them."""
import json
import os
import pathlib


def read(file):
    return json.loads(pathlib.Path(file).read_text(encoding="utf-8"))


def write(file, result):
    """Another program sees either the old file or the new one, and never half of it."""
    new = pathlib.Path(file).with_suffix(".new")
    new.write_text(json.dumps(result, indent=1, ensure_ascii=False, default=str), encoding="utf-8")
    os.replace(new, file)
