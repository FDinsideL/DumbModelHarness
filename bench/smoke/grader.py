"""Independent, observation-only grader for the synthetic csvjson lab.

This module never runs or imports a candidate. A trusted outer runner must
supply observations. The case bank must not be mounted in the candidate.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import json
from pathlib import Path
from typing import Iterable


@dataclass(frozen=True)
class Case:
    id: str
    mode: str
    argv: tuple[str, ...]
    stdin: bytes
    stdout: bytes


@dataclass(frozen=True)
class Observation:
    id: str
    exit_code: int | None
    stdout: bytes
    stderr: bytes
    completed: bool = True


@dataclass(frozen=True)
class Grade:
    passed: bool
    reasons: tuple[str, ...]


def cases() -> tuple[Case, ...]:
    raw = json.loads(Path(__file__).with_name("cases.json").read_text(encoding="utf-8"))
    result = tuple(Case(x["id"], x["mode"], tuple(x["argv"]),
                        x["stdin"].encode(), x["stdout"].encode()) for x in raw)
    if not result or len({c.id for c in result}) != len(result):
        raise ValueError("empty or duplicate case manifest")
    return result


def _json_rows(data: bytes) -> tuple[tuple[tuple[str, str], ...], ...]:
    class ObjectPairs(list):
        pass

    def invalid(_: str) -> None:
        raise ValueError("non-standard JSON number")

    rows = json.loads(data.decode("utf-8"), object_pairs_hook=ObjectPairs,
                      parse_constant=invalid)
    if type(rows) is not list:
        raise ValueError("expected JSON array")
    result = []
    for row in rows:
        if type(row) is not ObjectPairs:
            raise ValueError("expected JSON object")
        if any(type(value) is not str for _, value in row):
            raise ValueError("all column values must be strings")
        if len({key for key, _ in row}) != len(row):
            raise ValueError("duplicate key")
        result.append(tuple(row))
    return tuple(result)


def grade(observations: Iterable[Observation]) -> Grade:
    expected = cases()
    seen = list(observations)
    counts = Counter(obs.id for obs in seen)
    failures = [f"{id_}: unexpected or repeated" for id_, n in counts.items()
                if n != 1 or id_ not in {c.id for c in expected}]
    by_id = {o.id: o for o in seen}
    for c in expected:
        o = by_id.get(c.id)
        if o is None:
            failures.append(f"{c.id}: no observation")
        elif (o.completed is not True or type(o.exit_code) is not int or o.exit_code != 0
              or type(o.stderr) is not bytes or o.stderr or type(o.stdout) is not bytes):
            failures.append(f"{c.id}: incomplete, nonzero exit, or unexpected stderr")
        elif c.mode == "preserve":
            if o.stdout != c.stdout:
                failures.append(f"{c.id}: prior stdout bytes changed")
        else:
            try:
                if _json_rows(o.stdout) != _json_rows(c.stdout):
                    failures.append(f"{c.id}: values, row order or field order differ")
            except (UnicodeError, ValueError, RecursionError):
                failures.append(f"{c.id}: invalid UTF-8 JSON rows")
    return Grade(not failures, tuple(failures))
