import re
from typing import Iterator, Dict
from datetime import datetime

LOG_LINE_RE = re.compile(r'^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<host>[^\s]+)\s+(?P<proc>[^:\[]+)(?:\[\d+\])?:\s+(?P<msg>.*)$')


def _parse_timestamp(month: str, day: str, timestr: str) -> datetime:
    year = datetime.now().year
    try:
        return datetime.strptime(f"{month} {day} {year} {timestr}", "%b %d %Y %H:%M:%S")
    except Exception:
        return datetime.now()


def parse_line(line: str) -> Dict[str, str]:
    m = LOG_LINE_RE.match(line.strip())
    if not m:
        return {"raw": line.strip()}
    gd = m.groupdict()
    gd["timestamp_str"] = f"{gd['month']} {gd['day']} {gd['time']}"
    gd["timestamp"] = _parse_timestamp(gd['month'], gd['day'], gd['time'])
    return gd


def parse_file(path: str) -> Iterator[Dict[str, str]]:
    with open(path, 'r', encoding='utf-8', errors='ignore') as f:
        for line in f:
            if line.strip():
                yield parse_line(line)


def parse_lines(lines) -> Iterator[Dict[str, str]]:
    for line in lines:
        yield parse_line(line)
