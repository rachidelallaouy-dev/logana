import re
from typing import Iterable, Dict, List, Tuple
from collections import defaultdict, deque
from datetime import timedelta

AUTH_FAILED_RE = re.compile(r'Failed password for (invalid user )?(?P<user>[^\s]+) from (?P<ip>[\d\.]+)')
AUTH_SUCCESS_RE = re.compile(r'Accepted (?:password|publickey) for (?P<user>[^\s]+) from (?P<ip>[\d\.]+)')

# Web attack patterns (simple heuristics)
SQLI_RE = re.compile(r"(UNION\s+SELECT|SELECT\s+\*\s+FROM|\' or \'1\'='\'1|\" or \"1\"=\"1|--\s)", re.IGNORECASE)
XSS_RE = re.compile(r"(<script>|%3Cscript%3E|javascript:|onerror=|onload=)", re.IGNORECASE)
DIRTRAV_RE = re.compile(r"(\.{2}/|/etc/passwd|\.{2}\\)")
LFI_RE = re.compile(r"(\../|/etc/passwd|/proc/self/environ)")
RFI_RE = re.compile(r"(https?://[\w\./%_-]+)\.(php|asp|jsp)", re.IGNORECASE)
CMDINJ_RE = re.compile(r"(;\s*rm\s+-rf|\|\s*nc |`\$\(|\$\(|\>\&\d)", re.IGNORECASE)


def detect_auth_events(parsed_lines: Iterable[Dict[str, str]]) -> Dict[str, List[Dict]]:
    events = {
        'failed': [],
        'success': [],
        'root_attempts': [],
        'unknown_user': []
    }
    for entry in parsed_lines:
        msg = entry.get('msg', entry.get('raw', ''))
        if not msg:
            continue
        m = AUTH_FAILED_RE.search(msg)
        if m:
            rec = {**entry, **m.groupdict()}
            events['failed'].append(rec)
            if rec.get('user') == 'root':
                events['root_attempts'].append(rec)
            continue
        m = AUTH_SUCCESS_RE.search(msg)
        if m:
            events['success'].append({**entry, **m.groupdict()})
            continue
        if 'invalid user' in msg:
            parts = msg.split()
            if len(parts) >= 3:
                events['unknown_user'].append({**entry, 'user': parts[2]})
    return events


def detect_web_attacks(parsed_lines: Iterable[Dict[str, str]]) -> Dict[str, List[Dict]]:
    web_events = defaultdict(list)
    for entry in parsed_lines:
        msg = entry.get('msg', entry.get('raw', ''))
        if not msg:
            continue
        if SQLI_RE.search(msg):
            web_events['sqli'].append(entry)
        if XSS_RE.search(msg):
            web_events['xss'].append(entry)
        if DIRTRAV_RE.search(msg):
            web_events['dir_traversal'].append(entry)
        if LFI_RE.search(msg):
            web_events['lfi'].append(entry)
        if RFI_RE.search(msg):
            web_events['rfi'].append(entry)
        if CMDINJ_RE.search(msg):
            web_events['cmd_injection'].append(entry)
    return web_events


def detect_bruteforce(parsed_lines: Iterable[Dict[str, str]], window_seconds: int = 300, threshold: int = 5) -> Tuple[Dict[str, int], List[Dict]]:
    # Return (counts_by_ip, detected_events)
    counts = defaultdict(int)
    detected = []
    # For sliding window per IP, keep deque of timestamps per IP
    ip_windows = defaultdict(deque)
    for entry in parsed_lines:
        msg = entry.get('msg', entry.get('raw', ''))
        ts = entry.get('timestamp')
        if not msg or ts is None:
            continue
        m = AUTH_FAILED_RE.search(msg)
        if not m:
            continue
        ip = m.groupdict().get('ip')
        if not ip:
            continue
        ip_windows[ip].append(ts)
        # pop old
        while ip_windows[ip] and (ts - ip_windows[ip][0]).total_seconds() > window_seconds:
            ip_windows[ip].popleft()
        counts[ip] = max(counts[ip], len(ip_windows[ip]))
        if len(ip_windows[ip]) >= threshold:
            detected.append({**entry, 'ip': ip, 'attempts_window': len(ip_windows[ip])})
    return counts, detected
