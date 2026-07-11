from analyzer import detector, parser
from datetime import datetime, timedelta


def make_failed(ip, t):
    return f"Jan  1 {t.strftime('%H:%M:%S')} host sshd[123]: Failed password for invalid user admin from {ip} port 22 ssh2"


def test_bruteforce_window():
    base = datetime.now()
    lines = []
    for i in range(6):
        t = base + timedelta(seconds=i*10)
        lines.append(make_failed('1.2.3.4', t))
    parsed = list(parser.parse_lines(lines))
    counts, detected = detector.detect_bruteforce(parsed, window_seconds=60, threshold=5)
    assert counts.get('1.2.3.4', 0) >= 5
    assert len(detected) >= 1
