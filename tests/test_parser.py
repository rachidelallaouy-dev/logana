import json
from analyzer import parser, report


def test_parse_line():
    line = 'Jan  1 12:00:00 host sshd[123]: Accepted password for user1 from 1.2.3.4 port 22 ssh2'
    parsed = parser.parse_line(line)
    assert parsed.get('msg').startswith('Accepted password')


def test_report_is_json_serializable():
    parsed = parser.parse_line('Jan  1 12:00:00 host sshd[123]: Failed password for root from 10.0.0.1 port 22 ssh2')
    rep = report.build_report({'failed': [parsed]}, 25)
    json.dumps(rep)
