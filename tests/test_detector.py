from analyzer import detector, parser


def test_web_detection():
    lines = [
        "127.0.0.1 - - \"GET /index.php?id=1 UNION SELECT username FROM users HTTP/1.1\"",
        "127.0.0.1 - - \"GET /search?q=<script>alert(1)</script> HTTP/1.1\"",
    ]
    parsed = list(parser.parse_lines(lines))
    web = detector.detect_web_attacks(parsed)
    assert 'sqli' in web and len(web['sqli']) >= 1
    assert 'xss' in web and len(web['xss']) >= 1
