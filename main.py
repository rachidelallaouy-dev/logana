import argparse
import os
import sys
from analyzer import parser, detector, scorer, report, exporter
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor


DEFAULT_LOG_PATHS = [
    '/var/log/auth.log',
    '/var/log/syslog',
    '/var/log/kern.log',
    '/var/log/apache2/access.log',
    '/var/log/apache2/error.log',
]


def analyze_path(path: str, out_prefix: str = 'reports/report'):
    parsed = list(parser.parse_file(path))
    # detectors
    auth_events = detector.detect_auth_events(parsed)
    # for other detectors we need to re-parse (or reuse parsed list)
    parsed2 = list(parser.parse_file(path))
    web_events = detector.detect_web_attacks(parsed2)
    parsed3 = list(parser.parse_file(path))
    bf_counts, bf_detected = detector.detect_bruteforce(parsed3)

    score = scorer.compute_risk_score(auth_events, bruteforce_summary=bf_counts, web_events=web_events)
    rep = report.build_report({**auth_events, **web_events, 'bruteforce_detected': bf_detected}, score)
    exporter.export_json(rep, out_prefix + '.json')
    exporter.export_html(rep, out_prefix + '.html')
    exporter.export_graphs(rep, out_prefix + '.json')
    try:
        exporter.export_pdf(rep, out_prefix + '.pdf')
    except Exception:
        pass
    print('Analyse terminée')
    print(f"Résumé: failed={rep['summary']['total_failed']} success={rep['summary']['total_success']} risk={rep['summary']['risk_score']}")


def process_file_pair(pair):
    path, out = pair
    analyze_path(path, out)


def detect_default_logs():
    found = [p for p in DEFAULT_LOG_PATHS if os.path.exists(p)]
    return found


def main():
    ap = argparse.ArgumentParser(description='LogAnalyzer - Linux log analysis and threat detection CLI')
    ap.add_argument('-f', '--file', help='Single log file to analyze')
    ap.add_argument('-d', '--dir', help='Directory of log files to analyze')
    ap.add_argument('-o', '--out', help='Output prefix (without extension)', default='reports/report')
    ap.add_argument('-p', '--parallel', action='store_true', help='Process multiple files in parallel')
    ap.add_argument('--default', action='store_true', help='Analyze common Kali/Linux log paths automatically')
    args = ap.parse_args()

    if args.default:
        files = detect_default_logs()
        if not files:
            print('No common Linux log files were found.')
            return
        for path in files:
            out_prefix = str(Path(args.out).parent / Path(path).stem)
            analyze_path(path, out_prefix)
        return

    if not args.file and not args.dir:
        ap.error('Require either --file, --dir, or --default')
    if args.file:
        analyze_path(args.file, args.out)
        return
    p = Path(args.dir)
    files = [str(x) for x in p.iterdir() if x.is_file()]
    pairs = []
    for f in files:
        name = Path(f).stem
        outp = str(Path(args.out).parent / f"{name}_report")
        pairs.append((f, outp))
    if args.parallel:
        with ThreadPoolExecutor() as ex:
            ex.map(process_file_pair, pairs)
    else:
        for pair in pairs:
            process_file_pair(pair)


if __name__ == '__main__':
    main()
