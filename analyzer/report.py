import json
from datetime import datetime
from typing import Dict, Any


def _make_serializable(value: Any) -> Any:
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, dict):
        return {str(k): _make_serializable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_make_serializable(v) for v in value]
    return value


def build_report(events: Dict[str, Any], score: int) -> Dict[str, Any]:
    report = {
        'summary': {
            'total_failed': len(events.get('failed', [])),
            'total_success': len(events.get('success', [])),
            'root_attempts': len(events.get('root_attempts', [])),
            'unknown_user': len(events.get('unknown_user', [])),
            'risk_score': score
        },
        'events': _make_serializable(events)
    }
    return report


def write_json(report: Dict[str, Any], path: str):
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(_make_serializable(report), f, ensure_ascii=False, indent=2)
