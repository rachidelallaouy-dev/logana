from typing import Dict, Optional


# Enhanced heuristic scoring: accepts auth events, optional bruteforce summary and web events
def compute_risk_score(events: Dict, bruteforce_summary: Optional[Dict[str, int]] = None, web_events: Optional[Dict[str, list]] = None) -> int:
    score = 0
    failed = len(events.get('failed', []))
    success = len(events.get('success', []))
    root = len(events.get('root_attempts', []))
    unknown = len(events.get('unknown_user', []))

    score += min(failed * 2, 40)
    score += min(root * 10, 30)
    score += min(unknown * 3, 20)
    if success > 0:
        score += 10

    # Bruteforce influence
    if bruteforce_summary:
        top_attempts = max(bruteforce_summary.values()) if bruteforce_summary else 0
        score += min(top_attempts * 2, 20)

    # Web events influence
    if web_events:
        web_count = sum(len(v) for v in web_events.values())
        score += min(web_count * 3, 30)

    score = max(0, min(100, score))
    return score


def risk_level(score: int) -> str:
    if score <= 20:
        return 'Faible'
    if score <= 50:
        return 'Moyen'
    if score <= 80:
        return 'Élevé'
    return 'Critique'
