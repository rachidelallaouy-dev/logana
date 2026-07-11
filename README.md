# LogAnalyzer

Outil CLI pour analyser des journaux Linux/Kali et détecter des activités suspectes.

Fonctionnalités:
- Analyse de fichiers de journaux Linux classiques (`auth.log`, `syslog`, `kern.log`, Apache)
- Détection d’authentifications échouées / réussies
- Détection de brute-force par fenêtre temporelle
- Détection heuristique de web attacks (SQLi, XSS, LFI, RFI, traversal, command injection)
- Score de risque
- Export JSON, HTML, PDF et graphique PNG

Installation sur Kali/Linux:

```bash
cd /path/to/LogAnalyzer
python3 -m pip install -r requirements.txt
python3 -m pip install -e .
```

Utilisation:

```bash
loganalyzer --default -o reports/kali_report
loganalyzer -f /var/log/auth.log -o reports/auth_report
loganalyzer -d /var/log -o reports/logs_report --parallel
```

Structure:

- `analyzer/`: modules de parsing, détection, scoring et export
- `logs/`: exemples de logs
- `reports/`: rapports générés
- `tests/`: tests unitaires
