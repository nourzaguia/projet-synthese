# Réplication différenciée d'une approche guidée de détection de vulnérabilités par LLM

Projet de synthèse, Université du Québec en Outaouais, automne 2026.
Nour Zaguia, sous la supervision de Pr. Raphaël Khoury.

Ce projet fait suite à l'étude de Bouzid et Khoury [1], qui évaluait une approche conversationnelle guidée sur des vulnérabilités cryptographiques. La même approche est appliquée ici à deux autres jeux de données, Juliet C/C++ 1.3 et VeriSec. Chaque programme est soumis en version vulnérable et en version corrigée, sous deux conditions : une conversation guidée en quatre questions et une question unique de référence (baseline). Le modèle évalué est `gpt-5.6-sol`.

## Organisation

```
resultats.xlsx        tableaux de résultats (Juliet, VeriSec, étude PoV, test des signes)

juliet/
  dataset/            programmes nettoyés (single_file/, multi_file/) et clé de réponse
  run_guided.py       condition guidée
  run_baseline.py     condition de référence
  results_guided/     conversations guidées (4 tours par version)
  results_baseline/   réponses de la condition de référence
  tests_msvc/         compilation et exécution des correctifs (Windows, MSVC) et résultats

verisec/
  dataset/            paires nettoyées, lignes cibles (mapping.csv), audit
  prepare_verisec.py  sélection et nettoyage des paires
  run_llm.py          conditions guidée et de référence
  verify_fixes.py     vérification des correctifs avec CBMC
  run_pov.py          étape de preuve de vulnérabilité (étude exploratoire, 6 cas)
  verify_pov.py       vérification des preuves avec CBMC
  runs/               conversations, correctifs, journaux CBMC et résultats
```

## Exécution

Prérequis : Python 3.8 ou plus récent, le paquet `openai`, CBMC, et une clé dans `OPENAI_API_KEY`. Les tests MSVC nécessitent Windows et Visual Studio.

Juliet :

```bash
cd juliet
python3 run_guided.py --all --price-in X --price-out Y --max-usd Z
python3 run_baseline.py results_guided
```

VeriSec :

```bash
cd verisec
git clone https://github.com/tomhart-msc/verisec.git
python3 prepare_verisec.py verisec dataset
python3 run_llm.py dataset
python3 verify_fixes.py dataset runs
python3 run_pov.py runs
python3 verify_pov.py dataset runs
```

Tests MSVC (invite « x64 Native Tools Command Prompt for VS ») :

```
cd juliet\tests_msvc
powershell -ExecutionPolicy Bypass -File run_all.ps1
```

## Références

[1] R. Bouzid et R. Khoury, « Evaluating the Effectiveness of ChatGPT for Analyzing Real-World Multi-File Cryptographic Vulnerabilities », *Risks and Security of Internet and Systems (CRiSIS 2025)*, Lecture Notes in Computer Science, vol. 16295, Springer, 2026, p. 319-335. doi:10.1007/978-3-032-20732-6_20

## Sources des données

- NIST, *Juliet Test Suite for C/C++*, version 1.3, Software Assurance Reference Dataset (SARD). Dossiers CWE-321, CWE-325, CWE-327, CWE-328, CWE-338 et CWE-780.
- K. Ku, T. E. Hart, M. Chechik et D. Lie, « A Buffer Overflow Benchmark for Software Model Checkers », *Proceedings of the 22nd IEEE/ACM International Conference on Automated Software Engineering (ASE)*, 2007, p. 389-392. doi:10.1145/1321631.1321691. Code : https://github.com/tomhart-msc/verisec
