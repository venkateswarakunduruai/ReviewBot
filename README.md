# Java ReviewBot

A Java-only static review prototype. GitHub Actions scans .java files on pushes to main and publishes a JSON-backed dashboard to GitHub Pages.

## Features
- Java compiler diagnostics (javac, annotation processing disabled)
- Heuristic checks for potential null dereferences, empty catch blocks, hardcoded secrets and concatenated SQL execution calls
- Findings include file, line, severity, reason and suggested fix

## Demo
examples/BuggyExample.java contains intentional bugs. The workflow scans it automatically.

## Run locally
Install Python 3 and JDK 21, then:
```bash
python scanner.py .
python -m http.server 8000
```
Open http://localhost:8000

## Deploy
Settings > Pages > Build and deployment > Source: GitHub Actions. Run Review and publish in Actions.

## Limitations
Rules are heuristic and may miss bugs or report false positives. Compiler errors may reflect missing dependencies or classpaths. This prototype does not use an LLM, automatically fix code, post PR comments or scan other repositories without installation. Do not publish private source or sensitive findings on public Pages. The Python file is the scanner implementation; only Java source files are reviewed.
