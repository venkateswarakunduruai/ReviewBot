# ReviewBot

A starter static code review dashboard. The scanner detects selected risky Python calls using AST parsing; it does not execute or automatically fix code. Findings are heuristics, not proof of vulnerabilities. This version does not use an LLM.

## Run locally
```bash
python scanner.py .
python -m http.server 8000
```
Open http://localhost:8000

## Publish
In Settings > Pages, select GitHub Actions as the source. Run the Review and publish workflow in Actions. The deployment URL appears in the deployment job.

## Scope
The workflow scans this repository on pushes to main. To review another repository, install a workflow there or configure a GitHub App with appropriate permissions. Never expose private source or sensitive findings on a public Pages site. Review reports before publishing.
