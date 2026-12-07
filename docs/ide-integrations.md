# IDE & CI/CD Security Integrations (SARIF 2.1.0)

`argv-guard` outputs standard **SARIF 2.1.0** (`--format sarif`), enabling native inline diagnostics across editors and CI platforms.

## 1. VS Code (SARIF Viewer)

1. Install the **Microsoft SARIF Viewer** extension (`ms-sarifvscode.sarif-viewer`).
2. Generate a SARIF report from your workspace root:
   ```sh
   argv-guard scan . --reachable-only --check-prompts --format sarif --output argv-guard.sarif
   ```
3. Open `argv-guard.sarif` in VS Code to jump directly to each flagged MCP tool, taint source, and remediation hint.

Optional `.vscode/tasks.json` task:
```json
{
  "version": "2.0.0",
  "tasks": [
    {
      "label": "argv-guard: Scan MCP Server (SARIF)",
      "type": "shell",
      "command": "argv-guard scan . --reachable-only --check-prompts --format sarif --output argv-guard.sarif",
      "problemMatcher": []
    }
  ]
}
```

## 2. JetBrains IDEs / Qodana

JetBrains IDEs (IntelliJ IDEA, Rider, PyCharm, GoLand, RustRover, WebStorm) support SARIF imports via **Problems → Import SARIF** or Qodana's SARIF ingestion:

```sh
argv-guard scan . --reachable-only --check-prompts --format sarif --output qodana.sarif.json
```

## 3. GitLab CI SAST

Add a job in `.gitlab-ci.yml` that runs `argv-guard` and uploads the SARIF report as an artifact:

```yaml
argv-guard-sast:
  image: python:3.12-slim
  stage: test
  script:
    - pip install argv-guard
    - argv-guard scan . --reachable-only --check-prompts --format sarif --output gl-sast-report.sarif --strict
    - argv-guard audit-surface . --format markdown --output blast-radius.md
  artifacts:
    when: always
    paths:
      - gl-sast-report.sarif
      - blast-radius.md
```
