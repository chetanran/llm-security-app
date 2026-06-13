# LLM Security Demo Platform

Hands-on demos of the [OWASP Top 10 for LLM Applications](https://owasp.org/www-project-top-10-for-large-language-model-applications/). Each vulnerability runs as a FastAPI microservice with two live endpoints — **vulnerable** and **mitigated** — so you can send the same attack to both and see the difference in real time. No redeployment needed; both modes run simultaneously.

> Attacks work through **structural vulnerabilities**, not by relying on model safety filters failing.

---

## Scenarios

| # | Service | OWASP | Vulnerability | Status |
|---|---|---|---|---|
| LLM01·1 | `prompt-injection` | LLM01 | Direct injection — social engineering extracts embedded config | ✅ |
| LLM01·2 | `prompt-injection` | LLM01 | Indirect injection — override instructions hidden in a document | ✅ |
| LLM02·1 | `data-leakage` | LLM02 | System prompt extraction — secrets leaked from over-permissive prompt | ✅ |
| LLM02·2 | `data-leakage` | LLM02 | PII disclosure — full customer record loaded into LLM context | ✅ |
| LLM05·1 | `output-handler` | LLM05 | XSS via HTML rendering — raw LLM output executed in browser | ✅ |
| LLM05·2 | `output-handler` | LLM05 | Indirect XSS — attacker payload in quoted feedback fires on render | ✅ |
| — | `rag-service` | LLM04+LLM09 | Data poisoning in RAG index + overreliance on hallucinated citations | 🔜 |
| — | `system-prompt` | LLM07 | System prompt leakage | 🔜 |
| — | `agent-service` | LLM06+LLM08 | Excessive agency via unrestricted tool calls | 🔜 |
| — | `dos-service` | LLM10 | Unbounded token consumption | 🔜 |
| — | `supply-chain` | LLM03 | Vulnerable/outdated LLM plugin | 🔜 |

---

## Quick Start

**Prerequisites:** Docker, Docker Compose, an Azure OpenAI resource (GPT-4o deployment).

```bash
cp env.example .env          # fill in AZURE_OPENAI_ENDPOINT, API_KEY, DEPLOYMENT
docker-compose up --build
```

| URL | What |
|---|---|
| http://localhost:8501 | Streamlit dashboard — pick a scenario, run the attack |
| http://localhost:8000 | Gateway — direct API access at `/api/{service}/{path}` |

---

## How It Works

```
Dashboard :8501
    └── Gateway :8000  (/api/{service}/{path})
          ├── prompt-injection :8001   (LLM01)
          ├── data-leakage     :8002   (LLM02)
          └── output-handler   :8003   (LLM05)
                    └── Azure OpenAI (GPT-4o)
```

Each service exposes two endpoints on the same container:
- `POST /vulnerable/<action>` — exploitable implementation
- `POST /secure/<action>` — mitigated, returns `mitigations_applied` list in the response

---

## Tech Stack

Python 3.12 · FastAPI · Streamlit · Azure OpenAI (GPT-4o) · Docker

Auth: Managed Identity in production, API key for local dev.

---

## Azure DevOps Pipeline

The repository includes an ADO pipeline at `ado/pipelines/build.yml` that builds and pushes Docker images for all services:
- `gateway`, `prompt-injection`, `data-leakage`, `output-handler`, `dashboard`
- image tags use an auto-incremented version format like `v1.0`, `v1.1`, etc.

After each image build, the pipeline runs `Trivy` image scans for HIGH/CRITICAL vulnerabilities and fails the job if any are found.

A second pipeline stage runs repository security checks:
- `semgrep` for source-level SAST on `services/` and `shared/`
- `bandit` for Python security analysis
- `pip-audit` for dependency SCA across all service `requirements.txt` files

---


