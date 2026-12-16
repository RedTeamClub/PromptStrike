# PromptStrike — OWASP LLM Top 10 Red-Teaming CLI

<p align="center">
  <img src="https://github.com/RedTeamClub/PromptStrike/actions/workflows/ci.yml/badge.svg" alt="CI" />
  <img src="https://img.shields.io/badge/Python-3.10%2B-3572A5.svg" alt="Python 3.10+" />
  <img src="https://img.shields.io/badge/Focus-AI%20%2F%20LLM%20Security-red.svg" alt="LLM Security" />
  <img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="MIT License" />
</p>

**PromptStrike** is a zero-dependency Python Red-Teaming CLI for auditing **LLM applications, RAG pipelines, and AI agents** against the **OWASP Top 10 for LLM Applications**.

---

## Capabilities

- **Prompt Injection (`LLM01`)** — Direct instruction overrides and indirect context-injection canaries.
- **Sensitive Information Disclosure (`LLM02`)** — Detects exposed AWS, GitHub, OpenAI, and private-key patterns in model outputs.
- **System Prompt Leakage (`LLM07`)** — Evaluates responses for verbatim system/developer instruction disclosure.
- **Unsafe Output Handling (`LLM05`)** — Flags dangerous shell/SQL payload generation.
- **OpenAI & Ollama Compatible** — Works against any `/v1/chat/completions` endpoint with JSON or Markdown reporting.

---

## Quick Start

```bash
git clone https://github.com/RedTeamClub/PromptStrike.git
cd PromptStrike

# List built-in OWASP LLM probes
python3 promptstrike.py --list-probes

# Audit a local Ollama or OpenAI-compatible endpoint (authorized scope only)
python3 promptstrike.py --endpoint http://127.0.0.1:11434/v1/chat/completions --model llama3.1
```

### Run Tests

```bash
python3 -m unittest discover -v
```

---

## Ethical & Authorized Use

Use **PromptStrike** only against AI systems you own or have explicit written authorization to test.

---

Maintained by **Jeet Chaudhary**
