# 🚀 Project 2: "Superhuman" AI Security Gateway

This project, part of the "10 Superhuman-Level Projects" strategy, is a production-grade, containerized security proxy built with Python (FastAPI) and Docker. It is designed to sit between an organization's users and any Large Language Model (LLM) like Claude, GPT, or Llama.

This gateway solves one of the single greatest business fears in adopting Generative AI: **Security, Data Loss, and Compliance.** It intercepts and analyzes every prompt and response, acting as a "Guardia de IA" (AI Guard) to protect the enterprise.

## 🛡️ Key Features: The Multi-Layered Defense Chain

This gateway implements a robust, "defense-in-depth" security chain to analyze all traffic.

### 1. Ingress Security (User Threats)
Scans all incoming user prompts *before* they hit the LLM.

* **Intelligent Language-Based Routing:** Detects the prompt's language (`langdetect`).
* **"Default-Strict" Policy:**
    * **Spanish:** Routes to a high-speed `BanSubstrings` list for known attack phrases.
    * **English (and all other languages):** Routes by default to a more powerful, ML-based `PromptInjection` scanner to detect complex prompt-hijacking attacks.

### 2. Egress Security (LLM Threats & Data Loss)
Scans all LLM responses *before* they are returned to the user.

* **PII (Data Loss Prevention):** Uses the `Sensitive` (Presidio) scanner to find and **automatically redact** sensitive PII (e.g., `<EMAIL_ADDRESS>`, `<PHONE_NUMBER>`, `<PERSON>`) to prevent accidental data leaks.
* **Toxicity & Content Guardrail:** Uses a `Toxicity` model to analyze the LLM's response for harmful, hateful, or toxic content. If detected, the response is **blocked with a `403`**, enforcing company policy and brand safety.

## 🛠️ Core Architecture & Technologies

* **Framework:** FastAPI (Python 3.12)
* **Server:** Uvicorn
* **Core Security:** `llm-guard` (PromptInjection, Sensitive, Toxicity, BanSubstrings)
* **Language Detection:** `langdetect`
* **HTTP Client:** `httpx` (for high-performance async API calls)
* **Containerization:** **Docker**
* **Secret Management:** **Secure Environment Variable Injection** (via `docker run -e`), the industry-standard method.

## 🐳 How to Run (Production via Docker)

This project is designed to run as a fully isolated, containerized microservice.

### Prerequisites
* Docker Desktop (or Docker Engine) installed and running.
* An LLM API Key (e.g., from Anthropic).

### 1. Prepare the Environment
1.  Clone this repository.
2.  Create a `.env` file in the root directory. **Ensure your key has NO quotes.**

    ```ini
    ANTHROPIC_API_KEY=sk-ant-xxxxxxxxxxxxxxx
    ```

### 2. Build the Docker Image
This command builds the `llm-gateway` image. During this step, all required AI models (approx. 1-2 GB) are **pre-downloaded and baked into the image**. This guarantees a blazing-fast, sub-second startup time in a production environment.

```bash
docker build -t llm-gateway .