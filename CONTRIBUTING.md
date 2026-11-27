# Contributing to ConfigIQ & zkNetAudit

Thank you for your interest in contributing to **ConfigIQ & zkNetAudit**! We welcome contributions from researchers, network engineers, security auditors, and developers.

---

## 🛠 Development Workflow

### 1. Prerequisites
- **Python:** 3.10 or higher
- **Rust:** 1.80+ (if working on RISC Zero zkVM proofs in `research/zk-compliance/zk`)
- **Git**

### 2. Environment Setup
```bash
# Clone the repository
git clone https://github.com/Sivaguru-2008/network-compliance.git
cd network-compliance

# Create virtual environment
python -m venv .venv

# Activate virtual environment
# Windows:
.venv\Scripts\activate
# Linux / macOS:
source .venv/bin/activate

# Install core and development dependencies
pip install -r requirements.txt
pip install -r requirements-web.txt
pip install -r requirements-pdf.txt
```

### 3. Running the Test Suite
Before submitting any pull request, ensure all tests pass:
```bash
# Run full Pytest test suite (over 2,300+ tests)
pytest

# Run tests with short progress
pytest -q

# Run specific parser tests
pytest tests/test_parser_cisco_ios.py
pytest tests/test_parser_junos.py
```

### 4. Running the Web Application Locally
```bash
uvicorn auditor.web.app:app --reload --port 8000
```
Visit `http://localhost:8000` to interact with the audit dashboard, sample configuration lab, and remediation viewer.

---

## 📐 Architecture & Contribution Guidelines

### Adding Support for a New Vendor Parser
1. **Parser Implementation:** Create a new parser in `auditor/parsers/<vendor_name>.py`.
2. **Inheritance:** Inherit from `BaseParser` and implement the extraction methods.
3. **Normalization:** Normalize the raw configuration AST into `SecurityBaselineModel` in `auditor/models/baseline.py`.
4. **Registry Registration:** Register the parser inside `auditor/parsers/__init__.py`.
5. **Unit & Adversarial Tests:** Add comprehensive parser unit tests in `tests/test_parser_<vendor_name>.py`. Verify that ambiguous absence produces `Status.NEEDS_REVIEW` rather than false passes.

### Adding or Updating Compliance Framework Rules
1. Define the rule specification in YAML/JSON under `auditor/rules/`.
2. Map the control checks against the normalized fields of `SecurityBaselineModel`.
3. Provide exact configuration snippet extraction logic to preserve strict provenance.

---

## 🔒 Security & Code Standards

- **Air-Gapped Guarantee:** All parsers and compliance evaluators must execute 100% offline without network I/O.
- **Zero False-Pass Assurance:** Parsers must never report `PASS` when a security feature is absent, ambiguous, or disabled.
- **Formatting:** Code should conform to PEP 8. Format with `black` and `ruff`.
- **Commit Messages:** Use conventional commit messages: `feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `perf:`.

---

## 📄 Pull Request Process

1. Fork the repo and create your branch from `main`: `git checkout -b feature/my-new-feature`.
2. Write unit tests for new functionality.
3. Ensure the test suite passes with zero regressions.
4. Submit a Pull Request detailing the changes, vendor platforms covered, and test verification output.
