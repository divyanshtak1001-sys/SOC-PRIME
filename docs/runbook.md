# SOC Prime — Operational Runbook

## Local Development Setup

### 1. Prerequisites
- Python 3.11+
- Git
- Virtual environment (`venv`)

### 2. Initial Setup
```bash
# Create virtual environment
python3 -m venv .venv

# Activate virtual environment
source .venv/bin/activate  # On Linux/macOS
# or .venv\Scripts\activate on Windows

# Install pinned dependencies
pip install -r requirements-dev.txt

# Copy environment template
cp .env.example .env
```

### 3. Running Quality Checks
```bash
# Run Ruff linting
ruff check .

# Run Ruff format check
ruff format --check .

# Run Mypy static type analysis
mypy trace_soc api tests

# Run pytest test suite with coverage
pytest --cov=trace_soc --cov=api --cov-report=term-missing
```

### 4. Running the Backend Server
```bash
uvicorn api.main:app --host 127.0.0.1 --port 8000 --reload
```

## Lab VM Operations

1. **VM Configuration:** Windows 11 isolated VM on a host-only virtual adapter.
2. **Collector Execution:** Run the PowerShell collector script as an administrator/Event Log Reader service on the VM.
3. **Verification:** Confirm events arrive at `http://<host-only-ip>:8000/api/v1/ingest/events` with valid bearer token.
