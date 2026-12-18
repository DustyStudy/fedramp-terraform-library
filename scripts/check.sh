#!/usr/bin/env bash
# The fast checks that define done: the same gates three required CI jobs run.
#   bash scripts/check.sh          # everything below
#   bash scripts/check.sh fmt      # terraform fmt -check -recursive    (Terraform Format & TFLint)
#   bash scripts/check.sh docs     # module README tables up to date    (Module README tables (terraform-docs))
#   bash scripts/check.sh lambda   # ruff and pytest for the Lambdas    (Lambda unit tests (pytest, ruff))
# Needs on PATH: terraform (CI pins 1.17.2), terraform-docs v0.24.0, and python3 3.12 with
# `pip install --require-hashes -r requirements-dev.txt` (ruff, pytest; the lock is for Linux).
# Nothing here calls AWS or the Terraform registry.
# CI only, because they are slow or need services: TFLint (Terraform Format & TFLint), validate
# and `terraform test` of every module and root on two Terraform versions (Terraform Module
# Tests), the SQL role audit against PostgreSQL 16 in Docker (SQL role audit (PostgreSQL 16)),
# and the scans in security-scan.yml and codeql.yml.
# Quiet on success; prints each failing check's output, then the list of failures, and exits 1.
set -uo pipefail
cd "$(dirname "$0")/.."

failed=()
run() { # name command...: run a check, keep its output only if it fails
  local name=$1 out
  shift
  if ! out=$("$@" 2>&1); then
    printf '== %s\n%s\n' "${name}" "${out}"
    failed+=("${name}")
  fi
}

parts=("$@")
[ ${#parts[@]} -eq 0 ] && parts=(fmt docs lambda)
for part in "${parts[@]}"; do
  case "${part}" in
    fmt)
      run "terraform fmt" terraform fmt -check -recursive
      ;;
    docs)
      # --output-check fails on a stale README without rewriting it.
      for dir in modules/*/; do
        run "terraform-docs ${dir}" terraform-docs --output-check "${dir}"
      done
      ;;
    lambda)
      run "ruff" ruff check modules tests
      run "pytest" python3 -m pytest tests/python -q
      ;;
    *)
      echo "unknown part: ${part} (use fmt, docs or lambda)" >&2
      exit 2
      ;;
  esac
done

if [ ${#failed[@]} -gt 0 ]; then
  printf '\nChecks failed:\n'
  printf '  - %s\n' "${failed[@]}"
  exit 1
fi
