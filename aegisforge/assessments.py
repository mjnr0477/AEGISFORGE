"""Evidence-led, scope-bound assessment planning and offline financial-flow checks.

This module deliberately does not probe remote targets, execute payloads, move funds,
submit trades, or control devices. It turns an explicit authorization manifest into
a tailored human-reviewed test plan and analyzes locally supplied CSV evidence.
"""
from __future__ import annotations

import csv
import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, asdict
from datetime import datetime
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
MAX_FINANCIAL_CSV_BYTES = 20_000_000
MAX_FINANCIAL_CSV_ROWS = 250_000

TARGETS: dict[str, dict[str, Any]] = {
    "web_app": {
        "label": "Web application",
        "focus": ["identity and session boundaries", "input handling", "authorization", "security headers", "business workflows"],
        "tests": [
            ("WEB-01", "Authentication and session controls", "Review login, recovery, MFA, session expiry and logout behaviour.", "configuration_review"),
            ("WEB-02", "Authorization boundaries", "Verify every sensitive action checks ownership and role on the server.", "source_and_sandbox_review"),
            ("WEB-03", "Input and output handling", "Trace untrusted input into queries, commands, templates and browser sinks.", "source_review"),
            ("WEB-04", "Business-logic invariants", "Test price, quantity, ownership, limits and state transitions in a test environment.", "sandbox_test"),
            ("WEB-05", "Deployment exposure", "Review TLS, security headers, debug settings, CORS and secret handling.", "configuration_review"),
        ],
    },
    "api": {
        "label": "API service",
        "focus": ["authentication", "object-level authorization", "schema validation", "rate and resource limits", "replay protection"],
        "tests": [
            ("API-01", "Object-level authorization", "Check that callers can access only objects they are entitled to access.", "source_and_sandbox_review"),
            ("API-02", "Request validation", "Check type, range, size, enum and state validation for every input.", "source_review"),
            ("API-03", "Replay and idempotency", "Verify duplicate requests cannot repeat sensitive operations.", "sandbox_test"),
            ("API-04", "Abuse and resource limits", "Review quotas, pagination, expensive operations and rate limiting.", "configuration_review"),
        ],
    },
    "banking_system": {
        "label": "Banking or core-ledger system",
        "focus": ["ledger integrity", "authorization and maker-checker controls", "reconciliation", "idempotency", "auditability"],
        "tests": [
            ("FIN-01", "Double-entry invariants", "Verify each posted journal balances by currency and accounting period.", "read_only_ledger_review"),
            ("FIN-02", "Transaction lifecycle", "Check permitted state transitions, reversal rules and immutable posted entries.", "source_and_sandbox_review"),
            ("FIN-03", "Separation of duties", "Review maker-checker, privileged access and emergency override trails.", "access_review"),
            ("FIN-04", "Idempotency and replay", "Check duplicate submission handling using synthetic transactions in a test environment.", "sandbox_test"),
            ("FIN-05", "Reconciliation completeness", "Compare independently generated ledger, settlement and statement totals.", "read_only_reconciliation"),
            ("FIN-06", "Audit evidence", "Verify approvals, actor, timestamp, source and correlation identifiers are retained.", "log_review"),
        ],
    },
    "payment_flow": {
        "label": "Payment or cash-flow system",
        "focus": ["amount and currency integrity", "fees", "duplicate processing", "settlement/reversal", "webhook authenticity"],
        "tests": [
            ("PAY-01", "Amount and currency integrity", "Trace amount/currency from request through quote, authorization, posting and settlement.", "source_and_sandbox_review"),
            ("PAY-02", "Fee and rounding rules", "Verify fee bounds, decimal precision, rounding and currency exponent handling.", "source_and_sandbox_review"),
            ("PAY-03", "Duplicate payment prevention", "Verify idempotency across retries, timeouts and webhook redelivery.", "sandbox_test"),
            ("PAY-04", "Settlement and reversal", "Reconcile capture, settlement, refund, chargeback and reversal states.", "read_only_reconciliation"),
            ("PAY-05", "Webhook trust", "Verify signatures over raw payloads, replay windows and event ordering.", "source_and_configuration_review"),
        ],
    },
    "crypto_exchange": {
        "label": "Cryptocurrency exchange or wallet service",
        "focus": ["key custody", "withdrawal authorization", "ledger/chain reconciliation", "nonce and replay handling", "hot/cold wallet controls"],
        "tests": [
            ("CRY-01", "Key custody boundary", "Review signing-key storage, access separation, rotation and recovery procedures.", "architecture_and_access_review"),
            ("CRY-02", "Withdrawal workflow", "Test approval thresholds, destination allowlists, delays and cancellation in a sandbox.", "sandbox_test"),
            ("CRY-03", "Ledger-to-chain reconciliation", "Compare internal liabilities and movements with independently sourced chain records.", "read_only_reconciliation"),
            ("CRY-04", "Nonce and replay protection", "Review nonce uniqueness, chain/network binding and duplicate broadcast handling.", "source_and_sandbox_review"),
            ("CRY-05", "Hot-wallet exposure", "Review limits, monitoring, pause controls and incident procedures.", "configuration_and_process_review"),
        ],
    },
    "smart_contract": {
        "label": "Blockchain smart contract",
        "focus": ["access control", "external calls", "reentrancy", "arithmetic and precision", "upgrade and pause authority"],
        "tests": [
            ("SC-01", "Access-control invariants", "Review privileged functions, role administration and initializer protection.", "source_review"),
            ("SC-02", "External-call ordering", "Review reentrancy protection and state updates around external calls.", "source_review"),
            ("SC-03", "Arithmetic and token assumptions", "Check precision, rounding, decimals, unchecked arithmetic and token return behaviour.", "source_and_unit_test_review"),
            ("SC-04", "Upgrade and emergency controls", "Review proxy implementation, timelocks, pause and recovery powers.", "source_and_configuration_review"),
            ("SC-05", "Economic invariants", "Fuzz and formally test supply, solvency, share-price and withdrawal invariants on a local fork or test chain.", "isolated_test_environment"),
        ],
    },
    "broker": {
        "label": "Brokerage or trading platform",
        "focus": ["order lifecycle", "account segregation", "price/quantity integrity", "risk controls", "audit and reconciliation"],
        "tests": [
            ("BRK-01", "Order-state integrity", "Verify valid order transitions, cancellation races and partial-fill handling.", "sandbox_test"),
            ("BRK-02", "Account and portfolio isolation", "Review tenant, account and beneficial-owner authorization boundaries.", "source_and_access_review"),
            ("BRK-03", "Price and quantity precision", "Check tick size, lot size, decimal precision and stale-quote handling.", "source_and_sandbox_review"),
            ("BRK-04", "Pre-trade risk controls", "Verify position, credit, exposure and market-state limits fail closed.", "sandbox_test"),
            ("BRK-05", "Execution reconciliation", "Reconcile orders, fills, fees, cash and positions using read-only exports.", "read_only_reconciliation"),
        ],
    },
    "server": {
        "label": "Server or operating system",
        "focus": ["identity and privilege", "patch/configuration posture", "service exposure", "logging", "backup and recovery"],
        "tests": [
            ("SYS-01", "Privilege boundaries", "Review users, groups, service identities and least-privilege configuration.", "local_configuration_review"),
            ("SYS-02", "Service configuration", "Review installed services, listening-service inventory and secure defaults on the owned host.", "local_inventory"),
            ("SYS-03", "Patch and lifecycle posture", "Compare installed versions with the organization's approved patch baseline.", "local_inventory"),
            ("SYS-04", "Logging and recovery", "Check audit coverage, protected logs, backup integrity and restore exercises.", "configuration_and_process_review"),
        ],
    },
    "network_device": {
        "label": "Network appliance",
        "focus": ["management-plane exposure", "configuration integrity", "firmware lifecycle", "segmentation", "recovery"],
        "tests": [
            ("NET-01", "Management-plane boundary", "Review management access paths, identities, MFA and trusted admin networks.", "configuration_review"),
            ("NET-02", "Configuration posture", "Compare a supplied configuration export to an approved baseline.", "offline_configuration_review"),
            ("NET-03", "Firmware and support lifecycle", "Record model/firmware and compare against vendor support advisories.", "inventory_review"),
            ("NET-04", "Segmentation and recovery", "Review permitted network paths and tested configuration rollback procedures.", "architecture_review"),
        ],
    },
    "iot_device": {
        "label": "IoT or embedded device",
        "focus": ["firmware trust", "interfaces", "update security", "credentials", "safety constraints"],
        "tests": [
            ("IOT-01", "Firmware provenance", "Review secure boot, firmware signing, update verification and rollback policy.", "firmware_review"),
            ("IOT-02", "Interface inventory", "Document exposed radios, ports, local protocols and trust boundaries.", "authorized_inventory"),
            ("IOT-03", "Credential lifecycle", "Review default credentials, provisioning, storage and rotation.", "configuration_review"),
            ("IOT-04", "Safety and fail-safe behaviour", "Validate safe states and recovery using manufacturer-approved test procedures.", "controlled_lab_test"),
        ],
    },
    "robot": {
        "label": "Robot or industrial controller",
        "focus": ["safety functions", "command authorization", "sensor integrity", "control network separation", "fail-safe operation"],
        "tests": [
            ("ROB-01", "Safety boundary", "Map safety-rated controls and verify tests cannot bypass protective functions.", "manufacturer_approved_lab_test"),
            ("ROB-02", "Command authorization", "Review who can issue commands and how commands are authenticated and logged.", "architecture_and_access_review"),
            ("ROB-03", "Sensor and state integrity", "Review sensor plausibility checks, stale data handling and fault detection.", "controlled_lab_test"),
            ("ROB-04", "Control-network separation", "Review separation between business IT, operator stations and control networks.", "architecture_review"),
        ],
    },
    "unknown": {
        "label": "Unclassified target",
        "focus": ["ownership", "purpose", "interfaces", "data handled", "safety and trust boundaries"],
        "tests": [
            ("GEN-01", "Identify the system", "Collect vendor/model, software version, purpose and responsible owner.", "passive_inventory"),
            ("GEN-02", "Map interfaces", "Document only interfaces supplied by the owner or visible in an authorized inventory.", "passive_inventory"),
            ("GEN-03", "Classify impact", "Identify data sensitivity, financial impact, safety impact and recovery requirements.", "owner_interview"),
            ("GEN-04", "Establish safe test conditions", "Agree scope, exclusions, test window, rollback and emergency contact before active testing.", "authorization_gate"),
        ],
    },
}

ALIASES = {
    "transaction_id": {"transaction_id", "txn_id", "tx_id", "payment_id", "id"},
    "reference": {"reference", "reference_id", "external_reference", "idempotency_key", "client_reference"},
    "status": {"status", "state", "transaction_status", "payment_status"},
    "amount": {"amount", "gross_amount", "transaction_amount", "value"},
    "currency": {"currency", "currency_code", "ccy"},
    "fee": {"fee", "fees", "transaction_fee", "commission"},
    "created_at": {"created_at", "created", "initiated_at", "timestamp", "requested_at"},
    "processed_at": {"processed_at", "settled_at", "completed_at", "posted_at"},
    "debit": {"debit", "debit_amount"},
    "credit": {"credit", "credit_amount"},
    "journal_id": {"journal_id", "batch_id", "entry_group", "transaction_id", "txn_id"},
}

def _normalise_header(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", value.strip().lower()).strip("_")

def _parse_decimal(value: str) -> Decimal | None:
    text = value.strip().replace(" ", "")
    if not text:
        return None
    if re.fullmatch(r"-?\d{1,3}(,\d{3})+(\.\d+)?", text):
        text = text.replace(",", "")
    try:
        number = Decimal(text)
        return number if number.is_finite() else None
    except InvalidOperation:
        return None

def _parse_time(value: str) -> datetime | None:
    text = value.strip()
    if not text:
        return None
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None

def _field_map(headers: list[str]) -> dict[str, str]:
    normalised = {_normalise_header(item): item for item in headers}
    result: dict[str, str] = {}
    for canonical, aliases in ALIASES.items():
        for alias in sorted(aliases):
            if alias in normalised:
                result[canonical] = normalised[alias]
                break
    return result

def audit_financial_csv(path: str | Path) -> dict[str, Any]:
    """Audit a locally supplied transaction/ledger export without changing it."""
    source = Path(path).expanduser()
    if not source.exists() or not source.is_file():
        raise FileNotFoundError(f"financial export not found: {source}")
    if source.stat().st_size > MAX_FINANCIAL_CSV_BYTES:
        raise ValueError(f"financial export exceeds {MAX_FINANCIAL_CSV_BYTES} bytes")
    findings: list[dict[str, Any]] = []
    with source.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames:
            raise ValueError("CSV must contain a header row")
        fields = _field_map(list(reader.fieldnames))
        rows = []
        for row in reader:
            if len(rows) >= MAX_FINANCIAL_CSV_ROWS:
                raise ValueError(f"financial export exceeds {MAX_FINANCIAL_CSV_ROWS} data rows")
            rows.append(row)

    def add(code: str, severity: str, row: int, title: str, detail: str, recommendation: str) -> None:
        findings.append({
            "code": code, "severity": severity, "row": row,
            "title": title, "detail": detail, "recommendation": recommendation,
        })

    if not rows:
        add("LEDGER-000", "info", 0, "No transaction rows", "The CSV contains headers but no data rows.", "Supply a representative export.")
    if "transaction_id" not in fields and "reference" not in fields:
        add("LEDGER-001", "high", 1, "No transaction identity field", "Neither a transaction ID nor reference column was recognized.", "Include a stable transaction ID and an idempotency or external reference.")
    for required in ("amount", "currency", "status"):
        if required not in fields:
            add("LEDGER-017", "medium", 1, f"Missing {required} evidence column", f"No recognized {required} column was found, so related integrity checks cannot run.", f"Include a {required} field or document why it is not applicable.")

    ids: dict[str, list[int]] = defaultdict(list)
    refs: dict[tuple[str, str, str], list[int]] = defaultdict(list)
    grouped: dict[str, dict[str, Decimal]] = defaultdict(lambda: {"debit": Decimal("0"), "credit": Decimal("0")})
    grouped_currency: dict[str, set[str]] = defaultdict(set)
    for index, row in enumerate(rows, start=2):
        txid = (row.get(fields.get("transaction_id", ""), "") or "").strip()
        reference = (row.get(fields.get("reference", ""), "") or "").strip()
        status = (row.get(fields.get("status", ""), "") or "").strip().lower()
        currency = (row.get(fields.get("currency", ""), "") or "").strip().upper()
        amount_raw = (row.get(fields.get("amount", ""), "") or "").strip()
        fee_raw = (row.get(fields.get("fee", ""), "") or "").strip()
        created_raw = (row.get(fields.get("created_at", ""), "") or "").strip()
        processed_raw = (row.get(fields.get("processed_at", ""), "") or "").strip()
        amount = _parse_decimal(amount_raw) if amount_raw else None
        fee = _parse_decimal(fee_raw) if fee_raw else None

        if ("transaction_id" in fields or "reference" in fields) and not txid and not reference:
            add("LEDGER-018", "medium", index, "Missing transaction identity", "The row has neither a transaction ID nor a usable reference.", "Require a stable identifier for traceability and idempotency.")
        if txid:
            ids[txid].append(index)
        if reference and amount is not None and currency:
            refs[(reference, str(amount), currency)].append(index)
        if "amount" in fields and amount_raw and amount is None:
            add("LEDGER-002", "high", index, "Unparseable transaction amount", "Amount is not a finite decimal value.", "Normalize amounts to decimal strings and document the source currency's minor-unit precision.")
        if "amount" in fields and not amount_raw:
            add("LEDGER-003", "medium", index, "Missing transaction amount", "A transaction row has no amount.", "Explain excluded/zero-value events or include the amount.")
        if amount == 0:
            add("LEDGER-004", "medium", index, "Zero-value transaction", "The row has an amount of zero.", "Confirm that zero-value entries are intentional and cannot bypass amount validation.")
        if currency and not re.fullmatch(r"[A-Z]{3}", currency):
            add("LEDGER-005", "medium", index, "Non-standard currency code", "Currency is not a three-letter uppercase code.", "Validate currency identifiers against the supported currency registry.")
        if "currency" in fields and not currency:
            add("LEDGER-006", "medium", index, "Missing currency", "A monetary row has no currency code.", "Require currency to be explicit throughout the transaction lifecycle.")
        if fee is not None and fee < 0:
            add("LEDGER-007", "high", index, "Negative fee", "A fee field contains a negative value.", "Review fee and rebate semantics; model rebates separately from fees.")
        if fee is not None and amount is not None and amount >= 0 and fee > amount:
            add("LEDGER-008", "high", index, "Fee exceeds gross amount", "The recorded fee is greater than the non-negative gross amount.", "Verify fee bounds and whether amount/fee fields use the same unit.")
        if status in {"completed", "complete", "settled", "posted", "success", "succeeded"} and "processed_at" in fields and not processed_raw:
            add("LEDGER-009", "medium", index, "Completed transaction missing processing time", "A completed/settled row has no processed or settled timestamp.", "Persist a trusted processing timestamp and correlation ID.")
        created_time, processed_time = _parse_time(created_raw), _parse_time(processed_raw)
        if created_time and processed_time:
            try:
                if processed_time < created_time:
                    add("LEDGER-010", "high", index, "Processing time precedes creation", "The processed timestamp is earlier than the created timestamp.", "Check clock sources, timezone normalization and event ordering.")
            except TypeError:
                add("LEDGER-011", "low", index, "Incomparable timestamp timezones", "Created and processed timestamps mix timezone-aware and timezone-naive values.", "Normalize all timestamps to timezone-aware UTC values.")

        journal = (row.get(fields.get("journal_id", ""), "") or "").strip()
        if journal:
            for kind in ("debit", "credit"):
                if kind in fields:
                    value = _parse_decimal((row.get(fields[kind], "") or ""))
                    if value is not None:
                        grouped[journal][kind] += value
            if currency:
                grouped_currency[journal].add(currency)
        if "debit" in fields and "credit" in fields:
            debit = _parse_decimal((row.get(fields["debit"], "") or ""))
            credit = _parse_decimal((row.get(fields["credit"], "") or ""))
            if debit is not None and credit is not None and debit != 0 and credit != 0:
                add("LEDGER-012", "medium", index, "Debit and credit both populated", "A single journal line has both debit and credit amounts.", "Confirm the export's accounting convention and enforce one-sided journal lines where required.")

    for txid, positions in ids.items():
        if len(positions) > 1 and not ({"debit", "credit"} <= set(fields)):

            add("LEDGER-013", "high", positions[0], "Duplicate transaction ID", f"Transaction ID occurs on {len(positions)} rows: {positions}.", "Determine whether these are legitimate split entries or duplicate transaction records.")
    for (reference, amount, currency), positions in refs.items():
        if len(positions) > 1:
            add("LEDGER-014", "medium", positions[0], "Repeated reference, amount and currency", f"A reference/amount/currency combination appears on {len(positions)} rows: {positions}.", "Check idempotency and event-type semantics before treating these rows as duplicate payments.")
    for journal, totals in grouped.items():
        currencies = grouped_currency.get(journal, set())
        if len(currencies) > 1:
            add("LEDGER-015", "high", 0, "Mixed currencies in one journal group", f"Journal group {journal!r} contains multiple currency codes.", "Balance journals separately by currency and use explicit FX clearing entries.")
        if totals["debit"] != totals["credit"]:
            add("LEDGER-016", "high", 0, "Unbalanced journal group", f"Journal group {journal!r} has debit total {totals['debit']} and credit total {totals['credit']}.", "Reconcile the journal group; do not post or certify an unbalanced ledger.")

    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda item: (severity_order[item["severity"]], item["row"], item["code"]))
    counts = Counter(item["severity"] for item in findings)
    return {
        "tool": "AegisForge Financial Flow Audit",
        "version": 1,
        "input": source.name,
        "rows_analyzed": len(rows),
        "columns_recognized": fields,
        "summary": {name: counts.get(name, 0) for name in severity_order},
        "findings": findings,
        "limitations": [
            "This is an offline heuristic review of the supplied export, not a bank, broker, exchange or blockchain connection.",
            "A finding is an anomaly candidate, not proof of fraud, loss or exploitability.",
            "A clean report does not prove that a ledger or financial system is correct.",
            "The audit does not alter files, accounts, balances, orders, transactions or wallets.",
        ],
    }

def load_scope_manifest(path: str | Path) -> dict[str, Any]:
    """Load and validate an owner-declared authorization manifest."""
    manifest_path = Path(path).expanduser().resolve()
    payload = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or payload.get("schema_version") != SCHEMA_VERSION:
        raise ValueError(f"scope manifest schema_version must be {SCHEMA_VERSION}")
    authorization = payload.get("authorization")
    if not isinstance(authorization, dict) or authorization.get("approved") is not True:
        raise PermissionError("scope manifest must explicitly declare authorization.approved=true")
    for field in ("owner", "basis"):
        if not str(authorization.get(field, "")).strip():
            raise ValueError(f"authorization.{field} is required")
    assets = payload.get("assets")
    if not isinstance(assets, list) or not assets:
        raise ValueError("scope manifest must contain a non-empty assets list")
    seen: set[str] = set()
    for asset in assets:
        if not isinstance(asset, dict):
            raise ValueError("each asset must be an object")
        asset_id = str(asset.get("id", "")).strip()
        target_type = str(asset.get("type", "unknown")).strip()
        if not asset_id or asset_id in seen:
            raise ValueError("every asset needs a unique non-empty id")
        if target_type not in TARGETS:
            target_type = "unknown"
        asset["type"] = target_type
        seen.add(asset_id)
        if not isinstance(asset.get("interfaces", []), list) or not isinstance(asset.get("artifacts", []), list):
            raise ValueError(f"asset {asset_id} interfaces and artifacts must be lists")
        safe_artifacts = []
        for artifact in asset.get("artifacts", []):
            if not isinstance(artifact, str):
                raise ValueError(f"asset {asset_id} artifact paths must be strings")
            artifact_path = (manifest_path.parent / artifact).resolve()
            try:
                artifact_path.relative_to(manifest_path.parent)
            except ValueError as exc:
                raise ValueError(f"asset {asset_id} artifact escapes the scope directory") from exc
            if not artifact_path.is_file():
                raise FileNotFoundError(f"asset {asset_id} artifact not found: {artifact}")
            safe_artifacts.append(artifact)
        asset["artifacts"] = safe_artifacts
    return payload

def build_assessment_plan(manifest: dict[str, Any]) -> dict[str, Any]:
    """Generate target-specific, evidence-led test hypotheses from an approved scope."""
    assets_out = []
    for asset in manifest["assets"]:
        profile = TARGETS[asset["type"]]
        tests = []
        for code, title, question, method in profile["tests"]:
            tests.append({
                "id": code, "title": title, "hypothesis": question,
                "method": method, "status": "proposed",
                "requires_human_approval": True,
            })
        assets_out.append({
            "id": asset["id"],
            "name": asset.get("name", asset["id"]),
            "type": asset["type"],
            "type_label": profile["label"],
            "interfaces_declared": asset.get("interfaces", []),
            "artifacts_declared": asset.get("artifacts", []),
            "focus_areas": profile["focus"],
            "tests": tests,
        })
    return {
        "tool": "AegisForge Assessment Planner",
        "version": 1,
        "scope": manifest.get("scope_name", "Unnamed scope"),
        "authorization": {
            "owner": manifest["authorization"]["owner"],
            "basis": manifest["authorization"]["basis"],
            "approved": True,
        },
        "assets": assets_out,
        "operating_limits": [
            "Planning only: no network requests or live target interaction are performed.",
            "No exploit payloads, credential attacks, transaction submissions, trading, money movement or device-control commands are generated.",
            "A human must review each test, confirm the exact target and test window, and select a safe test environment before execution.",
            "Unknown interfaces are recorded as evidence gaps; AegisForge does not guess credentials, endpoints or protocols.",
        ],
        "next_evidence": [
            "Asset owner and written scope / rules of engagement",
            "Architecture and data-flow diagrams",
            "Sanitized configuration, source repository or firmware image",
            "Read-only logs, ledger exports or reconciliation files",
            "Test-account credentials and sandbox environment details (never place secrets in this manifest)",
        ],
    }

def scope_template() -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "scope_name": "My authorized assessment",
        "authorization": {
            "approved": False,
            "owner": "Name of asset owner",
            "basis": "Written permission / owned asset / approved lab",
            "expires": "YYYY-MM-DD",
        },
        "assets": [
            {
                "id": "payments-test",
                "name": "Payments test environment",
                "type": "payment_flow",
                "description": "A test environment or locally supplied project.",
                "interfaces": ["source repository", "sanitized CSV export"],
                "artifacts": [],
            }
        ],
    }
