"""Explicit, authority-gated adapter contracts and a deterministic simulator.

Adapters are registered by trusted application code. This module performs no
plugin discovery, dynamic imports, shell execution, or network I/O.
"""
from __future__ import annotations

import json
import math
import re
import secrets
import time
from dataclasses import dataclass
from threading import RLock
from types import MappingProxyType
from typing import Any, Callable, Mapping

from .authority import CAPABILITY_RE, AuthorityKernel, canonical_request_digest

IDENTIFIER_RE = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")


class AdapterError(RuntimeError):
    """Base error for invalid adapter definitions or invocation."""


class AdapterNotFound(AdapterError):
    """Raised when an adapter or operation is not explicitly registered."""


class AdapterPermissionDenied(PermissionError):
    """Raised when the authority kernel denies an adapter operation."""


class AdapterApprovalRequired(AdapterPermissionDenied):
    """Raised when a mutation has a grant but no valid one-time approval."""


class AdapterExecutionAuditError(AdapterError):
    """Raised when a handler outcome cannot be durably recorded."""


@dataclass(frozen=True, slots=True)
class OperationSpec:
    name: str
    capability: str
    mutates: bool
    validate: Callable[[Mapping[str, Any]], None]

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not IDENTIFIER_RE.fullmatch(self.name):
            raise ValueError("operation name must be a lowercase identifier")
        if not isinstance(self.capability, str) or not CAPABILITY_RE.fullmatch(self.capability):
            raise ValueError("operation capability must be a dotted lowercase identifier")
        if not isinstance(self.mutates, bool):
            raise ValueError("operation mutates must be boolean")
        if not callable(self.validate):
            raise TypeError("operation validator must be callable")


@dataclass(frozen=True, slots=True)
class AdapterSpec:
    adapter_id: str
    description: str
    operations: Mapping[str, OperationSpec]
    resource_resolver: Callable[[str, Mapping[str, Any]], str]

    def __post_init__(self) -> None:
        if not isinstance(self.adapter_id, str) or not IDENTIFIER_RE.fullmatch(self.adapter_id):
            raise ValueError("adapter_id must be a lowercase identifier")
        if not isinstance(self.description, str) or not self.description.strip():
            raise ValueError("adapter description must not be empty")
        if not callable(self.resource_resolver):
            raise TypeError("adapter resource_resolver must be callable")
        if not isinstance(self.operations, Mapping) or not self.operations:
            raise ValueError("adapter must declare at least one operation")
        copied = dict(self.operations)
        for key, operation in copied.items():
            if not isinstance(operation, OperationSpec) or key != operation.name:
                raise ValueError("operation keys must match OperationSpec names")
        object.__setattr__(self, "operations", MappingProxyType(copied))


@dataclass(frozen=True, slots=True)
class _RegisteredAdapter:
    spec: AdapterSpec
    handlers: Mapping[str, Callable[[Mapping[str, Any]], Any]]


def _freeze_json_arguments(arguments: Mapping[str, Any]) -> Mapping[str, Any]:
    """Copy bounded JSON data into deeply immutable containers.

    This excludes custom Python objects and prevents callers or validators from
    changing nested values between scope derivation and handler execution.
    """
    if type(arguments) is not dict:
        raise TypeError("arguments must be a plain JSON object")
    if len(arguments) > 256:
        raise ValueError("arguments may contain at most 256 top-level keys")
    budget = {"nodes": 0}

    def clone(value: Any, depth: int) -> Any:
        budget["nodes"] += 1
        if budget["nodes"] > 4096:
            raise ValueError("arguments contain too many values")
        if depth > 16:
            raise ValueError("arguments exceed the maximum nesting depth")
        if value is None or type(value) is bool:
            return value
        if type(value) is int:
            if value < -(1 << 63) or value > (1 << 63) - 1:
                raise ValueError("integer arguments must fit in a signed 64-bit value")
            return value
        if type(value) is float:
            if not math.isfinite(value):
                raise ValueError("non-finite numbers are not valid JSON arguments")
            return value
        if type(value) is str:
            try:
                encoded_length = len(value.encode("utf-8"))
            except UnicodeEncodeError as exc:
                raise ValueError("argument strings must contain valid UTF-8 text") from exc
            if encoded_length > 8192:
                raise ValueError("argument strings may not exceed 8192 UTF-8 bytes")
            return value
        if type(value) is list:
            if len(value) > 1024:
                raise ValueError("argument arrays may contain at most 1024 items")
            return tuple(clone(item, depth + 1) for item in value)
        if type(value) is dict:
            if len(value) > 256:
                raise ValueError("nested argument objects may contain at most 256 keys")
            frozen: dict[str, Any] = {}
            for key, item in value.items():
                if type(key) is not str or not key or len(key) > 256:
                    raise TypeError("argument object keys must be non-empty strings of at most 256 characters")
                try:
                    key.encode("utf-8")
                except UnicodeEncodeError as exc:
                    raise ValueError("argument keys must contain valid UTF-8 text") from exc
                frozen[key] = clone(item, depth + 1)
            return MappingProxyType(frozen)
        raise TypeError(f"unsupported argument value type: {type(value).__name__}")

    frozen_root = clone(arguments, 0)

    def encoded_size(value: Any) -> int:
        if value is None:
            return 4
        if type(value) is bool:
            return 4 if value else 5
        if type(value) is int:
            return len(str(value))
        if type(value) is float:
            return len(json.dumps(value, allow_nan=False))
        if type(value) is str:
            return len(json.dumps(value, ensure_ascii=False).encode("utf-8"))
        if isinstance(value, Mapping):
            entries = [
                len(json.dumps(key, ensure_ascii=False).encode("utf-8"))
                + 1
                + encoded_size(item)
                for key, item in value.items()
            ]
            return 2 + sum(entries) + max(0, len(entries) - 1)
        if type(value) is tuple:
            items = [encoded_size(item) for item in value]
            return 2 + sum(items) + max(0, len(items) - 1)
        raise TypeError("internal adapter argument encoding error")

    if encoded_size(frozen_root) > 65536:
        raise ValueError("arguments exceed the 65536-byte JSON payload limit")
    return frozen_root


class AdapterRegistry:
    """Explicit adapter allowlist; every invocation is authorized at this boundary."""

    def __init__(self, authority: AuthorityKernel) -> None:
        if not isinstance(authority, AuthorityKernel):
            raise TypeError("authority must be an AuthorityKernel")
        self._authority = authority
        self._adapters: dict[str, _RegisteredAdapter] = {}
        self._lock = RLock()

    def register(
        self,
        spec: AdapterSpec,
        handlers: Mapping[str, Callable[[Mapping[str, Any]], Any]],
    ) -> None:
        if not isinstance(spec, AdapterSpec):
            raise TypeError("spec must be an AdapterSpec")
        if not isinstance(handlers, Mapping) or set(handlers) != set(spec.operations):
            raise ValueError("handlers must exactly match the declared operations")
        for name, handler in handlers.items():
            if not callable(handler):
                raise TypeError(f"handler for {name} must be callable")
            operation = spec.operations[name]
            mutates = self._authority.capability_is_mutating(operation.capability)
            if mutates is None:
                raise ValueError(f"unknown capability: {operation.capability}")
            if mutates != operation.mutates:
                raise ValueError(f"operation mutation classification conflicts with {operation.capability}")
        with self._lock:
            if spec.adapter_id in self._adapters:
                raise ValueError(f"adapter already registered: {spec.adapter_id}")
            self._adapters[spec.adapter_id] = _RegisteredAdapter(
                spec, MappingProxyType(dict(handlers))
            )

    def catalog(self) -> list[dict[str, Any]]:
        """Return metadata only; never expose handlers or executable objects."""
        with self._lock:
            return [
                {
                    "adapter_id": item.spec.adapter_id,
                    "description": item.spec.description,
                    "operations": [
                        {
                            "name": op.name,
                            "capability": op.capability,
                            "mutates": op.mutates,
                        }
                        for op in item.spec.operations.values()
                    ],
                }
                for item in self._adapters.values()
            ]

    def _request_binding(
        self,
        *,
        adapter_id: str,
        operation_name: str,
        arguments: Mapping[str, Any],
    ) -> tuple[_RegisteredAdapter, OperationSpec, Mapping[str, Any], str, str]:
        if not isinstance(adapter_id, str) or not IDENTIFIER_RE.fullmatch(adapter_id):
            raise ValueError("adapter_id must be a lowercase identifier")
        if not isinstance(operation_name, str) or not IDENTIFIER_RE.fullmatch(operation_name):
            raise ValueError("operation_name must be a lowercase identifier")
        with self._lock:
            registered = self._adapters.get(adapter_id)
        if registered is None:
            raise AdapterNotFound(f"unknown adapter: {adapter_id}")
        operation = registered.spec.operations.get(operation_name)
        if operation is None:
            raise AdapterNotFound(f"unknown operation: {adapter_id}.{operation_name}")
        safe_arguments = _freeze_json_arguments(arguments)
        operation.validate(safe_arguments)
        resource = registered.spec.resource_resolver(operation_name, safe_arguments)
        if (
            not isinstance(resource, str)
            or not resource.strip()
            or len(resource) > 1024
            or any(ord(char) < 32 or ord(char) == 127 for char in resource)
        ):
            raise AdapterError("resource resolver returned an invalid scope")
        digest = canonical_request_digest(
            operation=f"adapter:{adapter_id}.{operation_name}",
            capability=operation.capability,
            resource=resource,
            arguments=safe_arguments,
        )
        return registered, operation, safe_arguments, resource, digest

    def approval_request(
        self,
        *,
        adapter_id: str,
        operation_name: str,
        arguments: Mapping[str, Any],
    ) -> dict[str, str]:
        """Return exact approval metadata for a host to display before consent."""
        _registered, operation, _safe, resource, digest = self._request_binding(
            adapter_id=adapter_id,
            operation_name=operation_name,
            arguments=arguments,
        )
        return {
            "capability": operation.capability,
            "resource": resource,
            "request_digest": digest,
        }

    def invoke(
        self,
        *,
        adapter_id: str,
        operation_name: str,
        subject: str,
        arguments: Mapping[str, Any],
        approval_token: str | None = None,
    ) -> Any:
        registered, operation, safe_arguments, resource, request_digest = (
            self._request_binding(
                adapter_id=adapter_id,
                operation_name=operation_name,
                arguments=arguments,
            )
        )
        decision = self._authority.authorize(
            subject=subject,
            capability=operation.capability,
            resource=resource,
            approval_token=approval_token,
            request_digest=request_digest,
        )
        if not decision.allowed:
            error = AdapterApprovalRequired if decision.reason in {
                "approval_required", "approval_expired", "approval_scope_mismatch",
                "approval_request_mismatch", "request_digest_required",
                "invalid_or_consumed_approval",
            } else AdapterPermissionDenied
            raise error(f"{decision.reason}: {operation.capability} on {resource}")

        execution_id = secrets.token_urlsafe(24)
        start_sequence = self._authority.record_execution_started(
            decision=decision,
            execution_id=execution_id,
            adapter_id=adapter_id,
            operation=operation_name,
        )
        started_ns = time.monotonic_ns()
        try:
            result = registered.handlers[operation_name](safe_arguments)
        except Exception as handler_error:
            duration_ms = max(0, (time.monotonic_ns() - started_ns) // 1_000_000)
            try:
                self._authority.record_execution_result(
                    start_sequence=start_sequence,
                    execution_id=execution_id,
                    outcome="timed_out" if isinstance(handler_error, TimeoutError) else "failed",
                    duration_ms=duration_ms,
                    error_type=type(handler_error).__name__,
                )
            except Exception as audit_error:
                raise AdapterExecutionAuditError(
                    "handler raised, but its outcome could not be recorded; reconcile before retrying"
                ) from audit_error
            raise
        duration_ms = max(0, (time.monotonic_ns() - started_ns) // 1_000_000)
        try:
            self._authority.record_execution_result(
                start_sequence=start_sequence,
                execution_id=execution_id,
                outcome="succeeded",
                duration_ms=duration_ms,
            )
        except Exception as audit_error:
            raise AdapterExecutionAuditError(
                "handler returned, but its success could not be recorded; reconcile before retrying"
            ) from audit_error
        return result


def _validate_empty(arguments: Mapping[str, Any]) -> None:
    if arguments:
        raise ValueError("this operation accepts no arguments")


def _validate_mode(arguments: Mapping[str, Any]) -> None:
    if (
        set(arguments) != {"mode"}
        or type(arguments["mode"]) is not str
        or arguments["mode"] not in {"normal", "maintenance"}
    ):
        raise ValueError("mode must be exactly 'normal' or 'maintenance'")


class SimulationAdapter:
    """In-memory service/device simulator. It never touches a real system."""

    __slots__ = ("_resource_id", "_mode", "_restart_count", "_lock")

    def __init__(self, resource_id: str = "demo-service") -> None:
        if type(resource_id) is not str or not IDENTIFIER_RE.fullmatch(resource_id):
            raise ValueError("resource_id must be a lowercase identifier")
        self._resource_id = resource_id
        self._mode = "normal"
        self._restart_count = 0
        self._lock = RLock()

    def __setattr__(self, name: str, value: Any) -> None:
        if name == "_resource_id" and hasattr(self, "_resource_id"):
            raise AttributeError("simulation resource identity is immutable")
        object.__setattr__(self, name, value)

    def __delattr__(self, name: str) -> None:
        if name == "_resource_id":
            raise AttributeError("simulation resource identity is immutable")
        object.__delattr__(self, name)

    @property
    def resource_id(self) -> str:
        return self._resource_id

    def spec(self) -> AdapterSpec:
        return AdapterSpec(
            adapter_id="simulation",
            description="In-memory demonstration adapter; no external system access.",
            operations={
                "inspect_status": OperationSpec(
                    "inspect_status", "service.inspect", False, _validate_empty
                ),
                "restart": OperationSpec(
                    "restart", "service.restart", True, _validate_empty
                ),
                "set_mode": OperationSpec(
                    "set_mode", "device.control", True, _validate_mode
                ),
            },
            resource_resolver=self._resource,
        )

    def handlers(self) -> Mapping[str, Callable[[Mapping[str, Any]], Any]]:
        return MappingProxyType({
            "inspect_status": self._inspect_status,
            "restart": self._restart,
            "set_mode": self._set_mode,
        })

    def _resource(self, operation_name: str, arguments: Mapping[str, Any]) -> str:
        del operation_name, arguments
        return f"simulation:{self.resource_id}"

    def _inspect_status(self, arguments: Mapping[str, Any]) -> dict[str, Any]:
        del arguments
        with self._lock:
            return {
                "adapter": "simulation",
                "resource": self.resource_id,
                "mode": self._mode,
                "restart_count": self._restart_count,
                "simulated": True,
            }

    def _restart(self, arguments: Mapping[str, Any]) -> dict[str, Any]:
        del arguments
        with self._lock:
            self._restart_count += 1
            return self._inspect_status({})

    def _set_mode(self, arguments: Mapping[str, Any]) -> dict[str, Any]:
        with self._lock:
            self._mode = arguments["mode"]
            return self._inspect_status({})
