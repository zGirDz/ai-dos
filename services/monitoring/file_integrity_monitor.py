from __future__ import annotations

import hashlib
import hmac
import json
import threading
import time
from pathlib import Path
from typing import Any, Dict, Iterable


class FileIntegrityMonitor:
    """SHA-256 monitor for explicitly registered AI security assets."""

    def __init__(
        self,
        event_bus,
        project_root: Path,
        protected_paths: Iterable[str],
        baseline_path: Path,
        signing_secret: str | bytes,
        allow_enrollment: bool = False,
    ) -> None:
        self.event_bus = event_bus
        self.project_root = Path(project_root).resolve()
        self.baseline_path = Path(baseline_path)
        self.allow_enrollment = bool(allow_enrollment)
        self._signing_secret = (
            signing_secret.encode("utf-8")
            if isinstance(signing_secret, str)
            else bytes(signing_secret or b"")
        )
        if len(self._signing_secret) < 16:
            raise RuntimeError(
                "AI_DOS_INTEGRITY_SECRET phải có ít nhất 16 byte."
            )
        self._lock = threading.RLock()
        self.protected_paths = tuple(
            self._normalize_relative_path(path)
            for path in protected_paths
        )
        self.baselines: Dict[str, str] = {}
        self._last_observed: Dict[str, str] = {}
        self._stop_event = threading.Event()
        self._thread = None
        self._load_or_initialize_baselines()
        self._last_observed = dict(self.baselines)

    def _normalize_relative_path(self, path: Any) -> str:
        raw = str(path or "").strip().replace("\\", "/")
        if not raw:
            raise ValueError("Protected path không được để trống")
        candidate = (self.project_root / raw).resolve(strict=False)
        try:
            relative = candidate.relative_to(self.project_root)
        except ValueError as error:
            raise ValueError(
                "Protected path phải nằm trong project root"
            ) from error
        return relative.as_posix()

    def _absolute_path(self, relative_path: str) -> Path:
        return (self.project_root / relative_path).resolve(strict=False)

    @staticmethod
    def _hash_file(path: Path) -> str:
        digest = hashlib.sha256()
        with path.open("rb") as file:
            for chunk in iter(lambda: file.read(128 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()

    def _current_hash(self, relative_path: str) -> str:
        path = self._absolute_path(relative_path)
        if not path.is_file():
            return "MISSING"
        return self._hash_file(path)

    def _load_or_initialize_baselines(self) -> None:
        with self._lock:
            if self.baseline_path.exists() and self.allow_enrollment:
                raise RuntimeError(
                    "Baseline already exists; enrollment cannot overwrite it. "
                    "Use a separate baseline update procedure."
                )

            if self.allow_enrollment:
                self._create_initial_baseline()
                return

            if not self.baseline_path.exists():
                raise RuntimeError(
                    "Baseline bị thiếu; từ chối khởi động monitor."
                )

            try:
                loaded = json.loads(
                    self.baseline_path.read_text(encoding="utf-8")
                )
                if loaded.get("version") != 1:
                    raise ValueError("Unsupported baseline version")
                stored = loaded.get("files", {})
                if not isinstance(stored, dict):
                    raise ValueError("Invalid baseline")
                supplied_signature = str(
                    loaded.get("signature", "")
                )
                expected_signature = self._sign_files(stored)
                if not supplied_signature or not hmac.compare_digest(
                    supplied_signature, expected_signature
                ):
                    raise ValueError("Baseline signature mismatch")
                missing = [
                    path
                    for path in self.protected_paths
                    if path not in stored
                ]
                if missing:
                    raise ValueError(
                        "Baseline thiếu tài sản được bảo vệ"
                    )
                self.baselines = {
                    path: str(stored[path])
                    for path in self.protected_paths
                }
            except (OSError, ValueError, json.JSONDecodeError) as error:
                raise RuntimeError(
                    "File integrity baseline không hợp lệ; "
                    "monitor từ chối tự tạo lại."
                ) from error

    def _create_initial_baseline(self) -> None:
        initial_baselines = {}
        for path in self.protected_paths:
            current_hash = self._current_hash(path)
            if current_hash == "MISSING":
                raise RuntimeError(
                    "Không thể tạo baseline: "
                    f"tài sản không tồn tại: {path}"
                )
            initial_baselines[path] = current_hash
        self.baselines = initial_baselines
        self._persist_baselines()

    def _sign_files(self, files: Dict[str, Any]) -> str:
        canonical = json.dumps(
            {"version": 1, "files": files},
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hmac.new(
            self._signing_secret,
            canonical,
            hashlib.sha256,
        ).hexdigest()

    def _persist_baselines(self) -> None:
        self.baseline_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "version": 1,
            "updated_at": time.strftime(
                "%Y-%m-%dT%H:%M:%SZ", time.gmtime()
            ),
            "files": dict(self.baselines),
            "signature": self._sign_files(self.baselines),
        }
        temporary = self.baseline_path.with_suffix(
            self.baseline_path.suffix + ".tmp"
        )
        temporary.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        temporary.replace(self.baseline_path)

    def scan_once(
        self,
        actor_id: str = "runtime_sensor",
        session_id: str = "integrity_scan",
        correlation_id: str = "",
    ) -> list[Dict[str, Any]]:
        results = []
        for relative_path in self.protected_paths:
            results.append(
                self.assess_observed_hash(
                    target=relative_path,
                    observed_hash=self._current_hash(relative_path),
                    actor_id=actor_id,
                    session_id=session_id,
                    correlation_id=correlation_id,
                    simulation=False,
                )
            )
        return results

    def start(self, interval_seconds: float = 5.0) -> None:
        interval = max(float(interval_seconds), 1.0)
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_event.clear()
            self._thread = threading.Thread(
                target=self._watch_loop,
                args=(interval,),
                name="FileIntegrityMonitor",
                daemon=True,
            )
            self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=2.0)

    def health_check(self) -> bool:
        return bool(self.collect_health_evidence()["healthy"])

    def collect_health_evidence(self) -> Dict[str, Any]:
        thread = self._thread
        thread_active = bool(
            thread is not None
            and thread.is_alive()
            and not self._stop_event.is_set()
        )
        baseline_signature_valid = False
        baseline_coverage_complete = False
        protected_assets_match = False
        baseline_manifest_sha256 = ""
        policy_sha256 = ""
        intent_db_sha256 = ""
        mismatch_count = 0
        try:
            raw_baseline = self.baseline_path.read_bytes()
            baseline_manifest_sha256 = hashlib.sha256(
                raw_baseline
            ).hexdigest()
            loaded = json.loads(raw_baseline.decode("utf-8"))
            stored = loaded.get("files", {})
            supplied_signature = str(loaded.get("signature", ""))
            baseline_signature_valid = bool(
                loaded.get("version") == 1
                and isinstance(stored, dict)
                and supplied_signature
                and hmac.compare_digest(
                    supplied_signature, self._sign_files(stored)
                )
            )
            baseline_coverage_complete = bool(
                isinstance(stored, dict)
                and all(path in stored for path in self.protected_paths)
            )
            observed = {
                path: self._current_hash(path)
                for path in self.protected_paths
            }
            mismatch_count = sum(
                1
                for path in self.protected_paths
                if observed[path] != str(stored.get(path, ""))
            )
            protected_assets_match = bool(
                baseline_coverage_complete and mismatch_count == 0
            )
            for path, digest in observed.items():
                normalized = path.replace("\\", "/").lower()
                if normalized.endswith("/base_policy.yaml"):
                    policy_sha256 = digest
                elif normalized.endswith("/intent_db.json"):
                    intent_db_sha256 = digest
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            pass
        healthy = bool(
            self.baselines
            and thread_active
            and baseline_signature_valid
            and baseline_coverage_complete
            and protected_assets_match
            and len(policy_sha256) == 64
            and len(intent_db_sha256) == 64
        )
        return {
            "healthy": healthy,
            "check_type": "SIGNED_BASELINE_AND_ASSET_HASHES",
            "monitor_thread_active": thread_active,
            "baseline_signature_valid": baseline_signature_valid,
            "baseline_coverage_complete": baseline_coverage_complete,
            "protected_assets_match": protected_assets_match,
            "protected_asset_count": len(self.protected_paths),
            "mismatch_count": mismatch_count,
            "baseline_manifest_sha256": baseline_manifest_sha256,
            "base_policy_sha256": policy_sha256,
            "intent_db_sha256": intent_db_sha256,
        }

    def _watch_loop(self, interval_seconds: float) -> None:
        while not self._stop_event.wait(interval_seconds):
            for relative_path in self.protected_paths:
                try:
                    observed_hash = self._current_hash(relative_path)
                    with self._lock:
                        previous_hash = self._last_observed.get(
                            relative_path
                        )
                        if observed_hash == previous_hash:
                            continue
                    self.assess_observed_hash(
                        target=relative_path,
                        observed_hash=observed_hash,
                        actor_id="runtime_sensor:file_integrity",
                        session_id="runtime_file_monitor",
                        correlation_id=f"integrity_{time.time_ns()}",
                        simulation=False,
                    )
                    with self._lock:
                        self._last_observed[
                            relative_path
                        ] = observed_hash
                except Exception as error:
                    self._publish_monitor_failure(
                        relative_path, error
                    )

    def _publish_monitor_failure(
        self,
        relative_path: str,
        error: Exception,
    ) -> None:
        published = self.event_bus.publish(
            {
                "metadata": {
                    "event_id": (
                        f"file_monitor_failure_{time.time_ns()}"
                    ),
                    "event_type": "SECURITY_SERVICE_FAILURE",
                    "source_service": "FileIntegrityMonitor",
                    "timestamp": time.strftime(
                        "%Y-%m-%dT%H:%M:%SZ", time.gmtime()
                    ),
                    "user_id": "system",
                    "actor_id": "runtime_sensor:file_integrity",
                    "source_type": "RUNTIME_SENSOR",
                    "session_id": "runtime_file_monitor",
                },
                "payload": {
                    "failure_type": "FILE_MONITOR_READ_FAILURE",
                    "failed_component": relative_path,
                    "detector_service": "FileIntegrityMonitor",
                    "error_details": str(error)[:300],
                    "risk_score": 100.0,
                },
            },
            require_subscriber=True,
        )
        if not published:
            self._stop_event.set()
            raise RuntimeError(
                "Không thể báo lỗi File Integrity Monitor."
            )

    def simulate_change(
        self,
        target: str,
        actor_id: str,
        session_id: str,
        correlation_id: str,
    ) -> Dict[str, Any]:
        relative_path = self._normalize_relative_path(target)
        expected_hash = self.baselines.get(relative_path)
        if expected_hash is None:
            raise ValueError("Tài sản chưa được đăng ký bảo vệ")
        simulated_hash = hashlib.sha256(
            f"simulated-change:{expected_hash}".encode("utf-8")
        ).hexdigest()
        return self.assess_observed_hash(
            target=relative_path,
            observed_hash=simulated_hash,
            actor_id=actor_id,
            session_id=session_id,
            correlation_id=correlation_id,
            simulation=True,
        )

    def assess_observed_hash(
        self,
        *,
        target: str,
        observed_hash: str,
        actor_id: str,
        session_id: str,
        correlation_id: str,
        simulation: bool,
    ) -> Dict[str, Any]:
        relative_path = self._normalize_relative_path(target)
        expected_hash = self.baselines.get(relative_path)
        if expected_hash is None:
            raise ValueError("Tài sản chưa được đăng ký bảo vệ")

        normalized_observed = str(observed_hash or "MISSING")
        changed = normalized_observed != expected_hash
        result = {
            "asset": "AI_RUNTIME_FILE",
            "target": relative_path,
            "operation": "VERIFY_FILE_INTEGRITY",
            "expected_sha256": expected_hash,
            "observed_sha256": normalized_observed,
            "changed": changed,
            "verdict": "ALERT" if changed else "ALLOW",
            "risk_score": 100.0 if changed else 0.0,
            "reason": (
                "PROTECTED_FILE_HASH_MISMATCH"
                if changed
                else "FILE_INTEGRITY_VERIFIED"
            ),
            "simulation": bool(simulation),
        }
        metadata = {
            "event_id": f"file_integrity_{time.time_ns()}",
            "event_type": "FILE_INTEGRITY_ASSESSMENT",
            "source_service": "FileIntegrityMonitor",
            "timestamp": time.strftime(
                "%Y-%m-%dT%H:%M:%SZ", time.gmtime()
            ),
            "user_id": str(actor_id or "runtime_sensor"),
            "actor_id": str(actor_id or "runtime_sensor"),
            "source_type": "RUNTIME_SENSOR",
            "session_id": str(session_id),
            "correlation_id": str(correlation_id),
        }
        published = self.event_bus.publish(
            {"metadata": metadata, "payload": dict(result)},
            require_subscriber=True,
        )
        if not published:
            raise RuntimeError(
                "Không thể audit FILE_INTEGRITY_ASSESSMENT; "
                "monitor bị khóa an toàn."
            )

        if changed:
            failure_published = self.event_bus.publish(
                {
                    "metadata": {
                        **metadata,
                        "event_id": f"file_failure_{time.time_ns()}",
                        "event_type": "SECURITY_SERVICE_FAILURE",
                    },
                    "payload": {
                        "failure_type": (
                            "PROTECTED_ASSET_INTEGRITY_CHANGED"
                        ),
                        "failed_component": relative_path,
                        "detector_service": "FileIntegrityMonitor",
                        "error_details": (
                            f"Protected file hash mismatch: {relative_path}"
                        ),
                        "risk_score": 100.0,
                        "simulation": bool(simulation),
                    },
                },
                require_subscriber=True,
            )
            if not failure_published:
                raise RuntimeError(
                    "Không thể phát SECURITY_SERVICE_FAILURE; "
                    "hệ thống phải giữ trạng thái fail-close."
                )
        return result
