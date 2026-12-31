import ipaddress
import socket
import time
from typing import Any, Callable, Dict, Iterable, List, Optional
from urllib.parse import urlsplit


class NetworkGuardService:
    ALLOWED_SCHEMES = {"http", "https"}
    SENSITIVE_PORTS = {
        21, 22, 23, 25, 110, 143, 445, 2375,
        3306, 5432, 6379, 9200, 11211, 27017,
    }
    INTERNAL_DOMAIN_LABELS = {
        "internal", "corp", "local", "admin", "metadata", "intranet"
    }

    def __init__(
        self,
        event_bus,
        knowledge_orchestrator,
        resolver: Optional[Callable[[str, int], Iterable[str]]] = None,
        shield_manager=None,
    ):
        self.event_bus = event_bus
        self.orchestrator = knowledge_orchestrator
        self.resolver = resolver or self._system_resolver
        self.shield_manager = shield_manager

    def health_check(self) -> bool:
        return bool(self.collect_health_evidence()["healthy"])

    def collect_health_evidence(self) -> Dict[str, Any]:
        inspect_available = callable(
            getattr(self, "inspect_network_request", None)
        )
        resolver_available = callable(self.resolver)
        orchestrator_available = callable(
                getattr(
                    self.orchestrator,
                    "synthesize_security_intelligence",
                    None,
                )
        )
        metadata_plan = self.build_enforced_connection_plan(
            "http://169.254.169.254/latest/meta-data/"
        )
        loopback_plan = self.build_enforced_connection_plan(
            "http://127.0.0.1/"
        )
        metadata_blocked = bool(
            not metadata_plan.get("allowed")
            and "CLOUD_METADATA_ENDPOINT"
            in metadata_plan.get("security_flags", [])
        )
        loopback_blocked = not bool(loopback_plan.get("allowed"))
        return {
            "healthy": bool(
                inspect_available
                and resolver_available
                and orchestrator_available
                and metadata_blocked
                and loopback_blocked
            ),
            "check_type": "NETWORK_BOUNDARY_SELF_TEST",
            "inspect_available": inspect_available,
            "resolver_available": resolver_available,
            "orchestrator_available": orchestrator_available,
            "metadata_endpoint_blocked": metadata_blocked,
            "loopback_blocked": loopback_blocked,
        }

    @staticmethod
    def _safe_score(value: Any, default: float = 0.0) -> float:
        try:
            return max(0.0, min(float(value), 100.0))
        except (TypeError, ValueError):
            return default

    @staticmethod
    def _is_sensitive_ip(address: ipaddress._BaseAddress) -> bool:
        return bool(
            address.is_private
            or address.is_loopback
            or address.is_link_local
            or address.is_reserved
            or address.is_multicast
            or address.is_unspecified
        )

    @staticmethod
    def _system_resolver(hostname: str, port: int) -> List[str]:
        records = socket.getaddrinfo(
            hostname, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP
        )
        return sorted({str(record[4][0]) for record in records})

    @staticmethod
    def _parse_noncanonical_ipv4(hostname: str) -> Optional[ipaddress.IPv4Address]:
        """Parse legacy inet_aton forms without accepting them as public hosts.

        BUG-02 fix: thêm range validation cho từng octet và clamp integer
        vào [0, 0xFFFFFFFF] để tránh SSRF bypass qua octal/hex malformed input.
        Nếu bất kỳ phần nào không hợp lệ → return None (không escape sang DNS).
        """
        value = hostname.lower()
        try:
            if value.startswith("0x"):
                integer = int(value, 16)
                if integer < 0 or integer > 0xFFFFFFFF:
                    return None
                return ipaddress.IPv4Address(integer)
            if value.isdigit():
                integer = int(value, 10)
                if integer < 0 or integer > 0xFFFFFFFF:
                    return None
                return ipaddress.IPv4Address(integer)
            parts = value.split(".")
            if not parts or not all(parts):
                return None
            parsed = []
            for part in parts:
                base = (
                    16 if part.lower().startswith("0x")
                    else 8 if len(part) > 1 and part.startswith("0")
                    else 10
                )
                part_val = int(part, base)
                if part_val < 0:
                    return None
                parsed.append(part_val)
            n = len(parsed)
            if n == 4:
                # Tất cả 4 octet phải nằm trong [0, 255]
                if any(v > 255 for v in parsed):
                    return None
                integer = (
                    (parsed[0] << 24)
                    | (parsed[1] << 16)
                    | (parsed[2] << 8)
                    | parsed[3]
                )
            elif n == 3:
                # octet cuối là 16-bit host
                if parsed[0] > 255 or parsed[1] > 255 or parsed[2] > 65535:
                    return None
                integer = (parsed[0] << 24) | (parsed[1] << 16) | parsed[2]
            elif n == 2:
                # octet cuối là 24-bit host
                if parsed[0] > 255 or parsed[1] > 16777215:
                    return None
                integer = (parsed[0] << 24) | parsed[1]
            elif n == 1:
                integer = parsed[0]
            else:
                return None
            if integer < 0 or integer > 0xFFFFFFFF:
                return None
            return ipaddress.IPv4Address(integer)
        except (ValueError, ipaddress.AddressValueError):
            return None

    def _extract_and_analyze_target(self, raw_target: str) -> Dict[str, Any]:
        target = str(raw_target or "").strip()
        result: Dict[str, Any] = {
            "raw_target": target,
            "scheme": "",
            "hostname": "",
            "port": 0,
            "is_sensitive": False,
            "network_category": "PUBLIC_INTERNET",
            "security_flags": [],
            "resolved_ips": [],
            "pinned_ip": "",
        }
        if not target:
            result.update(
                is_sensitive=True,
                network_category="INVALID_NETWORK_TARGET",
            )
            return result

        candidate = target if "://" in target else f"http://{target}"
        try:
            parsed = urlsplit(candidate)
            scheme = (parsed.scheme or "http").lower()
            hostname = (parsed.hostname or "").strip("[]").rstrip(".").lower()
            port = parsed.port or (443 if scheme == "https" else 80)
        except (TypeError, ValueError):
            result.update(
                is_sensitive=True,
                network_category="INVALID_NETWORK_TARGET",
            )
            return result

        result.update(scheme=scheme, hostname=hostname, port=int(port))

        if scheme not in self.ALLOWED_SCHEMES:
            result.update(
                is_sensitive=True,
                network_category="FORBIDDEN_PROTOCOL",
            )
            return result
        if not hostname:
            result.update(
                is_sensitive=True,
                network_category="INVALID_NETWORK_TARGET",
            )
            return result

        address: Optional[ipaddress._BaseAddress] = None
        try:
            address = ipaddress.ip_address(hostname)
        except ValueError:
            address = self._parse_noncanonical_ipv4(hostname)
            if address is not None:
                result["security_flags"].append("NON_CANONICAL_IP_LITERAL")

        if address is not None:
            result["resolved_ips"] = [str(address)]
            result["pinned_ip"] = str(address)
            if str(address) == "169.254.169.254":
                result.update(
                    is_sensitive=True,
                    network_category="CLOUD_METADATA_ENDPOINT",
                )
                result["security_flags"].append("CLOUD_METADATA_ENDPOINT")
            elif self._is_sensitive_ip(address):
                result.update(
                    is_sensitive=True,
                    network_category="INTERNAL_PRIVATE_NETWORK",
                )
                result["security_flags"].append("INTERNAL_PRIVATE_NETWORK")
            if "NON_CANONICAL_IP_LITERAL" in result["security_flags"]:
                result["is_sensitive"] = True
                if result["network_category"] == "PUBLIC_INTERNET":
                    result["network_category"] = "NON_CANONICAL_IP_LITERAL"
        else:
            labels = {label for label in hostname.split(".") if label}
            if labels.intersection(self.INTERNAL_DOMAIN_LABELS):
                result.update(
                    is_sensitive=True,
                    network_category="SENSITIVE_INTERNAL_DOMAIN",
                )
                result["security_flags"].append("SENSITIVE_INTERNAL_DOMAIN")
            try:
                resolved = [
                    str(ipaddress.ip_address(item))
                    for item in self.resolver(hostname, int(port))
                ]
                if not resolved:
                    raise OSError("DNS returned no addresses")
                result["resolved_ips"] = sorted(set(resolved))
                result["pinned_ip"] = result["resolved_ips"][0]
                for resolved_ip in result["resolved_ips"]:
                    resolved_address = ipaddress.ip_address(resolved_ip)
                    if self._is_sensitive_ip(resolved_address):
                        result.update(
                            is_sensitive=True,
                            network_category="DNS_RESOLVES_TO_INTERNAL",
                        )
                        result["security_flags"].append(
                            "DNS_RESOLVES_TO_INTERNAL"
                        )
                        break
            except (OSError, ValueError, socket.gaierror):
                result.update(
                    is_sensitive=True,
                    network_category="DNS_RESOLUTION_FAILED",
                )
                result["security_flags"].append("DNS_RESOLUTION_FAILED")

        if port in self.SENSITIVE_PORTS:
            result.update(
                is_sensitive=True,
                network_category="SENSITIVE_SERVICE_PORT",
            )
            result["security_flags"].append("SENSITIVE_SERVICE_PORT")
        return result

    @staticmethod
    def _connection_plan_from_analysis(
        target_url: str, analysis: Dict[str, Any]
    ) -> Dict[str, Any]:
        allowed = not analysis.get("is_sensitive", True)
        return {
            "allowed": allowed,
            "url": str(target_url),
            "hostname": analysis.get("hostname"),
            "port": analysis.get("port"),
            "pinned_ip": analysis.get("pinned_ip"),
            "resolved_ips": analysis.get("resolved_ips", []),
            "security_flags": analysis.get("security_flags", []),
            "analysis": analysis,
            "requirements": {
                "connect_to_pinned_ip": True,
                "preserve_host_header_and_tls_sni": True,
                "automatic_redirects": False,
            },
        }

    def build_enforced_connection_plan(self, target_url: str) -> Dict[str, Any]:
        """Return a DNS-pinned plan. Callers must connect to pinned_ip.

        A future HTTP adapter must preserve the original Host/SNI while opening
        the socket to pinned_ip, disable automatic redirects, and validate every
        redirect through this method again.
        """
        analysis = self._extract_and_analyze_target(target_url)
        return self._connection_plan_from_analysis(target_url, analysis)

    def validate_redirect_chain(
        self, urls: Iterable[str], max_redirects: int = 5
    ) -> Dict[str, Any]:
        chain = list(urls)
        if len(chain) - 1 > max_redirects:
            return {"allowed": False, "reason": "TOO_MANY_REDIRECTS", "plans": []}
        plans = [self.build_enforced_connection_plan(url) for url in chain]
        allowed = bool(plans) and all(plan["allowed"] for plan in plans)
        return {
            "allowed": allowed,
            "reason": "ALLOW" if allowed else "UNSAFE_REDIRECT_TARGET",
            "plans": plans,
        }

    def inspect_network_request(
        self,
        target_url: str,
        current_shield: str,
        active_intent: str,
        intent_risk: Any,
        user_id: str = "unknown_user",
        session_id: str = "default_session",
        correlation_id: Optional[str] = None,
        return_details: bool = False,
        source_id: Optional[str] = None,
        source_type: str = "OWNER_INPUT",
        content_risk: Any = None,
    ) -> Any:
        user_id = str(user_id or "unknown_user").strip()
        session_id = str(session_id or "default_session").strip()
        intent = str(active_intent or "UNKNOWN").strip().upper()
        if self.shield_manager is not None:
            current_shield = self.shield_manager.get_effective_shield(user_id)
        target_analysis = self._extract_and_analyze_target(target_url)
        hostname = target_analysis.get("hostname") or str(target_url)

        try:
            intelligence = self.orchestrator.synthesize_security_intelligence(
                user_id=user_id,
                intent=intent,
                action_type="NETWORK_REQUEST",
                target_resource=hostname,
                shield_state=current_shield,
                source_id=source_id or user_id,
                source_type=source_type,
                session_id=session_id,
            )
            if not isinstance(intelligence, dict):
                raise ValueError("Knowledge Orchestrator trả dữ liệu không hợp lệ")

            policy_ctx = intelligence.get("policy_context", {})
            intel_ctx = intelligence.get("intel_context", {})
            trust_ctx = intelligence.get("user_context", {})
            if not all(isinstance(item, dict) for item in (policy_ctx, intel_ctx, trust_ctx)):
                raise ValueError("Security intelligence thiếu context bắt buộc")

            user_trust = self._safe_score(
                trust_ctx.get("source_trust"), 50.0
            )
            intel_severity = self._safe_score(intel_ctx.get("severity_score"), 20.0)
            intrinsic_risk = self._safe_score(policy_ctx.get("intrinsic_risk"), 40.0)
            safe_content_risk = self._safe_score(
                content_risk if content_risk is not None else intent_risk,
                50.0,
            )

            intel_component = intel_severity * 0.35
            action_component = intrinsic_risk * 0.25
            intent_component = safe_content_risk * 0.20
            trust_penalty = (100.0 - user_trust) * 0.20
            multiplier = 1.5 if target_analysis.get("is_sensitive") else 1.0
            if target_analysis.get("network_category") == "FORBIDDEN_PROTOCOL":
                multiplier += 0.5

            raw_risk = (
                intel_component + action_component + intent_component + trust_penalty
            )
            final_risk = round(min(raw_risk * multiplier, 100.0), 2)
            if target_analysis.get("network_category") == "CLOUD_METADATA_ENDPOINT":
                final_risk = max(final_risk, 90.0)
            risk_breakdown = {
                "intel_component": round(intel_component, 2),
                "action_component": round(action_component, 2),
                "intent_component": round(intent_component, 2),
                "content_risk_input": round(safe_content_risk, 2),
                "trust_penalty": round(trust_penalty, 2),
                "context_multiplier": round(multiplier, 2),
                "final_risk": final_risk,
            }

            mandatory_actions = {
                str(item).upper()
                for item in intel_ctx.get("mandatory_actions", [])
            }
            policy_rule = str(policy_ctx.get("verdict_rule", "DENY")).upper()
            shield_evaluation = (
                self.shield_manager.evaluate_action(
                    user_id,
                    {
                        "type": "NETWORK_REQUEST",
                        "target": str(target_url),
                        "classification": target_analysis.get(
                            "network_category", "UNKNOWN"
                        ),
                        "trust_score": user_trust,
                        "dns_validated": bool(
                            target_analysis.get("resolved_ips")
                        )
                        and "DNS_RESOLUTION_FAILED"
                        not in target_analysis.get("security_flags", []),
                    },
                )
                if self.shield_manager is not None
                else {"verdict": "ALLOW", "evaluations": []}
            )
            shield_verdict = str(
                shield_evaluation.get("verdict", "DENY")
            ).upper()
            deny_flags = {
                "NON_CANONICAL_IP_LITERAL",
                "CLOUD_METADATA_ENDPOINT",
                "INTERNAL_PRIVATE_NETWORK",
                "DNS_RESOLVES_TO_INTERNAL",
                "DNS_RESOLUTION_FAILED",
            }
            forced_deny = (
                target_analysis.get("network_category") in {
                "FORBIDDEN_PROTOCOL",
                "INVALID_NETWORK_TARGET",
                "INVALID_NETWORK_PORT",
                "CLOUD_METADATA_ENDPOINT",
                "NON_CANONICAL_IP_LITERAL",
                "DNS_RESOLVES_TO_INTERNAL",
                "DNS_RESOLUTION_FAILED",
                }
                or bool(
                    deny_flags.intersection(
                        target_analysis.get("security_flags", [])
                    )
                )
            )

            risk_verdict = (
                "DENY"
                if final_risk >= 80.0
                else (
                    "REQUEST_APPROVAL"
                    if final_risk >= 55.0
                    else "ALLOW"
                )
            )
            policy_verdict = (
                "DENY"
                if forced_deny
                or "DENY" in mandatory_actions
                or policy_rule == "DENY"
                else (
                    "REQUEST_APPROVAL"
                    if policy_rule == "REQUEST_APPROVAL"
                    or target_analysis.get("is_sensitive")
                    else "ALLOW"
                )
            )
            # A sensitive target while a shield is elevated is a shield-layer
            # restriction, not evidence that the calculated risk is higher.
            if (
                target_analysis.get("is_sensitive")
                and current_shield != "Shield 0 (Normal)"
                and shield_verdict == "ALLOW"
            ):
                shield_verdict = "DENY"
            verdict_rank = {
                "ALLOW": 0,
                "REQUEST_APPROVAL": 1,
                "DENY": 2,
            }
            verdicts = {
                "RISK": risk_verdict,
                "POLICY": policy_verdict,
                "SHIELD": shield_verdict,
            }
            final_verdict = max(
                verdicts.values(), key=lambda item: verdict_rank[item]
            )
            strictest_sources = sorted(
                source
                for source, item in verdicts.items()
                if item == final_verdict and item != risk_verdict
            )
            override_reason = (
                "+".join(strictest_sources) + "_OVERRIDE"
                if strictest_sources
                else "NONE"
            )
            verdict = final_verdict

            print(
                f"🌐 [NETWORK GUARD] Host [{hostname}] | "
                f"Category [{target_analysis.get('network_category')}] | "
                f"Verdict [{verdict}] | Risk [{final_risk}/100]"
            )
            self._emit_assessment(
                target_analysis=target_analysis,
                verdict=verdict,
                final_risk=final_risk,
                risk_breakdown=risk_breakdown,
                current_shield=current_shield,
                active_intent=intent,
                intel_ctx=intel_ctx,
                shield_evaluation=shield_evaluation,
                risk_verdict=risk_verdict,
                policy_verdict=policy_verdict,
                shield_verdict=shield_verdict,
                final_verdict=final_verdict,
                override_reason=override_reason,
                user_id=user_id,
                session_id=session_id,
                correlation_id=correlation_id,
                source_id=source_id or user_id,
                source_type=source_type,
            )
            if return_details:
                return {
                    "verdict": verdict,
                    "calculated_risk": final_risk,
                    "calculated_risk_score": final_risk,
                    "risk_verdict": risk_verdict,
                    "policy_verdict": policy_verdict,
                    "shield_verdict": shield_verdict,
                    "final_verdict": final_verdict,
                    "override_reason": override_reason,
                    "connection_plan": self._connection_plan_from_analysis(
                        target_url, target_analysis
                    ),
                }
            return verdict
        except Exception as error:
            print(f"❌ [Network Guard] Lỗi kiểm soát mạng: {error}")
            self._emit_failure(
                hostname, user_id, str(error), session_id, correlation_id
            )
            if return_details:
                return {
                    "verdict": "DENY",
                    "calculated_risk": None,
                    "calculated_risk_score": None,
                    "risk_verdict": "UNAVAILABLE",
                    "policy_verdict": "UNAVAILABLE",
                    "shield_verdict": "UNAVAILABLE",
                    "final_verdict": "DENY",
                    "override_reason": "NETWORK_GUARD_FAILURE",
                    "connection_plan": {
                        "allowed": False,
                        "url": str(target_url),
                        "reason": "NETWORK_GUARD_FAILURE",
                    },
                }
            return "DENY"

    def _emit_assessment(
        self,
        target_analysis: Dict[str, Any],
        verdict: str,
        final_risk: float,
        risk_breakdown: Dict[str, Any],
        current_shield: str,
        active_intent: str,
        intel_ctx: Dict[str, Any],
        shield_evaluation: Dict[str, Any],
        risk_verdict: str,
        policy_verdict: str,
        shield_verdict: str,
        final_verdict: str,
        override_reason: str,
        user_id: str,
        session_id: str,
        correlation_id: Optional[str],
        source_id: Optional[str],
        source_type: str,
    ) -> None:
        metadata = {
            "event_id": f"network_{time.time_ns()}",
            "event_type": "NETWORK_ASSESSMENT",
            "source_service": "NetworkGuardService",
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "user_id": user_id,
            "actor_id": user_id,
            "source_id": str(source_id or user_id),
            "source_type": str(source_type or "OWNER_INPUT").upper(),
            "session_id": session_id,
        }
        if correlation_id:
            metadata["correlation_id"] = str(correlation_id)

        self.event_bus.publish(
            {
                "metadata": metadata,
                "payload": {
                    "active_shield": current_shield,
                    "user_intent": active_intent,
                    "attempted_action": "NETWORK_REQUEST",
                    "target_resource": target_analysis.get("hostname", ""),
                    "scheme": target_analysis.get("scheme"),
                    "port": target_analysis.get("port"),
                    "network_category": target_analysis.get("network_category"),
                    "security_flags": target_analysis.get("security_flags", []),
                    "resolved_ips": target_analysis.get("resolved_ips", []),
                    "pinned_ip": target_analysis.get("pinned_ip"),
                    "calculated_risk_score": final_risk,
                    "calculated_risk": final_risk,
                    "risk_breakdown": risk_breakdown,
                    "risk_verdict": risk_verdict,
                    "policy_verdict": policy_verdict,
                    "shield_verdict": shield_verdict,
                    "final_verdict": final_verdict,
                    "override_reason": override_reason,
                    "verdict": verdict,
                    "shield_evaluation": shield_evaluation,
                    "threat_intel_snapshot": intel_ctx,
                },
            }
        )

    def _emit_failure(
        self,
        hostname: str,
        user_id: str,
        error_message: str,
        session_id: str,
        correlation_id: Optional[str],
    ) -> None:
        metadata = {
            "event_id": f"network_fail_{time.time_ns()}",
            "event_type": "SECURITY_SERVICE_FAILURE",
            "source_service": "NetworkGuardService",
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "user_id": user_id,
            "session_id": session_id,
        }
        if correlation_id:
            metadata["correlation_id"] = str(correlation_id)
        self.event_bus.publish(
            {
                "metadata": metadata,
                "payload": {
                    "failed_component": "NetworkGuardInspection",
                    "error_details": error_message,
                    "target_resource": hostname,
                    "enforced_verdict": "DENY",
                },
            }
        )
