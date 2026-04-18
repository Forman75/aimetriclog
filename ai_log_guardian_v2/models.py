
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any


@dataclass
class Event:
    event_id: str
    timestamp: str
    username: str
    role: str
    source_ip: str
    country: str
    city: str
    device: str
    event_type: str
    outcome: str
    auth_method: str
    description: str
    is_attack: bool = False
    attack_type: str = ""
    scenario_id: str = ""
    source_kind: str = "synthetic"
    final_score: float = 0.0
    severity: str = "INFO"
    predicted_suspicious: bool = False
    mode_scores: dict[str, float] = field(default_factory=dict)
    score_components: dict[str, float] = field(default_factory=dict)
    reasons: list[str] = field(default_factory=list)
    evidence_tags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        row = asdict(self)
        row["reasons"] = " | ".join(self.reasons)
        row["evidence_tags"] = " | ".join(self.evidence_tags)
        row["mode_scores"] = dict(self.mode_scores)
        row["score_components"] = dict(self.score_components)
        return row


@dataclass
class Incident:
    incident_id: str
    incident_type: str
    severity: str
    confidence: float
    start_time: str
    end_time: str
    entities: list[str]
    event_ids: list[str]
    summary: str
    detection_mode: str
    attack_type_truth: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "incident_type": self.incident_type,
            "severity": self.severity,
            "confidence": round(self.confidence, 1),
            "start_time": self.start_time,
            "end_time": self.end_time,
            "entities": ", ".join(self.entities),
            "event_ids": ", ".join(self.event_ids),
            "summary": self.summary,
            "detection_mode": self.detection_mode,
            "attack_type_truth": self.attack_type_truth,
        }


@dataclass
class UserBehaviorProfile:
    username: str
    role: str
    home_country: str
    expected_hours: list[int] = field(default_factory=list)
    hour_histogram: dict[int, int] = field(default_factory=dict)
    countries_seen: dict[str, int] = field(default_factory=dict)
    devices_seen: dict[str, int] = field(default_factory=dict)
    auth_methods_seen: dict[str, int] = field(default_factory=dict)
    success_count: int = 0
    failure_count: int = 0
    avg_failures_per_day: float = 0.0
    trusted_ip_prefixes: dict[str, int] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    def to_lines(self) -> list[str]:
        top_countries = ", ".join(
            f"{country} ({count})"
            for country, count in sorted(self.countries_seen.items(), key=lambda item: item[1], reverse=True)[:5]
        ) or "—"
        top_devices = ", ".join(
            f"{device} ({count})"
            for device, count in sorted(self.devices_seen.items(), key=lambda item: item[1], reverse=True)[:5]
        ) or "—"
        expected_hours = ", ".join(str(h) for h in self.expected_hours[:10]) or "—"
        return [
            f"Пользователь: {self.username} | роль: {self.role}",
            f"Домашняя страна: {self.home_country}",
            f"Типичные часы входа: {expected_hours}",
            f"Страны из профиля: {top_countries}",
            f"Устройства из профиля: {top_devices}",
            f"Успешных входов в обучающем окне: {self.success_count}",
            f"Неудачных попыток в обучающем окне: {self.failure_count}",
            f"Среднее число отказов в день: {self.avg_failures_per_day:.2f}",
        ] + [f"Примечание: {note}" for note in self.notes]


@dataclass
class DetectionMetrics:
    mode: str
    threshold: float
    tp: int = 0
    fp: int = 0
    fn: int = 0
    tn: int = 0
    precision: float = 0.0
    recall: float = 0.0
    accuracy: float = 0.0
    f1: float = 0.0
    false_positive_rate: float = 0.0
    detected_attack_types: dict[str, int] = field(default_factory=dict)
    truth_attack_types: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "threshold": self.threshold,
            "tp": self.tp,
            "fp": self.fp,
            "fn": self.fn,
            "tn": self.tn,
            "precision": round(self.precision, 3),
            "recall": round(self.recall, 3),
            "accuracy": round(self.accuracy, 3),
            "f1": round(self.f1, 3),
            "false_positive_rate": round(self.false_positive_rate, 3),
            "detected_attack_types": ", ".join(
                f"{k}: {v}" for k, v in sorted(self.detected_attack_types.items())
            ),
            "truth_attack_types": ", ".join(
                f"{k}: {v}" for k, v in sorted(self.truth_attack_types.items())
            ),
        }
