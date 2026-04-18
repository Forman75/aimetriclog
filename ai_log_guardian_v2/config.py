
from __future__ import annotations

import json
from pathlib import Path

DEFAULT_CONFIG = {
    "thresholds": {
        "suspicious_score": 45,
        "high_score": 65,
        "critical_score": 82,
        "night_admin_start": 0,
        "night_admin_end": 6,
        "impossible_travel_kmh": 900,
    },
    "weights": {
        "time": 0.18,
        "geo": 0.25,
        "device": 0.14,
        "auth": 0.28,
        "volume": 0.15,
    },
    "behavior": {
        "training_fraction": 0.35,
        "allow_new_items_in_training_only": True,
        "trusted_countries": ["RU", "KZ", "DE", "TR"],
        "trusted_auth_methods": ["PASSWORD", "PASSWORD+MFA", "SSO"],
    },
    "generator": {
        "user_count": 28,
        "days": 7,
        "normal_events": 520,
        "seed": 42,
        "scenarios": {
            "brute_force": True,
            "password_spraying": True,
            "impossible_travel": True,
            "blocked_account": True,
            "stealth_attack": True,
            "service_account_abuse": True,
            "credential_stuffing": True,
        },
    },
}


def load_config(path: str | Path) -> dict:
    candidate = Path(path)
    if not candidate.exists():
        return json.loads(json.dumps(DEFAULT_CONFIG))
    return json.loads(candidate.read_text(encoding="utf-8"))


def save_config(config: dict, path: str | Path) -> None:
    Path(path).write_text(json.dumps(config, ensure_ascii=False, indent=2), encoding="utf-8")
