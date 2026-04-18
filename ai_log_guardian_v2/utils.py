
from __future__ import annotations

import json
import math
import random
from datetime import datetime, timedelta
from pathlib import Path


DATE_FMT = "%Y-%m-%d %H:%M:%S"

COUNTRY_COORDS = {
    "RU": (55.7558, 37.6176),
    "KZ": (43.2389, 76.8897),
    "TR": (41.0082, 28.9784),
    "DE": (52.5200, 13.4050),
    "FR": (48.8566, 2.3522),
    "GB": (51.5074, -0.1278),
    "US": (40.7128, -74.0060),
    "CA": (45.4215, -75.6972),
    "CN": (39.9042, 116.4074),
    "IN": (28.6139, 77.2090),
    "BR": (-15.7939, -47.8828),
    "AE": (25.2048, 55.2708),
}

COUNTRY_CITIES = {
    "RU": ["Москва", "Санкт-Петербург", "Новосибирск"],
    "KZ": ["Алматы", "Астана"],
    "TR": ["Стамбул", "Анкара"],
    "DE": ["Берлин", "Мюнхен"],
    "FR": ["Париж", "Лион"],
    "GB": ["Лондон", "Манчестер"],
    "US": ["Нью-Йорк", "Чикаго", "Сан-Франциско"],
    "CA": ["Оттава", "Торонто"],
    "CN": ["Пекин", "Шанхай"],
    "IN": ["Дели", "Мумбаи"],
    "BR": ["Бразилиа", "Сан-Паулу"],
    "AE": ["Дубай", "Абу-Даби"],
}


def dt_to_str(value: datetime) -> str:
    return value.strftime(DATE_FMT)


def str_to_dt(value: str) -> datetime:
    return datetime.strptime(value, DATE_FMT)


def clamp(value: float, low: float = 0.0, high: float = 100.0) -> float:
    return max(low, min(high, value))


def random_ip(rng: random.Random, country: str) -> str:
    if country in {"RU", "KZ"}:
        return f"10.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
    if country in {"DE", "FR", "GB"}:
        return f"172.{rng.randint(16, 31)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
    return ".".join(str(rng.randint(1, 254)) for _ in range(4))


def ip_prefix(ip: str) -> str:
    parts = ip.split(".")
    return ".".join(parts[:2]) if len(parts) >= 2 else ip


def haversine_km(a: tuple[float, float], b: tuple[float, float]) -> float:
    lat1, lon1 = a
    lat2, lon2 = b
    r = 6371.0
    phi1 = math.radians(lat1)
    phi2 = math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlambda = math.radians(lon2 - lon1)
    x = math.sin(dphi / 2) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(dlambda / 2) ** 2
    return 2 * r * math.atan2(math.sqrt(x), math.sqrt(1 - x))


def ensure_suffix(path: str | Path, suffix: str) -> Path:
    target = Path(path)
    if target.suffix.lower() != suffix.lower():
        return target.with_suffix(suffix)
    return target


def dump_json(data, path: str | Path) -> None:
    Path(path).write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def rolling_window(values: list[datetime], current: datetime, delta: timedelta) -> list[datetime]:
    return [item for item in values if current - item <= delta]


def choose_city(rng: random.Random, country: str) -> str:
    return rng.choice(COUNTRY_CITIES.get(country, [country]))
