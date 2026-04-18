
from __future__ import annotations

import csv
import json
from pathlib import Path

from .models import DetectionMetrics, Event, Incident, UserBehaviorProfile
from .utils import ensure_suffix


def export_events_csv(events: list[Event], path: str | Path) -> Path:
    target = ensure_suffix(path, ".csv")
    rows = [event.to_dict() for event in events]
    if not rows:
        target.write_text("", encoding="utf-8")
        return target
    with target.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
    return target


def export_events_json(events: list[Event], path: str | Path) -> Path:
    target = ensure_suffix(path, ".json")
    target.write_text(json.dumps([event.to_dict() for event in events], ensure_ascii=False, indent=2), encoding="utf-8")
    return target


def export_incidents_csv(incidents: list[Incident], path: str | Path) -> Path:
    target = ensure_suffix(path, ".csv")
    rows = [incident.to_dict() for incident in incidents]
    if not rows:
        target.write_text("", encoding="utf-8")
        return target
    with target.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
    return target


def export_incidents_json(incidents: list[Incident], path: str | Path) -> Path:
    target = ensure_suffix(path, ".json")
    target.write_text(json.dumps([incident.to_dict() for incident in incidents], ensure_ascii=False, indent=2), encoding="utf-8")
    return target


def export_profiles_json(profiles: dict[str, UserBehaviorProfile], path: str | Path) -> Path:
    target = ensure_suffix(path, ".json")
    payload = {username: profile.to_lines() for username, profile in profiles.items()}
    target.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return target


def build_report_text(
    events: list[Event],
    incidents: list[Incident],
    metrics: DetectionMetrics,
    mode_comparison: list[DetectionMetrics],
    profiles: dict[str, UserBehaviorProfile],
) -> str:
    suspicious_events = [event for event in events if event.predicted_suspicious]
    high_events = [event for event in events if event.severity in {"HIGH", "CRITICAL"}]
    attack_events = [event for event in events if event.is_attack]
    profile_count = len(profiles)

    comparison_lines = []
    for item in mode_comparison:
        comparison_lines.append(
            f"- {item.mode}: precision={item.precision:.3f}, recall={item.recall:.3f}, "
            f"F1={item.f1:.3f}, FP rate={item.false_positive_rate:.3f}"
        )

    top_incidents = sorted(incidents, key=lambda inc: inc.confidence, reverse=True)[:5]
    incident_lines = [
        f"{idx+1}. {incident.incident_type} | severity={incident.severity} | confidence={incident.confidence:.1f} | "
        f"событий={len(incident.event_ids)} | сущности={', '.join(incident.entities[:4])}"
        for idx, incident in enumerate(top_incidents)
    ] or ["Инциденты не обнаружены."]

    top_reasons = {}
    for event in suspicious_events:
        for tag in event.evidence_tags:
            top_reasons[tag] = top_reasons.get(tag, 0) + 1
    reason_lines = [
        f"- {tag}: {count}"
        for tag, count in sorted(top_reasons.items(), key=lambda item: item[1], reverse=True)[:8]
    ] or ["- Нет выраженных паттернов."]

    return (
        "АВТОМАТИЧЕСКИЙ АНАЛИТИЧЕСКИЙ ОТЧЁТ\n"
        "=================================\n\n"
        "1. Цель эксперимента\n"
        "Оценить возможность выявления нарушений безопасности на основе анализа журналов событий входа в систему "
        "с применением гибридного explainable AI-подхода.\n\n"
        "2. Данные и экспериментальный стенд\n"
        f"- Всего событий: {len(events)}\n"
        f"- Подозрительных событий: {len(suspicious_events)}\n"
        f"- High/Critical событий: {len(high_events)}\n"
        f"- Истинно атакующих событий (ground truth): {len(attack_events)}\n"
        f"- Построено поведенческих профилей: {profile_count}\n"
        f"- Выявлено инцидентов: {len(incidents)}\n\n"
        "3. Метод анализа\n"
        "Используется гибридный подход, объединяющий экспертные правила корреляции, поведенческий профиль пользователя "
        "и интегральную оценку риска по компонентам: time, geo, device, auth, volume.\n\n"
        "4. Метрики качества текущего режима\n"
        f"- Mode: {metrics.mode}\n"
        f"- TP={metrics.tp}, FP={metrics.fp}, FN={metrics.fn}, TN={metrics.tn}\n"
        f"- Precision={metrics.precision:.3f}\n"
        f"- Recall={metrics.recall:.3f}\n"
        f"- Accuracy={metrics.accuracy:.3f}\n"
        f"- F1-score={metrics.f1:.3f}\n"
        f"- False positive rate={metrics.false_positive_rate:.3f}\n\n"
        "5. Сравнение режимов анализа\n"
        + "\n".join(comparison_lines)
        + "\n\n6. Наиболее значимые инциденты\n"
        + "\n".join(incident_lines)
        + "\n\n7. Наиболее частые признаки срабатывания\n"
        + "\n".join(reason_lines)
        + "\n\n8. Вывод\n"
        "Гибридный режим позволяет объединить точность экспертных правил и гибкость поведенческого анализа. "
        "Наличие объяснений по каждому событию уменьшает непрозрачность решения и упрощает интерпретацию результатов "
        "в рамках научной статьи и практической защиты проекта.\n"
    )
