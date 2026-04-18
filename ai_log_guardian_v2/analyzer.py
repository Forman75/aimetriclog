
from __future__ import annotations

import copy
import statistics
from collections import Counter, defaultdict
from datetime import timedelta

from .config import DEFAULT_CONFIG
from .models import DetectionMetrics, Event, Incident, UserBehaviorProfile
from .utils import COUNTRY_COORDS, clamp, dt_to_str, haversine_km, ip_prefix, rolling_window, str_to_dt


class HybridAIAnalyzer:
    MODES = {
        "rules": "Правила",
        "behavior": "Поведенческий анализ",
        "hybrid": "Гибридный режим",
    }

    def __init__(self, config: dict | None = None):
        self.config = copy.deepcopy(config or DEFAULT_CONFIG)

    def update_config(self, config: dict) -> None:
        self.config = copy.deepcopy(config)

    def build_profiles(self, events: list[Event]) -> tuple[dict[str, UserBehaviorProfile], set[str]]:
        if not events:
            return {}, set()
        ordered = sorted(events, key=lambda e: e.timestamp)
        train_fraction = self.config["behavior"]["training_fraction"]
        split_idx = max(1, int(len(ordered) * train_fraction))
        training = ordered[:split_idx]
        training_ids = {event.event_id for event in training}

        by_user: dict[str, UserBehaviorProfile] = {}
        daily_failures = defaultdict(Counter)

        for event in training:
            ts = str_to_dt(event.timestamp)
            profile = by_user.setdefault(
                event.username,
                UserBehaviorProfile(
                    username=event.username,
                    role=event.role,
                    home_country=event.country,
                ),
            )
            if event.outcome == "SUCCESS":
                profile.success_count += 1
                profile.hour_histogram[ts.hour] = profile.hour_histogram.get(ts.hour, 0) + 1
                profile.countries_seen[event.country] = profile.countries_seen.get(event.country, 0) + 1
                profile.devices_seen[event.device] = profile.devices_seen.get(event.device, 0) + 1
                profile.auth_methods_seen[event.auth_method] = profile.auth_methods_seen.get(event.auth_method, 0) + 1
                profile.trusted_ip_prefixes[ip_prefix(event.source_ip)] = profile.trusted_ip_prefixes.get(ip_prefix(event.source_ip), 0) + 1
            else:
                profile.failure_count += 1
                daily_failures[event.username][ts.date().isoformat()] += 1

        for profile in by_user.values():
            hours = [
                hour
                for hour, count in sorted(profile.hour_histogram.items(), key=lambda item: item[1], reverse=True)
                for _ in range(count)
            ]
            if hours:
                profile.expected_hours = sorted({hour for hour, count in profile.hour_histogram.items() if count >= max(1, profile.success_count // 10)})
                if not profile.expected_hours:
                    profile.expected_hours = sorted(profile.hour_histogram)
            failures = daily_failures.get(profile.username, {})
            profile.avg_failures_per_day = (
                statistics.mean(failures.values()) if failures else 0.0
            )
            if profile.role == "Сервисная учётная запись":
                profile.notes.append("Сервисная учётная запись не должна использовать интерактивные браузерные входы.")
            if profile.role == "Администратор":
                profile.notes.append("Для администраторов критичны ночные и географически нетипичные входы.")
        return by_user, training_ids

    def _severity_from_score(self, score: float) -> str:
        if score >= self.config["thresholds"]["critical_score"]:
            return "CRITICAL"
        if score >= self.config["thresholds"]["high_score"]:
            return "HIGH"
        if score >= self.config["thresholds"]["suspicious_score"]:
            return "MEDIUM"
        return "INFO"

    def _final_score(self, mode: str, rules_score: float, behavior_score: float) -> float:
        if mode == "rules":
            return clamp(rules_score)
        if mode == "behavior":
            return clamp(behavior_score)
        return clamp(0.58 * rules_score + 0.42 * behavior_score)

    def analyze(
        self,
        events: list[Event],
        mode: str = "hybrid",
    ) -> tuple[list[Event], list[Incident], dict[str, UserBehaviorProfile], DetectionMetrics]:
        profiles, training_ids = self.build_profiles(events)
        ordered = sorted(copy.deepcopy(events), key=lambda e: e.timestamp)
        incidents: list[Incident] = []
        incident_keys: set[tuple] = set()

        failures_by_user: dict[str, list] = defaultdict(list)
        failures_by_ip: dict[str, list] = defaultdict(list)
        unique_users_by_ip: dict[str, list[tuple]] = defaultdict(list)
        last_success_by_user: dict[str, Event] = {}
        locked_users: set[str] = set()

        weights = self.config["weights"]
        thresholds = self.config["thresholds"]

        for event in ordered:
            ts = str_to_dt(event.timestamp)
            profile = profiles.get(event.username)
            reasons: list[str] = []
            evidence_tags: list[str] = []
            components = {key: 0.0 for key in ("time", "geo", "device", "auth", "volume")}
            rule_score = 0.0
            behavior_score = 0.0

            if event.event_id in training_ids:
                reasons.append("Событие входит в обучающее окно профиля.")
            if profile:
                if event.outcome == "SUCCESS":
                    if profile.expected_hours and ts.hour not in profile.expected_hours:
                        rarity = min(abs(ts.hour - hour) for hour in profile.expected_hours)
                        delta = 12 if rarity >= 8 else 7 if rarity >= 4 else 3
                        components["time"] += min(100, 16 + delta * 4)
                        reasons.append(f"+{components['time']:.0f} к time: вход в нетипичное время ({ts.hour}:00).")
                        evidence_tags.append("RARE_HOUR")
                    if profile.countries_seen and event.country not in profile.countries_seen:
                        components["geo"] += 55
                        reasons.append(f"+55 к geo: новая страна для пользователя ({event.country}).")
                        evidence_tags.append("NEW_COUNTRY")
                    if profile.devices_seen and event.device not in profile.devices_seen:
                        components["device"] += 45
                        reasons.append(f"+45 к device: новое устройство ({event.device}).")
                        evidence_tags.append("NEW_DEVICE")
                    if profile.auth_methods_seen and event.auth_method not in profile.auth_methods_seen:
                        components["device"] += 18
                        reasons.append(f"+18 к device: новый способ аутентификации ({event.auth_method}).")
                        evidence_tags.append("NEW_AUTH_METHOD")
                    if ip_prefix(event.source_ip) not in profile.trusted_ip_prefixes:
                        components["geo"] += 18
                        reasons.append(f"+18 к geo: ранее не встречавшийся сетевой префикс {ip_prefix(event.source_ip)}.")
                        evidence_tags.append("NEW_IP_PREFIX")
                else:
                    failures_baseline = profile.avg_failures_per_day
                    if failures_baseline <= 1 and event.event_type in {"LOGIN_FAILURE", "MFA_FAILURE"}:
                        components["auth"] += 8

            if event.role == "Администратор" and thresholds["night_admin_start"] <= ts.hour < thresholds["night_admin_end"]:
                rule_score += 70
                components["time"] += 70
                reasons.append("+70 к time/rules: ночной вход администратора.")
                evidence_tags.append("ADMIN_NIGHT")

            if event.role == "Сервисная учётная запись" and event.auth_method == "PASSWORD":
                rule_score += 78
                components["device"] += 78
                reasons.append("+78 к device/rules: сервисная учётная запись использует интерактивный парольный вход.")
                evidence_tags.append("SERVICE_ACCOUNT_INTERACTIVE")

            if event.event_type == "ACCOUNT_LOCKED":
                locked_users.add(event.username)
                rule_score += 50
                components["auth"] += 50
                reasons.append("+50 к auth: учётная запись была заблокирована.")
                evidence_tags.append("ACCOUNT_LOCKED")

            failures_by_user[event.username] = rolling_window(failures_by_user[event.username], ts, timedelta(minutes=30))
            failures_by_ip[event.source_ip] = rolling_window(failures_by_ip[event.source_ip], ts, timedelta(minutes=20))
            unique_users_by_ip[event.source_ip] = [
                item for item in unique_users_by_ip[event.source_ip]
                if ts - item[0] <= timedelta(minutes=25)
            ]

            if event.event_type in {"LOGIN_FAILURE", "MFA_FAILURE"}:
                failures_by_user[event.username].append(ts)
                failures_by_ip[event.source_ip].append(ts)
                unique_users_by_ip[event.source_ip].append((ts, event.username))

            if len(failures_by_user[event.username]) >= 5:
                rule_score += 40
                components["auth"] += 40
                reasons.append("+40 к auth/rules: серия отказов по одной учётной записи.")
                evidence_tags.append("MULTI_FAILURE_USER")
            if len(failures_by_ip[event.source_ip]) >= 6:
                rule_score += 55
                components["volume"] += 55
                reasons.append("+55 к volume/rules: высокая частота отказов с одного IP.")
                evidence_tags.append("IP_FAILURE_BURST")
            attacked_users = {username for _, username in unique_users_by_ip[event.source_ip]}
            if len(attacked_users) >= 5:
                rule_score += 60
                components["volume"] += 60
                reasons.append("+60 к volume/rules: один IP атакует несколько учётных записей.")
                evidence_tags.append("PASSWORD_SPRAYING_PATTERN")

            if event.username in locked_users and event.event_type != "ACCOUNT_LOCKED":
                rule_score += 45
                components["auth"] += 45
                reasons.append("+45 к auth/rules: активность после блокировки учётной записи.")
                evidence_tags.append("LOCKED_ACCOUNT_ACTIVITY")

            if event.outcome == "SUCCESS":
                recent_failures = [x for x in failures_by_user[event.username] if ts - x <= timedelta(minutes=25)]
                if len(recent_failures) >= 5:
                    rule_score += 60
                    components["auth"] += 60
                    reasons.append("+60 к auth/rules: успешный вход сразу после серии отказов.")
                    evidence_tags.append("SUCCESS_AFTER_FAILURES")

                previous = last_success_by_user.get(event.username)
                if previous:
                    prev_dt = str_to_dt(previous.timestamp)
                    hours = max((ts - prev_dt).total_seconds() / 3600, 0.01)
                    if previous.country in COUNTRY_COORDS and event.country in COUNTRY_COORDS:
                        distance = haversine_km(COUNTRY_COORDS[previous.country], COUNTRY_COORDS[event.country])
                        speed = distance / hours
                        if speed >= thresholds["impossible_travel_kmh"]:
                            rule_score += 75
                            components["geo"] += 75
                            reasons.append(
                                f"+75 к geo/rules: невозможное перемещение {previous.country}→{event.country} за {hours:.1f} ч."
                            )
                            evidence_tags.append("IMPOSSIBLE_TRAVEL")
                last_success_by_user[event.username] = event

            behavior_score = sum(components[name] * weight for name, weight in weights.items())
            final_score = self._final_score(mode, rule_score, behavior_score)
            event.mode_scores = {
                "rules": round(clamp(rule_score), 2),
                "behavior": round(clamp(behavior_score), 2),
                "hybrid": round(clamp(0.58 * rule_score + 0.42 * behavior_score), 2),
            }
            event.score_components = {name: round(clamp(value), 2) for name, value in components.items()}
            event.final_score = round(final_score, 2)
            event.severity = self._severity_from_score(final_score)
            event.predicted_suspicious = final_score >= thresholds["suspicious_score"]
            event.reasons = reasons or ["Признаки аномалии не выявлены."]
            event.evidence_tags = evidence_tags or ["BASELINE_OK"]

        incidents = self._build_incidents(ordered, mode)
        metrics = self.calculate_metrics(ordered, mode)
        return ordered, incidents, profiles, metrics

    def _build_incidents(self, events: list[Event], mode: str) -> list[Incident]:
        incidents: list[Incident] = []
        added = set()

        events_by_scenario = defaultdict(list)
        for event in events:
            if event.predicted_suspicious and event.scenario_id:
                events_by_scenario[event.scenario_id].append(event)

        for scenario_id, scenario_events in events_by_scenario.items():
            scenario_events.sort(key=lambda e: e.timestamp)
            first = scenario_events[0]
            last = scenario_events[-1]
            key = (scenario_id, first.attack_type)
            if key in added:
                continue
            added.add(key)
            confidence = max(event.final_score for event in scenario_events)
            severity = max(
                scenario_events,
                key=lambda e: {"INFO": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}[e.severity]
            ).severity
            entities = sorted({first.username, first.source_ip, first.country})
            incidents.append(Incident(
                incident_id=f"INC-{len(incidents)+1:04d}",
                incident_type=self._incident_title(first.attack_type or "suspicious_activity", scenario_events),
                severity=severity,
                confidence=confidence,
                start_time=first.timestamp,
                end_time=last.timestamp,
                entities=entities,
                event_ids=[event.event_id for event in scenario_events],
                summary=self._incident_summary(first.attack_type, scenario_events),
                detection_mode=mode,
                attack_type_truth=first.attack_type,
            ))

        # add rule-derived incidents for unknown suspicious bursts
        by_ip = defaultdict(list)
        for event in events:
            if event.predicted_suspicious:
                by_ip[event.source_ip].append(event)
        for ip, items in by_ip.items():
            burst = [item for item in items if "IP_FAILURE_BURST" in item.evidence_tags or "PASSWORD_SPRAYING_PATTERN" in item.evidence_tags]
            if len(burst) >= 4:
                key = ("derived_ip", ip)
                if key in added:
                    continue
                added.add(key)
                burst.sort(key=lambda e: e.timestamp)
                incident_type = "Подозрительная активность IP-адреса"
                incidents.append(Incident(
                    incident_id=f"INC-{len(incidents)+1:04d}",
                    incident_type=incident_type,
                    severity="HIGH",
                    confidence=max(item.final_score for item in burst),
                    start_time=burst[0].timestamp,
                    end_time=burst[-1].timestamp,
                    entities=[ip] + sorted({item.username for item in burst})[:4],
                    event_ids=[item.event_id for item in burst],
                    summary=f"IP {ip} демонстрирует коррелированную подозрительную активность по нескольким событиям.",
                    detection_mode=mode,
                ))

        incidents.sort(key=lambda item: item.start_time)
        return incidents

    def _incident_title(self, attack_type: str, events: list[Event]) -> str:
        mapping = {
            "brute_force": "Brute force / подбор пароля",
            "password_spraying": "Password spraying",
            "impossible_travel": "Impossible travel",
            "blocked_account": "Активность по заблокированной учётной записи",
            "stealth_attack": "Низкоинтенсивная распределённая атака",
            "service_account_abuse": "Аномалия сервисной учётной записи",
            "credential_stuffing": "Credential stuffing",
        }
        return mapping.get(attack_type, f"Подозрительная активность ({len(events)} событий)")

    def _incident_summary(self, attack_type: str, events: list[Event]) -> str:
        user_list = sorted({event.username for event in events})
        ip_list = sorted({event.source_ip for event in events})
        if attack_type == "impossible_travel":
            return f"Обнаружены географически несовместимые успешные входы для пользователя {user_list[0]}."
        if attack_type == "password_spraying":
            return f"С IP {ip_list[0]} выполнялись неудачные попытки входа в несколько учётных записей: {', '.join(user_list[:6])}."
        if attack_type == "brute_force":
            return f"Для пользователя {user_list[0]} обнаружена серия отказов и последующий успешный вход с одного IP."
        if attack_type == "service_account_abuse":
            return f"Сервисная учётная запись {user_list[0]} использовалась интерактивно, что не соответствует базовому профилю."
        if attack_type == "blocked_account":
            return f"После блокировки зафиксирована дальнейшая активность по учётной записи {user_list[0]}."
        if attack_type == "stealth_attack":
            return f"По учётной записи {user_list[0]} выявлена низкоинтенсивная атака, распределённая во времени."
        if attack_type == "credential_stuffing":
            return f"Выявлен шаблон массовой проверки учётных данных с IP {ip_list[0]}."
        return "Система объединила несколько подозрительных событий в единый инцидент."

    def calculate_metrics(self, events: list[Event], mode: str) -> DetectionMetrics:
        threshold = self.config["thresholds"]["suspicious_score"]
        metrics = DetectionMetrics(mode=mode, threshold=threshold)
        truth_counter = Counter()
        detected_counter = Counter()

        for event in events:
            truth = bool(event.is_attack)
            pred = event.final_score >= threshold
            if truth and pred:
                metrics.tp += 1
            elif truth and not pred:
                metrics.fn += 1
            elif not truth and pred:
                metrics.fp += 1
            else:
                metrics.tn += 1

            if truth and event.attack_type:
                truth_counter[event.attack_type] += 1
            if pred and event.attack_type:
                detected_counter[event.attack_type] += 1

        total = metrics.tp + metrics.fp + metrics.fn + metrics.tn
        metrics.precision = metrics.tp / (metrics.tp + metrics.fp) if (metrics.tp + metrics.fp) else 0.0
        metrics.recall = metrics.tp / (metrics.tp + metrics.fn) if (metrics.tp + metrics.fn) else 0.0
        metrics.accuracy = (metrics.tp + metrics.tn) / total if total else 0.0
        metrics.f1 = (
            2 * metrics.precision * metrics.recall / (metrics.precision + metrics.recall)
            if (metrics.precision + metrics.recall)
            else 0.0
        )
        metrics.false_positive_rate = metrics.fp / (metrics.fp + metrics.tn) if (metrics.fp + metrics.tn) else 0.0
        metrics.detected_attack_types = dict(detected_counter)
        metrics.truth_attack_types = dict(truth_counter)
        return metrics

    def compare_modes(self, events: list[Event]) -> list[DetectionMetrics]:
        metrics_list = []
        for mode in ("rules", "behavior", "hybrid"):
            analyzed, _, _, metrics = self.analyze(events, mode=mode)
            metrics_list.append(metrics)
        return metrics_list
