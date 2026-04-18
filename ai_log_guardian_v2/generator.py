
from __future__ import annotations

import random
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta

from .models import Event
from .utils import choose_city, dt_to_str, random_ip


ROLE_DEVICES = {
    "Администратор": ["Admin-WS", "Sec-Laptop", "SrvConsole", "Privileged-VDI"],
    "Оператор": ["OPS-01", "OPS-02", "OPS-03", "ThinClient-A", "ThinClient-B"],
    "Пользователь": ["Laptop-A", "Laptop-B", "Workstation-01", "Workstation-07", "WebPortal"],
    "Сервисная учётная запись": ["SrvConsole", "CI-Agent", "Backup-Node"],
}

ROLE_AUTH = {
    "Администратор": ["PASSWORD+MFA", "SSO", "PASSWORD+MFA"],
    "Оператор": ["PASSWORD", "PASSWORD+MFA", "SSO"],
    "Пользователь": ["PASSWORD", "SSO", "PASSWORD+MFA"],
    "Сервисная учётная запись": ["TOKEN", "CERT", "TOKEN"],
}

HOME_COUNTRIES = ["RU", "RU", "RU", "KZ", "TR", "DE"]
SUSPICIOUS_COUNTRIES = ["US", "CN", "BR", "IN", "AE"]
EVENT_TYPES = ["LOGIN_SUCCESS", "LOGIN_FAILURE", "MFA_FAILURE", "ACCOUNT_LOCKED"]


@dataclass
class UserRecord:
    username: str
    role: str
    home_country: str
    secondary_countries: list[str]
    devices: list[str]
    work_hours: tuple[int, int]
    weekend_probability: float
    auth_methods: list[str]


class SyntheticLogGenerator:
    def __init__(self, seed: int | None = None):
        self.rng = random.Random(seed)
        self.event_counter = 0
        self.scenario_counter = 0
        self.attack_registry: dict[str, list[str]] = defaultdict(list)

    def make_users(self, count: int) -> list[UserRecord]:
        users: list[UserRecord] = []
        admins = max(2, count // 8)
        operators = max(4, count // 3)
        for i in range(1, count + 1):
            if i <= admins:
                role = "Администратор"
                prefix = "admin"
                hours = (8, 19)
                weekend = 0.07
            elif i <= operators:
                role = "Оператор"
                prefix = "operator"
                hours = (6, 23)
                weekend = 0.22
            else:
                role = "Пользователь"
                prefix = "user"
                hours = (8, 20)
                weekend = 0.10
            username = f"{prefix}{i:02d}"
            home = self.rng.choice(HOME_COUNTRIES)
            secondary = list({self.rng.choice(HOME_COUNTRIES) for _ in range(self.rng.randint(1, 2)) if True})
            if home not in secondary:
                secondary.append(home)
            users.append(UserRecord(
                username=username,
                role=role,
                home_country=home,
                secondary_countries=secondary,
                devices=ROLE_DEVICES[role][:],
                work_hours=hours,
                weekend_probability=weekend,
                auth_methods=ROLE_AUTH[role][:],
            ))
        for i in range(1, 3):
            users.append(UserRecord(
                username=f"svc_backup_{i}",
                role="Сервисная учётная запись",
                home_country="RU",
                secondary_countries=["RU"],
                devices=ROLE_DEVICES["Сервисная учётная запись"][:],
                work_hours=(0, 23),
                weekend_probability=0.95,
                auth_methods=ROLE_AUTH["Сервисная учётная запись"][:],
            ))
        return users

    def _next_event_id(self) -> str:
        self.event_counter += 1
        return f"EVT-{self.event_counter:06d}"

    def _next_scenario_id(self, scenario_name: str) -> str:
        self.scenario_counter += 1
        return f"SCN-{self.scenario_counter:03d}-{scenario_name}"

    def _build_event(
        self,
        timestamp: datetime,
        user: UserRecord,
        source_ip: str,
        country: str,
        city: str,
        device: str,
        event_type: str,
        outcome: str,
        auth_method: str,
        description: str,
        is_attack: bool = False,
        attack_type: str = "",
        scenario_id: str = "",
    ) -> Event:
        event = Event(
            event_id=self._next_event_id(),
            timestamp=dt_to_str(timestamp),
            username=user.username,
            role=user.role,
            source_ip=source_ip,
            country=country,
            city=city,
            device=device,
            event_type=event_type,
            outcome=outcome,
            auth_method=auth_method,
            description=description,
            is_attack=is_attack,
            attack_type=attack_type,
            scenario_id=scenario_id,
        )
        if scenario_id:
            self.attack_registry[scenario_id].append(event.event_id)
        return event

    def _random_time_for_user(self, day: datetime, user: UserRecord) -> datetime:
        weekday = day.weekday()
        start_hour, end_hour = user.work_hours
        if weekday >= 5 and self.rng.random() > user.weekend_probability:
            start_hour = max(start_hour - 1, 7)
            end_hour = min(start_hour + 2, end_hour)
        hour = self.rng.randint(start_hour, end_hour)
        minute = self.rng.randint(0, 59)
        second = self.rng.randint(0, 59)
        return day.replace(hour=hour, minute=minute, second=second, microsecond=0)

    def _normal_event(self, day: datetime, user: UserRecord) -> Event:
        ts = self._random_time_for_user(day, user)
        country = user.home_country if self.rng.random() < 0.82 else self.rng.choice(user.secondary_countries)
        city = choose_city(self.rng, country)
        source_ip = random_ip(self.rng, country)
        device = self.rng.choice(user.devices)
        auth_method = self.rng.choice(user.auth_methods)
        p = self.rng.random()
        if p < 0.80:
            return self._build_event(
                ts, user, source_ip, country, city, device,
                "LOGIN_SUCCESS", "SUCCESS", auth_method, "Успешный плановый вход пользователя"
            )
        if p < 0.92:
            return self._build_event(
                ts, user, source_ip, country, city, device,
                "LOGIN_FAILURE", "FAILURE", auth_method, "Случайная ошибка ввода пароля"
            )
        if p < 0.97:
            return self._build_event(
                ts, user, source_ip, country, city, device,
                "MFA_FAILURE", "FAILURE", "PASSWORD+MFA", "Ошибка подтверждения MFA"
            )
        return self._build_event(
            ts, user, source_ip, country, city, device,
            "ACCOUNT_LOCKED", "FAILURE", auth_method, "Учётная запись автоматически заблокирована после ряда ошибок"
        )

    def _inject_brute_force(self, users: list[UserRecord], start: datetime, days: int) -> list[Event]:
        target = self.rng.choice([u for u in users if u.role != "Сервисная учётная запись"])
        scenario = self._next_scenario_id("brute_force")
        base = start + timedelta(days=max(1, days - 1), hours=self.rng.randint(0, 23), minutes=self.rng.randint(0, 30))
        ip_country = self.rng.choice(SUSPICIOUS_COUNTRIES)
        ip = random_ip(self.rng, ip_country)
        events: list[Event] = []
        for idx in range(8):
            events.append(self._build_event(
                base + timedelta(minutes=idx),
                target,
                ip,
                ip_country,
                choose_city(self.rng, ip_country),
                "WebPortal",
                "LOGIN_FAILURE",
                "FAILURE",
                "PASSWORD",
                "Серия неудачных попыток входа с одного IP",
                True,
                "brute_force",
                scenario,
            ))
        events.append(self._build_event(
            base + timedelta(minutes=9),
            target,
            ip,
            ip_country,
            choose_city(self.rng, ip_country),
            "WebPortal",
            "LOGIN_SUCCESS",
            "SUCCESS",
            "PASSWORD",
            "Подозрительно успешный вход после серии отказов",
            True,
            "brute_force",
            scenario,
        ))
        return events

    def _inject_password_spraying(self, users: list[UserRecord], start: datetime, days: int) -> list[Event]:
        scenario = self._next_scenario_id("password_spraying")
        ip_country = self.rng.choice(SUSPICIOUS_COUNTRIES)
        ip = random_ip(self.rng, ip_country)
        base = start + timedelta(days=max(1, days - 1), hours=self.rng.randint(1, 5), minutes=self.rng.randint(0, 45))
        candidates = self.rng.sample([u for u in users if u.role != "Сервисная учётная запись"], min(8, len(users)))
        events: list[Event] = []
        for idx, user in enumerate(candidates):
            events.append(self._build_event(
                base + timedelta(minutes=idx * 2),
                user,
                ip,
                ip_country,
                choose_city(self.rng, ip_country),
                "WebPortal",
                "LOGIN_FAILURE",
                "FAILURE",
                "PASSWORD",
                "Вероятная атака password spraying",
                True,
                "password_spraying",
                scenario,
            ))
        return events

    def _inject_impossible_travel(self, users: list[UserRecord], start: datetime, days: int) -> list[Event]:
        user = self.rng.choice([u for u in users if u.role != "Сервисная учётная запись"])
        scenario = self._next_scenario_id("impossible_travel")
        base = start + timedelta(days=max(1, days - 2), hours=10, minutes=10)
        home_country = user.home_country
        foreign = self.rng.choice([x for x in SUSPICIOUS_COUNTRIES if x != home_country])
        return [
            self._build_event(
                base,
                user,
                random_ip(self.rng, home_country),
                home_country,
                choose_city(self.rng, home_country),
                self.rng.choice(user.devices),
                "LOGIN_SUCCESS",
                "SUCCESS",
                self.rng.choice(user.auth_methods),
                "Обычный успешный вход пользователя",
            ),
            self._build_event(
                base + timedelta(minutes=35),
                user,
                random_ip(self.rng, foreign),
                foreign,
                choose_city(self.rng, foreign),
                "WebPortal",
                "LOGIN_SUCCESS",
                "SUCCESS",
                "PASSWORD",
                "Вход из удалённой географической точки",
                True,
                "impossible_travel",
                scenario,
            ),
        ]

    def _inject_blocked_account(self, users: list[UserRecord], start: datetime, days: int) -> list[Event]:
        user = self.rng.choice([u for u in users if u.role != "Сервисная учётная запись"])
        scenario = self._next_scenario_id("blocked_account")
        base = start + timedelta(days=max(1, days - 1), hours=9)
        events = [
            self._build_event(
                base, user, random_ip(self.rng, user.home_country), user.home_country,
                choose_city(self.rng, user.home_country), "WebPortal", "ACCOUNT_LOCKED",
                "FAILURE", "PASSWORD", "Учётная запись заблокирована системой",
                True, "blocked_account", scenario
            )
        ]
        for idx in range(1, 4):
            country = self.rng.choice(SUSPICIOUS_COUNTRIES)
            events.append(self._build_event(
                base + timedelta(minutes=idx * 3), user, random_ip(self.rng, country), country,
                choose_city(self.rng, country), "WebPortal", "LOGIN_FAILURE", "FAILURE", "PASSWORD",
                "Попытка входа в уже заблокированную учётную запись",
                True, "blocked_account", scenario
            ))
        return events

    def _inject_stealth_attack(self, users: list[UserRecord], start: datetime, days: int) -> list[Event]:
        target = self.rng.choice([u for u in users if u.role == "Пользователь"])
        scenario = self._next_scenario_id("stealth_attack")
        country = self.rng.choice(["US", "AE", "GB"])
        ip = random_ip(self.rng, country)
        events: list[Event] = []
        for offset in range(max(2, min(days, 4))):
            ts = start + timedelta(days=offset + 1, hours=self.rng.choice([23, 0, 1, 2]), minutes=self.rng.randint(0, 59))
            events.append(self._build_event(
                ts, target, ip, country, choose_city(self.rng, country), "WebPortal",
                "LOGIN_FAILURE", "FAILURE", "PASSWORD",
                "Низкоинтенсивная попытка подбора пароля",
                True, "stealth_attack", scenario
            ))
        events.append(self._build_event(
            start + timedelta(days=max(2, min(days, 4)) + 1, hours=1, minutes=20),
            target, ip, country, choose_city(self.rng, country), "WebPortal",
            "LOGIN_SUCCESS", "SUCCESS", "PASSWORD",
            "Успешный вход после распределённых по времени отказов",
            True, "stealth_attack", scenario
        ))
        return events

    def _inject_service_account_abuse(self, users: list[UserRecord], start: datetime, days: int) -> list[Event]:
        target = self.rng.choice([u for u in users if u.role == "Сервисная учётная запись"])
        scenario = self._next_scenario_id("service_account_abuse")
        country = self.rng.choice(["US", "GB", "AE"])
        base = start + timedelta(days=max(1, days - 1), hours=2, minutes=15)
        return [
            self._build_event(
                base, target, random_ip(self.rng, country), country, choose_city(self.rng, country),
                "Unknown-Browser", "LOGIN_SUCCESS", "SUCCESS", "PASSWORD",
                "Интерактивный вход сервисной учётной записи ночью",
                True, "service_account_abuse", scenario
            )
        ]

    def _inject_credential_stuffing(self, users: list[UserRecord], start: datetime, days: int) -> list[Event]:
        scenario = self._next_scenario_id("credential_stuffing")
        ip_country = self.rng.choice(["US", "CA", "GB"])
        ip = random_ip(self.rng, ip_country)
        base = start + timedelta(days=max(1, days - 1), hours=7, minutes=30)
        candidates = self.rng.sample([u for u in users if u.role != "Сервисная учётная запись"], min(6, len(users)))
        events: list[Event] = []
        for idx, user in enumerate(candidates):
            outcome = "SUCCESS" if idx in {2, 4} else "FAILURE"
            event_type = "LOGIN_SUCCESS" if outcome == "SUCCESS" else "LOGIN_FAILURE"
            descr = "Подозрение на credential stuffing: массовая проверка известных учётных данных"
            events.append(self._build_event(
                base + timedelta(minutes=idx),
                user,
                ip,
                ip_country,
                choose_city(self.rng, ip_country),
                "WebPortal",
                event_type,
                outcome,
                "PASSWORD",
                descr,
                True,
                "credential_stuffing",
                scenario,
            ))
        return events

    def generate(
        self,
        user_count: int = 28,
        days: int = 7,
        normal_events: int = 520,
        scenarios: dict | None = None,
    ) -> tuple[list[Event], list[UserRecord], dict[str, list[str]]]:
        self.event_counter = 0
        self.scenario_counter = 0
        self.attack_registry = defaultdict(list)
        scenarios = scenarios or {}
        users = self.make_users(user_count)
        events: list[Event] = []
        start = datetime.now().replace(minute=0, second=0, microsecond=0) - timedelta(days=days)

        for _ in range(normal_events):
            user = self.rng.choice(users)
            day_offset = self.rng.randint(0, max(days - 1, 0))
            day = start + timedelta(days=day_offset)
            events.append(self._normal_event(day, user))

        injectors = {
            "brute_force": self._inject_brute_force,
            "password_spraying": self._inject_password_spraying,
            "impossible_travel": self._inject_impossible_travel,
            "blocked_account": self._inject_blocked_account,
            "stealth_attack": self._inject_stealth_attack,
            "service_account_abuse": self._inject_service_account_abuse,
            "credential_stuffing": self._inject_credential_stuffing,
        }
        for name, func in injectors.items():
            if scenarios.get(name, True):
                events.extend(func(users, start, days))

        events.sort(key=lambda item: item.timestamp)
        return events, users, dict(self.attack_registry)
