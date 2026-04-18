# **AI анализ журналов событий**

**Запуск:**
    *python run_ai_log_guardian_v2.py*

**Требования:**
    *Python 3.10+*;
    *Используются только стандартные библиотеки Python.*

**Что реализовано:**
- генератор реалистичных журналов входа;
- сценарии атак: brute force, password spraying, impossible travel,
  blocked account, stealth attack, service account abuse, credential stuffing;
- три режима анализа: rules, behavior, hybrid;
- поведенческие профили пользователей;
- explainable AI: итоговый score + компоненты time / geo / device / auth / volume;
- incidents с явной привязкой к event_id;
- фильтры по журналу, поиск, детали события;
- вкладка профилей;
- метрики TP / FP / FN / TN, precision / recall / accuracy / F1 / FP rate;
- сравнение режимов анализа;
- импорт и экспорт CSV/JSON;
- JSON-конфигурация правил и весов;
- автоматическая генерация отчёта
