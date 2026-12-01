# NetMap — кросс-платформенный сетевой анализатор

Сканирование сети, мониторинг изменений, построение топологии. Четыре режима: CLI, быстрый GUI, продвинутый GUI, Web.

---

## Возможности

| Протокол | Что делает |
|----------|------------|
| **ARP** | Обнаружение устройств в локальной сети (IP → MAC) |
| **ICMP (ping)** | Проверка доступности, параллельный свип до 256 хостов |
| **SNMP v2c** | sysName, sysDescr, LLDP-соседи, FDB/MAC-таблица коммутаторов |
| **SSH FDB** | MAC-таблица через CLI: Cisco IOS, TP-Link JetStream, MikroTik RouterOS |
| **TCP-порты** | Сканирование 31 порта на хост, определение сервисов |
| **OUI** | Определение производителя по MAC (39 461 запись IEEE) |
| **Diff / Monitor** | Кто появился, кто пропал, что изменилось |

---

## Быстрый старт

```bash
# Установка зависимостей
pip install -r requirements.txt

# Web-интерфейс (рекомендуется)
python netmap_web.py --port 8080
# → Открыть http://localhost:8080

# CLI: быстрый скан
python netmap.py scan 192.168.1.0/24 --mode quick
python netmap.py topology 192.168.1.0/24 -o topo.dot

# GUI — быстрый (tkinter, без зависимостей)
python netmap_gui.py

# GUI — продвинутый (PyQt6)
pip install pyqt6
python pyqt6/main_window.py
```

**Зависимости:** `pysnmp`, `paramiko`, `fastapi`, `uvicorn` (`netifaces` — опционально, на Windows есть Win32 fallback)

### Установка на Windows

```powershell
# Один скрипт: Python 3.10+ → venv в %APPDATA%\netmap → зависимости → Task Scheduler
powershell -NoProfile -ExecutionPolicy Bypass -File .\deploy\install-windows.ps1 -RegisterTask

# Запуск GUI (двойной клик или из консоли)
.\deploy\run-gui.bat

# Портативный .exe (по желанию)
cd python && .\build_exe.bat    # → python\dist\netmap-vX.Y.Z.exe
```

Конфиг и настройки хранятся в `%APPDATA%\netmap\`; подробности — [deploy/README.md](deploy/README.md).

---

## Четыре способа использования

### 1. CLI (`netmap.py`)
```
netmap.py scan SUBNET --mode quick|discover|deep
netmap.py topology SUBNET [--community public]
-o FILE             Экспорт: json / csv / md / dot
-f FORMAT           Формат экспорта (или по расширению файла)
--monitor           Авто-повтор с diff и алертами (netmap_monitor.py)
```

### 2. Быстрый GUI — tkinter (`netmap_gui.py`)
- Мгновенный запуск с флешки, ноль зависимостей
- Граф топологии с drag/zoom/pan
- Контекстное меню на устройствах
- Экспорт/импорт JSON

### 3. Продвинутый GUI — PyQt6 (`pyqt6/main_window.py`)
- Современный интерфейс, тёмная тема
- Интерактивные графики и отчёты
- В разработке

### 4. Web (`netmap_web.py`)
- FastAPI + HTML/JS/Canvas (встроенный Web UI)
- REST API: `/api/scan`, `/api/devices`, `/api/topology`
- Интерактивный граф в браузере
- Работает на Linux, Windows, macOS

---

## Архитектура

Проект на Python, 13 модулей:

| Модуль | Назначение |
|--------|------------|
| `netmap_device.py` | Dataclass'ы: Device, Port, Edge, ScanResult |
| `netmap_utils.py` | Хелперы: подсети, hostname, OUI, ping, шлюз, Win32 API |
| `netmap_discovery.py` | Обнаружение сетей, ARP-скан, ping-свип |
| `netmap_async.py` | Asyncio-сканер (в 5-8× быстрее потоков) |
| `netmap_snmp.py` | SNMP v2c: sysName, sysDescr, LLDP, FDB |
| `netmap_ssh.py` | SSH FDB: Cisco, TP-Link, MikroTik |
| `netmap_scanner.py` | Фасад: quick, discover, deep, topology, monitor |
| `netmap_topology.py` | BFS-обход LLDP/FDB-соседей (v0.3) |
| `netmap.py` | CLI-точка входа: scan / topology + экспорт |
| `netmap_monitor.py` | Diff-движок, сравнение снапшотов |
| `netmap_db.py` | SQLite: история сканов, статистика, миграция из JSON |
| `netmap_alerts.py` | Алерты: Telegram, Console, Webhook + MAC-spoofing |
| `netmap_config.py` | Конфигурация (%APPDATA%\netmap на Windows, ~/.netmap_config.json на Linux) |
| `netmap_gui.py` | Tkinter GUI (быстрый) |
| `netmap_web.py` | FastAPI + Web UI |

Веб-фронтенд: чистый HTML/JS/Canvas (один файл `static/index.html`, без node_modules).

---

## SNMP

- **Версия:** SNMP v2c
- **Community:** настраиваемый (по умолчанию `public`)
- **Таймаут:** 0.5 сек на устройство

**Собираемые данные:**
- `sysName` (.1.3.6.1.2.1.1.5) — hostname
- `sysDescr` (.1.3.6.1.2.1.1.1) — описание / ОС
- **LLDP** (1.0.8802.1.1.2.1.4.1.1) — прямые связи между устройствами
- **FDB** (Q-BRIDGE-MIB + BRIDGE-MIB) — MAC-таблица коммутатора

---

## SSH FDB

Резервный метод получения MAC-таблицы для устройств без BRIDGE-MIB:

| Вендор | Команда |
|--------|---------|
| Cisco IOS | `show mac address-table` |
| TP-Link JetStream | `show mac-address` |
| MikroTik RouterOS | `/interface bridge host print` |

---

## Мониторинг и Diff

```python
from netmap_monitor import monitor_diff
diff = monitor_diff(previous_scan, current_scan)
# diff['appeared']  — новые устройства
# diff['disappeared'] — пропавшие
# diff['changed']   — изменившиеся (MAC, порты, статус)
```

---

## Планы

- [ ] **Cable Health** — диагностика кабелей (TDR, SFP DOM, CRC-ошибки)
- [x] **LLDP-топология** — автоматическое построение графа связей (netmap_topology.py, BFS v0.3)
- [ ] **SNMP v3** — аутентификация и шифрование
- [ ] **nmap-интеграция** — OS detection через nmap
- [ ] **Wi-Fi survey** — беспроводные сети
- [ ] **Пакеты:** Windows (.msi), Linux (.deb/.AppImage), macOS
- [ ] **PyQt6** — завершение продвинутого GUI
- [x] **SQLite** — история сканов
- [x] **Алерты** — Telegram, Console, Webhook
- [x] **Конфигурация** — настройки через файл и Web UI

Подробнее: [docs/ROADMAP.md](docs/ROADMAP.md)

---

## Версия

**v0.3.0** — май 2026
