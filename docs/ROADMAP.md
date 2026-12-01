# NetMap — Roadmap (обновлён: декабрь 2026)

## Текущее состояние (декабрь 2026)
- Тесты: **253 passed / 0 failed** (ядро, SNMP, topology, CLI, alerts, db, export, ssh, tree)
- v0.3 закрыта на ~95%: LLDP/BFS протестированы, SNMP мигрирован на pysnmp ≥6.1 (v1arch), ping multi-level fallback работает
- Остатки v0.3: SNMP FDB → карта портов в GUI/Web (модуль есть, UI-интеграция нет)

## Приоритеты ближайших спринтов
1. **S1 (v0.3.x, 1 неделя)** — закрыть хвосты: FDB-карта портов в Web/GUI, интеграция `scan_topology()` в monitor+алерты, релиз v0.3.1
2. **S2–S3 (v0.4.0, 3–4 недели)** — SNMP v3, nmap OS-detection, экспорт топологии (PNG/SVG/draw.io), Wi-Fi survey
3. **S4 (v0.4.1, 2 недели)** — Cable Health (CRC/dot3, SFP DOM, дуплекс, Port Health Score)
4. **S5 (v1.0, 3–4 недели)** — PyQt6 довести до parity с Tkinter, пакеты (.msi/.deb/AppImage), автообновление, финальная документация

## v0.1 — Прототип ✅ DONE
- [x] Документация и спецификация
- [x] Структура проекта
- [x] SVG-иконки (8 типов устройств)
- [x] ARP-скан, ICMP ping, TCP port check
- [x] OUI-парсер (производитель по MAC)
- [x] PowerShell CLI (Windows)

## v0.2 — Сетевые протоколы ✅ DONE
- [x] SNMP v2c discovery (sysName, sysDescr)
- [x] ARP + TCP/UDP + SNMP сканирование
- [x] Автоопределение сети
- [x] Сохранение результатов в JSON
- [x] SSH FDB: Cisco IOS, TP-Link, MikroTik
- [x] Asyncio-сканер (5-8× быстрее потоков)

## v0.3 — Мониторинг и топология ✅ ~95% (релиз v0.3.1 — спринт S1)
- [x] Мониторинг изменений (diff: появился/пропал/изменился)
- [x] Сохранение/загрузка результатов (JSON)
- [x] Web-интерфейс (FastAPI + HTML/JS/Canvas)
- [x] GUI-граф: tkinter (drag/zoom/pan) + PyQt6 (продвинутый, в разработке)
- [x] Интерактивный граф в Web (Canvas)
- [x] SNMP LLDP-топология (BFS-обход соседей) — netmap_topology.py, 7 тестов ✅ (дек. 2026)
- [~] SNMP FDB/MAC-таблица → карта портов: бэкенд есть (`get_fdb`), UI-интеграция — S1.1
- [x] SQLite история сканов (netmap_db.py)
- [x] Периодический авто-запуск — systemd (Linux) + Task Scheduler (Windows)
- [x] Алерты при изменениях — Telegram, Console, Webhook (netmap_alerts.py)
- [~] Автоматическое построение топологии: CLI `netmap.py topology` работает; связка с monitor/алертами — S1.2
- [x] Группировка устройств по подсетям (netmap_tree.py)
- [x] CLI netmap.py (scan/topology/export) + smoke-тесты ✅ (дек. 2026)

### Спринт S1 — закрытие v0.3 → релиз v0.3.1 (~1 неделя)
- [ ] **S1.1 Карта портов через SNMP FDB в Web/GUI** (2–3 дня)
  - API: `GET /api/fdb/<ip>` в netmap_web.py (через `SnmpClient.get_fdb`)
  - Вкладка/панель "Ports" в Tkinter GUI и Web UI: MAC → порт → VLAN
  - Кэш FDB в SQLite (таблица `fdb_entries`, TTL)
  - Тесты: mock-SNMP для трёх вендоров
- [ ] **S1.2 Топология в мониторинге** (1–2 дня)
  - `netmap_monitor.py`: diff-сравнение снапшотов топологии (новые/пропавшие линки)
  - Новый тип алерта `topology_change` (Telegram/Webhook)
  - Порог: игнорировать flapping-линки (< N повторов за M минут)
- [ ] **S1.3 Стабилизация и релиз** (2 дня)
  - E2E-тест на виральной топологии (docker-compose с snmpd + lldpd снапшотами)
  - Прогон coverage ≥ 80% по ядру, исправление слабых мест
  - CHANGELOG.md, версия v0.3.1, тег git

## v0.4 — Продвинутые возможности 🎯 (спринты S2–S4)

### Спринт S2 — SNMP v3 + nmap (~1.5 недели)
- [ ] **SNMP v3** (netmap_snmp.py): authPriv (SHA/AES), USM-движок pysnmp v1arch
  - Конфиг: `[snmp_v3] username, auth_proto, auth_key, priv_proto, priv_key` в netmap_config.py
  - Авто-детект: пробовать v3 → fallback v2c
  - Шифрование ключей в конфиге (keyring / файл с chmod 600)
  - Тесты: pysnmp v3 mock + интеграция с snmpd в Docker
- [ ] **nmap интеграция** (новый netmap_nmap.py):
  - Обнаружение бинаря (PATH), graceful degrade если отсутствует
  - `nmap -O --script` для OS detection по найденным хостам (режим deep)
  - Парсинг XML-вывода → поле `os_guess`, `os_confidence` в модели устройства
  - Отображение ОС в GUI/Web/экспортах
  - Тесты: фикстуры XML (replay без реального nmap)

### Спринт S3 — Экспорт топологии + Wi-Fi (~1.5 недели)
- [ ] **Экспорт топологии** (netmap_export.py):
  - PNG/SVG через graphviz (`dot -Tsvg/png`), fallback: собственный force-layout рендер на PIL если graphviz нет
  - draw.io: генерация `.drawio` (XML mxGraphModel) — узлы по типам устройств, рёбра из LLDP
  - CLI: `netmap.py topology -f png|svg|drawio -o out.png`
  - Тесты: валидность XML/структуры файлов (screenshot-тесты не нужны)
- [ ] **Wi-Fi survey** (новый netmap_wifi.py):
  - Linux: `iw dev scan` / nmcli; Windows: `netsh wlan show networks mode=bssid`
  - Поля: SSID, BSSID, канал, RSSI, шифрование; классификация AP по OUI
  - Режим `netmap.py scan --mode wifi`; таблица в GUI/Web
  - Тесты: парсинг вывода iw/netsh по фикстурам

### Спринт S4 — Cable Health (~2 недели)
- [ ] **CRC/duplex**: IF-MIB (`ifCounter` dot3Stats*) + SSH-команды вендоров (Cisco `show interface`, MikroTik ethernet monitor)
- [ ] **SFP DOM**: TRAP-BASE OID-таблицы (temperaturesupply, voltage, rx/tx power, bias current) — vendor-specific OID registry
- [ ] **TDR**: там где поддерживается (Cisco `test cable-diagnostics tdr`, MikroTik) — асинхронный запуск + опрос результата
- [ ] **Port Health Score (0–100)**: взвешенная формула (CRC rate, link flips, дуплекс-mismatch, DOM вне порога); цветовой индикатор в UI
- [ ] Тесты: моки SNMP-ответов по каждому вендору

## v1.0 — Релиз 🏁 (спринт S5, ~3–4 недели)
- [ ] PyQt6 (каталог pyqt6/): parity с Tkinter GUI — граф, дерево подсетей, топология, порт-панель
- [ ] Пакеты: Windows .msi (Inno Setup/MSIX), Linux .deb + AppImage, macOS .dmg (briefcase/pyinstaller)
- [ ] Автообновление: проверка GitHub Releases, скачивание с проверкой SHA-256
- [ ] Документация: справка в GUI, man-страница CLI, migration guide v0.2→v0.4
- [ ] Freeze API: semver, deprecation policy

## Технические долги (встраивать в спринты)
- Типизация + mypy --strict для core-модулей (discovery, snmp, topology)
- Централизовать таймауты/ретраи (сейчас разбросаны магические числа)
- Логи: structlog вместо print/logging.basicConfig
- Убрать дублирование OUI между oui_data.py и сетевой загрузкой
- CI: GitHub Actions (pytest matrix py3.10–3.13, lint ruff)
