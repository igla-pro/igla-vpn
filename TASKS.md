# igLA VPN 0.7 — задание Codex

Репозиторий https://github.com/igla-pro/igla-vpn. База `igla-vpn-0.6` @ `9b178b906c6a8cdf5c372e3c803f4cbc8e5f5c17`. Целевая ветка `igla-vpn-0.7`. Перед работой прочитать RESEARCH.md и ARCHITECTURE.md. Это backlog и критерии приёмки, не доказательство выполнения.

## Распределение работ (уточнение к ревизии 4)
Codex выполняет только разработку. Все поручения по запуску сборок, тестов, lint, эмулятора, измерений, подготовке отчётов QA и анализу CI ниже относятся к отдельному процессу ChatGPT/GitHub Actions, а не к Codex. Критерии приёмки и release gates сохраняются; до внешней проверки статус NOT RUN. Приоритет имеет AGENTS.md. Внешние проверки не отключать.

## Правила выполнения
- Не начинать с main. Проверить актуальный HEAD 0.6 и отсутствие чужих незакоммиченных изменений; если отличается от указанного, сравнить и записать базу. Не удалять чужие изменения. Не переписывать историю.
- Работать небольшими PR/коммитами по этапам; каждый этап проходит unit tests, lint, assemble. Не оставлять main/0.7 в сломанном состоянии. Не сливать без review и необходимых gate. Не делать заглушки под видом рабочего функционала.
- Фиксировать реальные API, версии, SHA, лицензии и результаты CI; не придумывать результаты или APK. Для внешних серверов использовать собственные либо разрешённые тестовые endpoints, не раскрывать секреты. Если окружение не позволяет тест, статус BLOCKED или NOT RUN, не PASS.
- P0 — основа релиза 0.7; P1 — целевой функционал 0.7 после P0; EXP — экспериментальный режим, не блокирует стабильный выпуск; P2 — backlog. Разбиение предложено в ТЗ; не удалять пункты, перенос оформлять явно.

## Этап 0 — baseline и supply chain (P0)
- [ ] B01 Создать ветку от проверенного 0.6. Снять baseline: версия, ABI, размер APK, текущие тесты и CI run. Запустить `./gradlew clean testDebugUnitTest lintDebug assembleDebug` с JDK/SDK по README.
- [ ] B02 Сохранить package name, Android 8–15, signing fingerprint, миграцию настроек. Не выводить секреты.
- [ ] B03 Зафиксировать sing-box v1.14.9, Hysteria app/v2.14.0 и core module commit, Rust 0.11.0, существующий Xray. Получить точные source commits, LICENSE, notices, SBOM, toolchain и checksums. Воспроизводимо собрать/скачать только проверенные AAR.
- [ ] B04 Проверить GPL-совместимую лицензию full-варианта с владельцем; без решения запретить распространение full APK. Проверить LGPL/MPL/MIT и транзитивные зависимости.
- [ ] B05 Проверить ABI, коллизии native libraries, ELF/zip 16 KiB alignment, arm64 APK. Измерить размер каждого варианта. Не подменять APK сторонним SFA/Bedlam.
**Приёмка:** baseline build и тесты задокументированы, подписанный APK проверен, lock/notice files в репо; неизвестные данные перечислены.

## Этап 1 — единая архитектура (P0)
- [ ] E01 Извлечь engine interface, manager, capabilities, validation, lifecycle из TunnelService/IglaApp без изменения пользовательского поведения.
- [ ] E02 XrayAdapter: сохранить connect, disconnect, precheck, switch, rollback, TUN, notification. Документировать FD ownership.
- [ ] E03 Создать SingBoxAdapter с upstream libbox, реализовать платформенный мост на конкретном API выбранного тега, protect socket, DNS, TUN, stop, errors. Не запускать одновременно два VPN.
- [ ] E04 Hysteria2Adapter: standalone upstream core, binding, TCP/UDP, FD protection; если требуется TUN-to-proxy, проверить UDP, а не выдавать TCP-only за полный VPN.
- [ ] E05 Manual/auto engine selection, проверка совместимости, ограниченный fallback, отмена старых операций, no direct fallback для proxy traffic.
- [ ] E05a Обязательная проверка перед каждым ручным подключением/переключением: реальный HTTPS через выбранный outbound без прямого fallback; исходный TUN при смене сохраняется. ACTIVE и задержка публикуются только после повторной успешной проверки запущенного ядра. При сбое старое соединение проверяется и восстанавливается либо отключается с явной ошибкой. Отмена не может подтвердить соединение. Проверить также отсутствие TUN/listeners у предварительного sing-box сервиса, таймауты, нерабочий профиль и отказ DNS. Проверка outbound не заменяет отдельный end-to-end QA TUN/DNS/TCP/UDP.
- [ ] E06 RustAdapter (EXP): SDK 0.11.0, взаимоисключающий lifecycle, поддержка только прошедших тесты протоколов. Ferrum не добавлять.
- [ ] E07 AmneziaWG (EXP/P2): source build tunnel module; OpenConnect/SSTP (P2) отдельные adapters после подтверждения API. Lua не требуется.
**Приёмка:** Xray + sing-box + standalone HY2 устанавливают реальные соединения на разрешённых endpoints; тесты TCP/UDP/DNS, stop/restart, rollback, 20 последовательных смен, без двух TUN consumers. Непроверенный движок не показывается рабочим. Если B04 не закрыт, full только в рамках разрешённой разработки, без публикации.

## Этап 2 — парсеры и transport (P0/P1)
- [ ] C01 Нормализовать профили: VLESS/REALITY/Vision, VMess, Trojan, SS/SS2022, Hysteria1/2, hy2 aliases, SOCKS4/5, HTTP(S), WireGuard, TUIC, AnyTLS. AmneziaWG — после E07. Поддержка определяется по адаптеру, не общей галочкой.
- [ ] C02 Генераторы configs для Xray/sing-box/HY2; проверка mandatory fields, IPv6, percent encoding, Base64, Unicode fragments, auth, портов; fixtures на положительные/отрицательные случаи.
- [ ] C03 TCP/RAW, UDP, WS, gRPC, XHTTP, HTTPUpgrade, QUIC, TLS/uTLS, SNI/ALPN, cert pins; Hysteria2 Salamander и port hopping только на поддерживающих ядрах. Не отключать TLS validation автоматически.
- [ ] C04 Настройки Mux, sniffing/route-only, fragment/noise (если поддержаны конкретным ядром), MTU, keepalive, timeouts, concurrency, IPv4/IPv6, UDP toggle. Не игнорировать неподдержанные параметры; диагностировать и не заменять их молча.
- [ ] C05 Импорт full JSON Xray/sing-box — контролируемая схема, предел размера и глубины, проверка listeners, маршрутов, management API; не разрешать произвольные команды. Подписки не могут включать LAN-sharing без пользователя.
**Приёмка:** fixtures для каждого заявленного протокола, проверка конфигурации конкретным ядром, реальное соединение для каждого supported capability. Тесты Trojan WS/TLS, Hysteria2 plain и расширенных параметров; неизвестное поле выдаёт точную ошибку без пароля.

## Этап 3 — раздача (P0)
- [ ] S01 Кнопка «Раздача VPN» на Home, status, IP, порты, copy, QR/инструкция. Ручное включение hotspot/USB в системных настройках при необходимости.
- [ ] S02 HTTP CONNECT и SOCKS5 listener, bind только на выбранный LAN интерфейс, пароль, ограничение подключений, timeout, stop. SOCKS5 UDP после end-to-end проверки.
- [ ] S03 Явный маршрут через активный outbound каждого ядра. Никогда не использовать обычный socket как fallback, поскольку UID igLA исключён из VPN. Выключать sharing/закрывать соединения при сбое, revoke, disconnect и смене engine до подтверждения нового.
- [ ] S04 Статистика сессий/клиентов, индивидуальное отключение, rate limit; PAC (P1) без секретов. Объяснить, что обычный proxy не является VPN всего клиента.
- [ ] S05 WireGuard userspace прототип (обязательный EXP): локальный endpoint, per-peer keys, config/QR, netstack forwarding к активному engine, DNS/IPv4/IPv6, TCP/UDP, отзыв. Не включать в стабильном UI до проверки. ICMP и другие IP протоколы не обещать заранее.
- [ ] S06 Инструкции для Windows/macOS/Linux/Android; стандартный WireGuard клиент; собственный desktop client — P2.
**Приёмка:** реальные тесты Wi-Fi hotspot и USB на TECNO LI6 + ноутбук, внешние IP тестовых запросов совпадают с VPN, неверная авторизация отклоняется, слушатель недоступен на остальных интерфейсах, отсутствие прямого fallback при обрыве. Проверить TCP и UDP отдельно; результаты для каждого engine и сети. WireGuard отдельно: IPv4/IPv6/DNS, отзыв peer, отсутствие direct fallback и явно заявленные ограничения.

## Этап 4 — скорость (P0)
- [ ] M01 Счётчики RX/TX от каждого движка, единые scope/generation, монотонное время, формула Mbps, тест reset/overflow/idle и смены engine. Не подменять глобальной статистикой устройства.
- [ ] M02 Home: текущий Download/Upload раз в секунду, график 60 сек, RTT, время, объём, выбранный протокол/ядро и IP, статус/ошибки. Нет синтетических значений.
- [ ] M03 Кнопка активного speed test, реальные upload/download по HTTPS через явный outbound, лимит объёма, cancel, progress, история, RTT/jitter. Стартовый budget 20 MiB суммарно, до 10 сек на направление, конфигурируемый. Отдельно отмечать неудачные запросы и реальные потери пакетов.
- [ ] M04 Сравнение engines/servers на одинаковом endpoint и профиле, минимум 3 повтора, медиана, сеть/дата/bytes/duration; PSS, CPU, battery tests (P1/EXP).
**Приёмка:** тестовые счётчики дают ожидаемый Mbps, на устройстве сравнить с известным объёмом передачи; отмена работает, тест не идёт напрямую и не превышает настроенный лимит, при disconnect нет ложной скорости. Показать результаты, а не рекламные проценты.

## Этап 5 — подписки и управление (P0 для U05–U12; остальные P1)
- [ ] U01 (P0) Единственный пользовательский способ добавления нового VPN-конфига или подписки — кнопка «Вставить из буфера обмена». По явному нажатию в открытом приложении читать текст буфера: одиночная URI, несколько URI, HTTPS URL подписки, Base64, поддерживаемый JSON. Определять формат автоматически, валидировать, показывать результат и целевой список. Не добавлять ручной ввод нового конфига, импорт файлов, сканирование QR, входящие Share intents или автоматическое чтение буфера. Несколько подписок и BLACK/WHITE как пользовательские категории сохраняются. Автообновление уже добавленной подписки по U02 сохраняется; оно не является новым пользовательским способом импорта.
- [ ] U02 Auto refresh с WorkManager, интервал и сети, атомарное обновление, сохранение favourites и user edits, dedupe.
- [ ] U03 Import report: total/accepted/duplicate/rejected, группировка protocol, reason на строку без секретов. Поиск, фильтры country/protocol/engine, sort latency/speed/stability, favourites, manual edit/export (секреты только по явному действию).
- [ ] U04 Проверка всех серверов с лимитом параллелизма, отмена, прогресс, история, retry недоступных. Для 1000+ записей — paging/virtualization, не запускать тысячи потоков.
- [ ] U05 (P0) Редактор списка: создание/копирование локального списка, добавление новых профилей только через U01, редактирование имени, адреса, порта, auth, TLS и транспорта, перемещение, изменение порядка, группы, выбор нескольких/всех, удаление и исключение дубликатов. Секреты маскировать; валидировать профиль перед сохранением. Изменение активного профиля вступает в силу после явного переподключения. Undo для массовых действий.
- [ ] U06 (P0) Экспорт после редактирования: весь локальный список, выбранные записи, текущая фильтрованная выборка или только прошедшие проверку; TXT (одна URI на строку), Base64 (UTF-8 TXT), собственный версионированный JSON для полного round-trip. Xray/sing-box JSON — только для совместимых конфигураций, не обещать универсальную подписку JSON. Экспорт через Android Storage Access Framework, Share Sheet и явную кнопку «Копировать в буфер»; предупреждение о незашифрованных ключах. Проверять, что экспорт содержит правки, порядок, параметры и ровно выбранные записи. Отдельно обезличенный отчёт CSV без секретов. Непредставимые поля явно показывать до экспорта; не терять их молча.
- [ ] U07 (P0) Кнопка «Проверить все VPN» на главной и в списке. Проверять все профили выбранной области (по умолчанию все подписки и локальные списки), включая ранее неработавшие; обход без лимита 12. Сначала HTTPS connectivity/RTT, затем реальные download/upload для каждого доступного кандидата. Никакой оценки Mbps по RTT. При недостатке бюджета или отмене маркировать NOT_RUN/INCOMPLETE, не считать плохим. Снимок списка и revision на старте, дедупликация одинаковых конфигураций, повторная проверка изменённых записей.
- [ ] U08 (P0) Настраиваемые критерии «нормально работает»: начальный профиль — минимум 5 Мбит/с download, 1 Мбит/с upload, HTTPS RTT не выше 500 мс, минимум 2 успешные проверки из 3; пороги и endpoint настраиваемые. Результаты: GOOD / SLOW / UNREACHABLE / UNSUPPORTED / ERROR / NOT_RUN / INCOMPLETE / STALE. Пограничные или недостаточно измеренные результаты — повторить, не присваивать GOOD без достаточных данных. Скоростные пробы по умолчанию последовательно, лёгкие проверки до 3 параллельно; лимиты общих байтов, времени и мобильного трафика. Перед стартом показать оценку максимального расхода; при большом списке предложить Wi-Fi или явно увеличить бюджет. Ни одного скрытого запуска массового speed test.
- [ ] U09 (P0) UI прогресса: checked/total, доступные, быстрые, медленные, ошибки, непроверенные, прошедшие, использованные MiB, время; pause/cancel/resume, перезапуск неудачных. Сохранять результаты с датой, сетью, endpoint, revision профиля, engine и фактическими байтами. Тесты через отдельный probe outbound без второго VpnService и без перехвата активной сессии; если адаптер не может тестировать изолированно, явно предложить отдельный режим с временным отключением и восстановлением, не подменять прямым запросом.
- [ ] U10 (P0) После проверки кнопки «Только рабочие», «Выбрать рабочие», «Создать список рабочих», «Экспорт рабочих» и «Подключить лучший». По умолчанию фильтр не удаляет исходные профили; физическое удаление только по отдельному подтверждению с undo. Автоподключение к лучшему — только по выбору пользователя, с ранжированием по download, затем upload, RTT и стабильности; критерии можно менять без повторного расхода данных, если результаты ещё валидны. Если ни одного GOOD, показать причину, не включать худший автоматически.
- [ ] U11 (P0) Сохранение ручных изменений при обновлении подписок: локальный список как независимый снимок, подписка как источник + локальные overrides/tombstones, конфликт при изменении исходной записи показывать пользователю. Не восстанавливать удалённые пользователем записи и не терять правки незаметно. Старая статистика при изменении сетевых параметров помечается STALE; изменение имени само по себе не инвалидирует замер.
- [ ] U12 (P0) Тесты редактора, импорта из буфера по явному нажатию (пустой/нетекстовый/невалидный/смешанный текст, URL подписки, Base64, JSON, большой список), отсутствия других входных путей и фонового чтения, round-trip TXT/Base64/JSON через буфер, экспорт только GOOD, границы порогов, бюджет, отмена/продолжение, смена сети и движка, stale revision, 0 успешных серверов; fixtures 150, 1000 и 4380 записей. Массовый тест больших списков — симулированные endpoints в unit/integration; реальные проверки — разрешённые endpoints и контролируемый трафик.
**Приёмка:** новая конфигурация или подписка добавляется исключительно через буфер обмена по нажатию пользователя; редактирование сохранённых записей и экспорт не ограничены этим правилом. 150/1000/4380 synthetic profiles, частично неверный список не губит валидные; статистика сходится; обновление не теряет выбор/избранное/правки; редактирование и экспорт дают воспроизводимый round-trip; фильтр GOOD соответствует порогам, исходный список сохранён; массовая проверка обходит все записи при достаточном бюджете и не выдаёт непроверенные за нерабочие; URL и auth не появляются в логах.

## Этап 6 — устойчивость, маршруты, DNS (P1)
- [ ] R01 Observatory/BurstObservatory Xray и URLTest sing-box по документированным API; автоматический выбор и переключение, hysteresis, backoff, лимит retry, ручной override.
- [ ] R02 Network callbacks, Wi-Fi/mobile handover, reconnect, восстановление после неудачной смены, background monitoring без бесконечных циклов.
- [ ] R03 Global/Rule/Direct, per-app split tunnel, domain/IP/CIDR/port rules, Proxy/Direct/Block, локальная сеть. GeoIP/GeoSite и sing-box rule sets, обновление из проверенных источников, ad blocking.
- [ ] R04 DNS system/custom/DoH/DoT/DoQ/FakeDNS — capability-based, безопасная bootstrap стратегия, тесты DNS/IPv6; не обещать отсутствие утечек без проверки.
- [ ] R05 Android Always-on/lockdown, restart on boot только после lifecycle-тестов; явно описать исключения и режимы. Secure storage, redact logs, config validation.
**Приёмка:** собственные тестовые endpoints для DNS и IP, отключение/смена сети, правильный выбор маршрута, fail-closed для заявленных режимов, отсутствие silent direct при ошибке. Отдельно тестировать IPv6 и клиентскую раздачу.

## Этап 7 — UI, диагностика (визуальная преемственность P0; расширения P1)
- [ ] I01 Расширить существующий UI 0.6 в дизайне Codex (см. ARCHITECTURE §7.1), не заменять его. Настройки по возможностям INCY и capabilities движков, тёмная/светлая/системная темы, RU/EN/UK, landscape и большие списки. Тёмная тема 0.6 остаётся стандартной; новые темы сохраняют композицию и стиль.
- [ ] I02 Foreground notification, управление из уведомления/Quick Settings, rate display, background lifecycle.
- [ ] I03 Журналы импорта, TCP/UDP/TLS/DNS, connect/switch/engine errors, stage, bounded log, level, clear, anonymized export. Исключить raw URLs, пароли, приватные ключи.
- [ ] I04 (P0, начать до этапа 1) Зафиксировать дизайн baseline из исходников и сохранить реальные скриншоты 0.6. Вынести токены/компоненты при необходимости без визуальной регрессии. Сохранить горную Landscape, логотип, палитру, toolbar, карточки серверов, поиск и нижнюю панель подключения. Не вводить обязательную новую навигацию или круглый power-макет.
- [ ] I05 (P0) Встроить на главную «Раздача VPN», «Проверить все VPN», реальные скорости RX/TX, RTT, ядро, график; оставить отдельный автоподбор. Редактор, экспорт, фильтр рабочих, массовый выбор и импорт только из буфера оформить на базе существующих компонентов.
- [ ] I06 (P0) Сравнить скриншоты 0.6 и 0.7 на одинаковых размерах/состояниях; проверить компактный, landscape, большой системный шрифт, списки 4380 записей, доступность кнопок и стабильность прокрутки при обновлении скорости. Приложить визуальные доказательства и список необходимых отклонений; при недоступности устройства/эмулятора — NOT RUN.
**Приёмка:** сохранена визуальная идентичность Codex 0.6 (не INCY и не демонстрационные макеты), новые функции реально доступны, нет неработающих кнопок, неподдержанные функции ясно обозначены, UI не зависает, accessibility labels, rotate/restart preserves state, лог проходит проверку на отсутствие секретов.

## Этап 8 — выпуск и реальная проверка (P0 gate)
- [ ] Q01 Unit/integration tests, lint, assemble, pin dependencies, ABI/16 KiB checks, signing verification. Команды и реальные выводы в TEST_REPORT.md.
- [ ] Q02 Матрица: Android 8 (API26), современный Android 15 (API35), arm64 TECNO LI6, другие ABI только при наличии; реальные серверы под контролем теста; все заявленные протоколы/движки.
- [ ] Q03 Обновление 0.6 → 0.7 без удаления, сертификат совпадает, настройки/профили сохранены. Проверка памяти и lifecycle при повторных переключениях, Wi-Fi/mobile, USB/Wi-Fi sharing.
- [ ] Q04 CI GitHub Actions, подписанный APK артефакт, SHA-256, versionName/versionCode, ссылка на успешный run, release notes с реальными ограничениями, license gate. Публиковать только после разрешения на распространение.
- [ ] Q05 Финальный статус по каждому ID: PASS / FAIL / BLOCKED / NOT RUN; evidence: commit, тест, run ID, device report. EXP не выдавать за production. Не объявлять 0.7 полной, если P0 не пройден.

## Минимальный запуск для Codex
Сначала выполнить этап 0, зафиксировать визуальный baseline I04 и E01–E02, зафиксировать результаты. Затем E03/E04 отдельно, после каждого сохранить работающий APK. Далее S01–S04, M01–M03 и U05–U12 вместе с необходимыми U01–U04. Следующие этапы делать по зависимостям; WireGuard и Rust прототипировать изолированно. Не тратить лимит на повторное общее исследование: открывать первичные исходники только для проверки конкретных версий/API и блокеров. При невозможности выполнения сообщить точный технический блокер, сохранить рабочий baseline. 

## Формат сдачи этапа
1. Выполненные ID и ссылки на коммиты/PR.
2. Команды тестирования и фактические результаты.
3. Размер APK, ABI, SHA-256, сертификат, CI run / artifact (если реально собран).
4. Ограничения, непройденные тесты, оставшиеся зависимости и следующий этап.


## Ревизия 5 — следующие версии (2026-12-15)
Актуальная дорожная карта для ветки `qa/remerge-0.8` после 0.9.1: [docs/ROADMAP-0.9.md](docs/ROADMAP-0.9.md). G01–G05 GeoIP/GeoSite (0.9.2), D01–D04 DomainStrategy/DNS (0.9.3), I01–I05 импорт подписок (0.9.4), S09–S10 resume (0.9.5, перенос ранее планируемого 0.9.2). UseChunkFiles исключён решением владельца, только игнорирование устаревшего ключа при импорте. Прежние задачи и QA gates не удалять. Номера предварительные, статус NOT RUN.


## Optional native extras — feature/awg-byedpi
- BYEDPI-04: standalone TCP-only TUN via local ByeDPI SOCKS, routed HTTPS verification, explicit UDP rejection, network/process lifecycle. Source implemented; build and device QA NOT RUN. See native-extras/README.md.

- BYEDPI-05: persisted VPN/direct/block UDP policy (VPN default), hybrid Xray/sing-box outbound routing, preflight, no silent direct fallback, settings reset. Source implemented; build, voice and UDP leak/device QA NOT RUN.

- BYEDPI-06: public trusted catalog, bounded HTTPS refresh/cache/manual edit, automatic per-network verified strategy reuse and bounded selection. Source implemented; Android build and runtime QA NOT RUN.
- BYEDPI-07: standalone selectable SOCKS5 UDP relay with protected/bound FD, UDP ASSOCIATE gate, real STUN over VPN-bound TUN and explicit unverified status; preserve VPN/direct/block choices and combined-mode VPN UDP. Custom UDP fake count is accepted in the strategy grammar. Android build and runtime QA NOT RUN; independent per-destination UDP ranking and core-free TUN remain future work.

## XRAY-APP-OWNER — experimental, feature/xray-app-routing
- Source: optional private AppOwner JNI ABI; Android 10+ connection UID lookup
  before routing; APP -> Xray user selector for TCP and UDP, unknown owner
  blackhole after service DNS. Preserve all-apps TUN requirement and existing
  Lockdown/IP/UDP policy restrictions. Keep gateway SOCKS identities separate.
- Native: matching private branch patches the pinned Xray TUN. UDP flow identity
  includes destination and per-datagram owner only with application policies;
  otherwise original full-cone flow behavior remains. Native AAR must be
  published under a new immutable tag; old AAR leaves Xray app rules disabled.
- Acceptance (NOT RUN): native API/build/ABI; actual traffic for two app
  packages with distinct VPN / Direct / ByeDPI / Block routes, TCP and UDP;
  unknown/shared UID must not select ordinary fallback; UDP port reuse and
  multiple destinations; DNS and global UDP/IP constraints; engine switching,
  old AAR, proxy preflight, gateway and throughput/latency on Android 10+.

## SUBSCRIPTION-ECH — source implemented, runtime NOT RUN
- Separate persisted HTTPS / strict CDN + ECH subscription transport for manual URL imports and scheduled refresh; default ordinary HTTPS. Reuses connection ECH DoH setting and shared Go AAR; no VPN/TUN/service start.
- Native source: igla-vpn-private commit 93d2ebf200085e135e61e406507be85da3fc635d; publish a new immutable native artifact and pin it before APK QA. Existing artifact reports unavailable in strict mode.
- Acceptance: build/binding, successful ECH on compatible endpoint with VPN stopped, rejection without ECH, certificate controls, redirect/public-IP restrictions, cancellation, scheduled network selection, metadata/import, ordinary HTTPS regression. No guarantee against IP filtering or strict allowlists.

## CDN-TRANSPORT — explicit HTTP version / Domain Fronting (source only)
- Per-profile selector for VLESS/Trojan HTTP transports: imported settings, explicit HTTP/2, or HTTP/3 (locked Xray XHTTP); explicit Domain Fronting requires distinct configured DNS names for Host and SNI and TLS. No provider is assumed compatible. Explicit HTTP version overrides imported ALPN. Existing profiles without new keys are unchanged. VMess UI selection remains pending.
- HTTP/2: Xray XHTTP or sing-box HTTP; HTTP/3: Xray XHTTP only; unsupported combinations fail rather than downgrade. HTTP/3 profile-level ECH / masks / fragmentation are conservatively rejected pending validation. Runtime NOT RUN.
- Verify native config, actual negotiation h2/h3, endpoint certificates, permitted CDN Host routing, loss of UDP, failure without fallback, and unchanged legacy imports.
## CLOUD-TRANSPORT / DNS-TUNNEL / ICMP-TUNNEL / TURN-WEBRTC — pending
- Cloud transports group CDN/Serverless and API/S3/queues; existing HTTPS subscription source is usable for hosted files. A bidirectional VPN relay needs an authenticated controlled server, framing, connection lifecycle, quota and backpressure; no provider compatibility assumed.
- DNS/ICMP need explicit interoperable client and server implementations and Android network/permission checks. Existing DNS masks or DoH are not tunnels. TURN/STUN diagnostics do not implement WebRTC data transport. Do not expose unfinished modes as connectable.

## SUBSCRIPTION-FRONTING — source implemented, runtime NOT RUN
- Third standalone subscription transport: HTTPS with explicitly configured CDN endpoint, SNI, matching source HTTP Host, and 15–90s timeout. Uses existing ECH DoH endpoint for CDN DNS, existing Android network selection and cancellation. Original HTTPS path/query and subscription identity are preserved; strict source-host and same-origin redirect validation, public addresses, TLS certificate verification against configured SNI, 2 MiB body limit. No silent fallback, no VPN service activation. The selected global fronting configuration covers only its named origin; other URL imports fail until the mode is switched.
- Native source commit da46f3cf1383d4fd9947a20b0f9464114f50489d. The already-requested v4 build is not changed; publish a fresh native artifact including this commit, then pin it before APK testing. Verify the new Java API and native behavior. No assumption that a particular CDN permits fronting or is reachable under network filtering.
- Fix missing Arrays qualification in MainActivity CDN profile editor from build #574. Build/runtime NOT RUN for this commit.

## MODE-SETTINGS — source implemented, runtime NOT RUN
- Main screen has two requested-mode switches: "Режим ByeDPI" only on GLOBAL routing, "Белые списки" mutually exclusive with the former. Both off = ordinary VPN or existing rule-based HYBRID when an editable routing preset is active. Contextual settings link opens the corresponding tab. Default ByeDPI selection is VPN + ByeDPI (old standalone selection retained), with standalone selectable in settings.
- Settings tabs: VPN / ByeDPI / Белые списки / Direct / Подписки / Общие. VPN, explicit ByeDPI and whitelist transport + DNS have separate persisted snapshots; new mode profiles inherit ordinary VPN settings until initialized or edited. Routing presets, server-specific parameters, selected engine, UDP policy, recovery, balance and chains remain shared. Direct is a route within the current mode, not an automatic TLS interceptor.
- Whitelist default = VPN-server exit; optional local TUN with custom/country preset, existing Direct/ByeDPI rules, no remote VPN. VPN-assigned traffic blocked in local mode, not silently sent Direct. The separate ByeDPI toggle cannot be enabled when whitelist is active; explicitly assigned ByeDPI routes may still use the existing engine. Existing VPN+ByeDPI and standalone implementations are reused; no second VpnService. Selecting local mode without an editable routing preset is rejected. Legacy standalone Direct with incompatible routing becomes ordinary VPN; existing routing rules and subscription data preserved.
- Acceptance: persisted selections / restart / rotation, switch availability on GLOBAL and rule presets, active-session reconnect, separate transport/DNS profiles, proper local routing and blocking, server selection/import without remote VPN, old settings migration, Always-on/lockdown and native absence, reset. APK/device QA NOT RUN.
- Pending new transport implementations remain tracked under CLOUD-TRANSPORT / DNS-TUNNEL / ICMP-TUNNEL / TURN-WEBRTC. No fake connectable modes.
## SUBSCRIPTION-BYEDPI — source implemented, runtime NOT RUN
- Fourth subscription transport: ordinary HTTPS via isolated native ByeDPI SOCKS process and ordinary-network FD bridge, no TUN/VPN server. Independent saved preset; Auto only uses a previously verified strategy for the exact subscription host and current network. No automatic direct fallback. Active VPN not supported for this mode.
- OkHttp resolves and validates public addresses on the selected ordinary network, uses a dedicated raw socket connecting only to loopback SOCKS, sends a literal resolved public IP to SOCKS, retains HTTPS origin certificate/hostname checks, existing same-origin redirects/body limits/cancellation. Closes process/bridge/client on completion or failure. Same path for manual imports and scheduled refresh.
- Separate configured DoH for subscription ECH / fronting, initially uses existing ordinary VPN ECH resolver. ECH + ByeDPI and Fronting + ByeDPI need additional native transport work and remain unavailable.
- Acceptance: Android compile, native loader and SOCKS/FD binding, successful HTTPS subscription with VPN stopped, rejection under active VPN/private destinations/network change/cancellation, strict TLS and redirects, scheduled refresh, no raw direct fallback, old modes regression. Runtime NOT RUN.

## MODE-SETTINGS-VPN-BYEDPI — source implemented, runtime NOT RUN
- Home ByeDPI toggle selects standalone mode only (GLOBAL); whitelist takes precedence. VPN tab owns the persisted optional combined VPN + ByeDPI flag; leaving standalone/whitelist restores the previous VPN selection. Rule-based routing remains unchanged.
- Separate VPN and standalone preset, UDP choice, transport and DNS. Legacy shared preset/UDP values seed the new VPN preferences once; standalone/route and scan settings keep their existing values. Scans have a separately editable preset and use VPN combined UDP policy. Common strategy catalog, automatic validation evidence and rule-based UDP remain shared. Combined UDP supports VPN/Direct/Block, not local ByeDPI.
- Existing engines, native transport capabilities and unsupported-server fallback remain unchanged. Acceptance: migration, toggles and settings shortcuts, mode persistence, active-session reconnect, independent profile changes, both engines and UDP/privacy policy, whitelist/routing regression. APK/device QA NOT RUN.

## DNS-TUNNEL / CLOUD-TRANSPORT — fixed-target TCP relay for subscriptions, source implemented / NOT RUN
- tools/relay includes a Go authenticated fixed-upstream TCP relay with DNS TXT and HTTPS POST carriers. Android streams original subscription HTTPS through short-lived loopback socket adapter; TLS origin verification and existing parser, body/deadline, redirect and scheduler constraints remain. DNS uses ordinary network UDP 53, no direct fallback; API requires operator-controlled HTTPS endpoint. Keys encrypted at rest; independent carrier configs; server rejects private targets, bounds sessions and authenticates ordered requests/replies.
- New subscription transport modes DNS tunnel and HTTPS API relay. Deployment requires a delegated DNS zone or TLS reverse proxy plus server's fixed subscription origin. DNS suitable only for small transfers. Generic cloud vendor APIs, full VPN/TUN, local whitelist exit, raw UDP/IP, ICMP and TURN/WebRTC still pending. Runtime QA NOT RUN.

## DNS-TUNNEL / CLOUD-TRANSPORT — ordinary VPN ingress, source implemented / NOT RUN
- VPN tab: optional independent DNS or HTTPS API ingress (fixed target host/port, encrypted credentials). Uses same relay protocol and authenticated loopback SOCKS5 entry, protected ordinary-network sockets and existing TCP chain compiler. Ordinary GLOBAL VPN only, no simultaneous ByeDPI or separate chain. Inner verified TLS/REALITY mandatory; incompatible profiles/targets fail closed rather than direct fallback. Direct TCP latency probe skipped for VPN relay connection; independent bulk scan unchanged. Raw UDP, local/rule-based whitelist, standalone ByeDPI, other vendor API providers remain pending.
- Server bounded sessions expanded for multiple VPN streams. DNS is low throughput and may exceed normal engine deadlines. APK/device, actual traffic, interoperability, build and regression QA remain NOT RUN.

## DNS-TUNNEL / CLOUD-TRANSPORT — whitelist remote VPN exit / source implemented, NOT RUN
- Independent whitelist relay mode and encrypted credentials. With remote VPN exit, existing rule routing retains Direct/ByeDPI/Block paths; only VPN routes are chained through the fixed-target relay. Relay cleanup separated from parallel ByeDPI hop retries. Local-only whitelist exit, standalone ByeDPI and Direct tunneling remain unimplemented.
- Acceptance: independent config/disable across three scopes, VPN relay with hybrid rules and compatible TLS/REALITY, local exit unaffected, cancellation and no direct VPN-server fallback. Runtime NOT RUN.

## DNS-TUNNEL / CLOUD-TRANSPORT — whitelist local exit / source implemented, NOT RUN
- New local-proxy server mode (v2 AES-256-GCM direction-separated keys, encrypted destination chunks, replay-idempotent sessions; fixed-target v1 unchanged). Target chosen by authenticated TCP CONNECT; server resolves and pins public IPs and requires configured port allowlist (80/443 default). Dedicated instance/key required. Both DNS TXT and HTTPS API carriers use v2.
- Independent encrypted whitelist-local configuration; no VPN profile required. Local Android TUN reuses Xray/sing-box's authenticated SOCKS outbound for TCP PROXY/VPN rules; existing Direct, ByeDPI, Block and local DNS retained. UDP VPN/PROXY remains blocked, including explicit UDP exceptions. Probe authenticated carrier before TUN, no claim of routed traffic verification. No implicit direct fallback for relay routes. Raw UDP/IP, ICMP, other cloud APIs not implemented. Testing and builds NOT RUN.

## UDP-API-RELAY — optional local whitelist UDP / source implemented, NOT RUN
- HTTPS v2 only: authenticated SOCKS5 UDP ASSOCIATE, bounded per-destination flows, connected public UDP exit with operator UDP port allowlist, explicit datagram send/poll including empty packets, encrypted replay-safe frames. Config switch defaults off; global UDP policy and explicit VPN/PROXY rules control use. DNS remains TCP-only and fixed-target VPN ingress unchanged. No direct fallback for relay traffic.
- Acceptance: both cores' actual SOCKS5 UDP, global policy and rules, zero-length and oversize datagrams, port/IP rejection, replay/cancellation, capability mismatch, TCP/DNS regression, Go/Android build. NOT RUN; no performance or whitelist reachability claim.

## SUBSCRIPTION-DPI-COMBINATION — source implemented / NOT RUN
- Explicit subscription download modes CDN + strict ECH + ByeDPI and Domain Fronting + ByeDPI. Existing dedicated preset/network-bound native SOCKS hop is shared by the Go downloader; encrypted DNS and HTTPS actual connections use validated literal public endpoints over that hop, without direct fallback. Original HTTPS authority, certificate/ECH checks, limits, redirects and cancellation unchanged. Both manual and scheduled paths use the same dispatch. Fronting uses configured TLS authority as strategy reference; Auto evidence for the origin does not imply successful DoH/combined transport.
- Native source: private repository branch feature/subscription-transport-combinations, commit b596a33e2056e69e06ae2c0e150f53f5e4af5014; next AAR must use this source. Old AAR lacks the new methods and fails with an explicit native-update error. Android/native interop, real traffic, compilation and device QA NOT RUN.

## VPN-UDP-API-INGRESS — fixed QUIC upstream / source implemented, NOT RUN
- Optional HTTPS API UDP ingress for sing-box Hysteria2/TUIC, exact configured VPN host and port, no hopping or existing detour. Dedicated loopback datagram bridge sends the original encrypted QUIC packets over local-proxy v2 HTTPS; the server resolves and checks public destination / allowed UDP port. Native VPN TLS authority preserved, certificate verification required. Fixed target only; existing TCP and local-whitelist UDP paths remain. Dedicated operator-owned relay/key and enabled UDP port required; default off. Loopback peer flow map capped at four, no general-purpose unauthenticated destination input. VPN inner traffic routing remains unchanged.
- No automatic fallback to public VPN address. Xray UDP transport, WireGuard, AmneziaWG, hopping, MASQUE and TURN remain unsupported. Sequential HTTPS exchanges may be too slow for QUIC handshakes. Builds, interop, TUN traffic and performance NOT RUN.

## SUBSCRIPTION-HTTP3 — source implemented / NOT RUN
- Explicit HTTP/3-only subscription loader via the same Go AAR and its pinned sing-box quic-go dependency (v0.61.0-sing-box-mod.16). DoH public-address resolution, Android network-bound UDP, original TLS certificate, same-origin redirects, limits and cancellation. No HTTP/2/TCP fallback for the subscription body. DoH itself uses verified HTTPS/TCP. H3 + ECH and H3 + ByeDPI are not implied. Requires reachable QUIC listener. Native branch feature/subscription-transport-combinations updated to 5b718acea195877acb1bc4b797ec640ea40e9aed; AAR/APK, TLS/QUIC interoperability and device QA NOT RUN.

## SUBSCRIPTION-AUTO-ECH — strict automatic combination / source implemented, NOT RUN
- Opt-in Auto mode tries strict native ECH, then strict ECH through the independently configured ByeDPI strategy on IOException if its native library is available and request not cancelled. Never retries as ordinary HTTPS, Fronting or HTTP/3 without ECH. Existing hostname, encrypted DNS, TLS checks and same-origin restrictions remain. At most two transport attempts, each bounded by native timeout; scheduled/manual use the same dispatch. This is not a global auto selector for all protocols. Device and build QA NOT RUN.

## DNS-UDP-RELAY — source implemented / NOT RUN
- Optional DNS UDP for local whitelist only, default off. Explicit server -udp-dns and UDP port allowlist, encrypted ordered fragment upload/commit and response poll/reassembly, datagram limit 1500 bytes, replay/idempotency, no raw direct fallback. UDP DNS and API data sessions are carrier-specific. Fixed VPN and subscription DNS remain TCP-only. Latency is expected to be very high; no performance or practical reachability claim. Go/Android compilation, fragmentation, cancellation, resolver interoperability and device QA NOT RUN.

## SUBSCRIPTION-ECH-TLS-RECORD-FRAGMENT — source implemented / NOT RUN
- Explicit CDN + strict ECH + TLS Record Fragmentation mode. The origin TCP socket splits the initial plaintext ClientHello TLS record into two valid TLS records; the handshake bytes, TLS authority, ECH acceptance, certificate verification and subsequent encrypted records are unchanged. DoH is unchanged. No fallback if the initial write is incomplete or server does not accept it. This changes TLS record boundaries, not guaranteed TCP packet boundaries. Other TLS modifications/fingerprints not implied. Native source branch feature/subscription-transport-combinations commit 2ef6cc1f967e546b7d43dd29d461a84ac194037c; compilation, real TLS/ECH handshake and device QA NOT RUN.

## ICMP-RELAY — experimental IPv4 carrier, source implemented / NOT RUN
- Separate ICMP relay settings for subscriptions, VPN ingress, whitelist VPN exit and local whitelist. Public literal IPv4, distinct AES-256-GCM directional envelope for fixed and dynamic frames, authenticated replies, ordered/replay-safe transactions; native Android SOCK_DGRAM/IPPROTO_ICMP network binding and VpnService protection, no root assumption. Ordinary echo replies are ignored. Fixed TCP and dynamic TCP use existing bounded stream chunks, optional UDP uses up to 1350-byte datagrams (oversize discarded), fixed UDP limited to sing-box Hysteria2/TUIC. Explicit server raw IPv4 listener requires CAP_NET_RAW and existing target/port restrictions. No direct fallback. Automatic authenticated carrier/target-open check before fixed TCP and local TUN/UDP initialization; not proof of live routed traffic. IPv6, larger fragmented UDP, real network restrictions and other transports remain pending.
- Native branch feature/subscription-transport-combinations, commit 9a34e6b1c2a2dbdb347d2d417e43ea892783eb5f. Android app UID, SELinux, binding, raw server, replay, TCP/UDP, cancellation, MTU, carrier interoperability, AAR/APK/Go build all NOT RUN.

## SUBSCRIPTION-HTTP3-ECH — source implemented / NOT RUN
- Explicit HTTP/3 + ECH transport. Select HTTPS service record with h3 ALPN and ECH config, resolve the record target using configured DoH, bind QUIC UDP to selected network, require verified certificate and ECHAccepted. Original authority, limits and redirects unchanged; no HTTP/2 or ordinary HTTP/3 downgrade. Native branch feature/subscription-transport-combinations commit be3f77780308eb36f235398c7517f3b79b321528. Build and traffic QA NOT RUN.

## XRAY-UDP-RELAY-INGRESS — source implemented / NOT RUN
- Extend the fixed QUIC datagram bridge to Xray Hysteria2 with native hysteria transport and verified TLS. Only exact configured host/port, no existing chain, preserve TLS name and certificate options, modify loopback destination in temporary runtime config. HTTPS API/ICMP carriers both supported by the bridge; sing-box Hysteria2/TUIC unchanged. Other Xray UDP transports, port hopping and WireGuard remain unsupported. Native loopback/protect, QUIC preflight, actual traffic and builds NOT RUN.


## MASQUE-RELAY — source implemented / NOT RUN
- HTTP/3 CONNECT-UDP with context-0 HTTP Datagrams, pinned ordinary-network socket, verified proxy TLS and authenticated fixed loopback UDP target. Android subscription, VPN fixed TCP ingress and local whitelist TCP/optional UDP profiles; local UDP max 1024 bytes. No fixed QUIC VPN ingress, CONNECT-IP, generic third-party MASQUE service or automatic fallback. Operator-owned Go proxy and loopback relay listener in tools/masque and tools/relay.
- Native branch feature/subscription-transport-combinations commit 782e5ac28377b12f38b30a0f63607ac0165285eb. Dependency resolution, Go/AAR/APK builds and actual traffic NOT RUN. TURN/WebRTC, provider-specific cloud APIs and broad automatic selection remain pending.


## SUBSCRIPTION-AUTO-TRANSPORT — source implemented / NOT RUN
- Opt-in ordered list of supported subscription carriers, default HTTP/3+ECH and ECH only. Sequential attempts, cancellation rechecked, unavailable ByeDPI skipped, each candidate preserves its own domain/relay/TLS validation. Configured fronting and relay profiles are reused; ordinary HTTPS and HTTP/3 without ECH are opt-in only. Mode and choices persisted; runtime logs only transport identifiers. No automatic VPN/white-list mode switching or global latency budget yet. Source review only; builds/traffic NOT RUN.


## TURN-RELAY — source implemented / NOT RUN
- Pion TURN v4.1.4 UDP allocation via protected network socket, public IPv4 operator TURN and fixed authenticated UDP relay peer. End-to-end directional AES-GCM wraps each frame. Subscription / VPN fixed TCP / local whitelist TCP and optional UDP up to 1024 bytes, including opt-in subscription auto. No standalone WebRTC signaling, fixed QUIC VPN, TURN-over-TLS/TCP or IPv6. Configure explicit peer listener (-turn-udp) and credentials; no public default service. Native commit aa1fc6ec09fa29b192e16e64e9e63eb1977ebda8. Dependency resolution, build and traffic NOT RUN.

## TURN-WINDOW-16 — source implemented / NOT RUN
- Independent native send/receive, protected shared TURN allocation, sixteen in-flight blocks per direction per TCP stream, ordered delivery, selective retry, bounded server buffers and cumulative download acknowledgement. Capability advertised after TCP open; older peers/AARs keep legacy mode, UDP unchanged. Native source commit cce4ca86e61236444bcae94e3282bd2258592847; new AAR and Go server deployment required. APK/Go builds, packet-loss/reorder tests, device traffic and throughput NOT RUN.

## VPN-RELAY-AUTO — source implemented / NOT RUN
- Independent configured-only automatic relay profiles for VPN, whitelist VPN and whitelist local. Sequential authenticated preflight, existing TLS/target/protocol constraints, cleanup between failures, no direct or mode fallback. Selected carrier shown in connection report. Local UDP capability remains per selected profile; actual routed traffic not verified and no automatic mid-session switching. No end-to-end failover after native core startup yet. Builds and tests NOT RUN.

## WEBRTC-RELAY — source implemented / NOT RUN
- Pion WebRTC v4.2.10 and ICE v4.2.2, operator HTTPS signaling with bearer authentication and verified certificate, protected IPv4 UDP ICE mux, restrict answer candidates to configured public IPv4, ordered DTLS/SCTP data channel; own ICE-lite bridge forwards only to fixed loopback relay. Subscription, VPN fixed TCP and whitelist local TCP/UDP (1024 max), opt-in auto. No fixed QUIC ingress, STUN/TURN fallback or IPv6. Native commit 9b8f1b187da9e5a1c38600e4e4eb8f9225ac0e64. Build/traffic NOT RUN.

## CLOUD-S3-RELAY — source implemented / NOT RUN
- Explicit provider endpoint validation for Yandex Cloud, VK Cloud and Selectel; AWS SigV4 HTTPS private bucket mailbox with encrypted directional AES-GCM envelopes bound to random object IDs, dedicated worker, existing relay authorization/target/port policies. Android subscription, fixed TCP ingress, local whitelist TCP and experimental UDP, opt-in auto. No provider default credentials, public buckets, fixed QUIC VPN or claim of censorship reachability. Bucket/credentials and worker must be configured separately; polling latency/cost and lifecycle cleanup documented. Go/Android builds and provider/live traffic NOT RUN.

## VPN-RELAY-AUTO-END-TO-END — source implemented / NOT RUN
- Automatic VPN / whitelist VPN ingress selection now runs the existing verified native-engine HTTPS preflight for each configured compatible carrier, closes failed relay/scan resources before the next candidate, reuses successful probe for connection startup. Recovery (when explicitly enabled) tries other selected transports before the previously active one. No direct fallback, no hot-swap of live TUN, no automatic local-whitelist recovery; existing local relay authenticated carrier selection retained. Actual recovery behavior, data leakage, runtime, builds NOT RUN.

## JSON-SUBSCRIPTION — source implemented / NOT RUN
- Common decoder accepts JSON and Base64 JSON from the existing import/download path, arrays of share links and VMess objects, known containers (profiles/configs/servers/proxies/links/data/subscriptions/items/nodes), Xray outbounds including vnext/servers/users and sing-box outbounds/endpoints; common Clash-style JSON proxy records. Converts supported VLESS, VMess, Trojan, Shadowsocks, SOCKS, HY2, TUIC, SSH and single-peer WireGuard fields to existing URI profiles; names, transport, TLS/REALITY and supported extras preserved. Does not execute raw JSON, provider inbounds, routing, DNS, selectors, chained/detoured outbounds, custom certificates, arbitrary native fields or YAML. Unsupported/malformed entries skipped; no supported profiles is an error. Limits 2 MiB, 20k profiles, bounded nesting; no change to HTTPS/security checks or SQLite/storage. APK, round-trip, malformed input and real server tests NOT RUN.

## RELAY-AUTO-DESTINATION — source implemented / NOT RUN
- Shared relay form no longer asks for the VPN host/port; every carrier derives the destination from the active compiled VPN profile, including server checks. Authenticated v2 TCP is bound to that destination at the loopback SOCKS ingress; API/ICMP UDP ingress uses the selected Hysteria2/TUIC endpoint and existing TLS verification. Old v1 TCP is only a fallback for a matching saved target. noVPN keeps independent local routing and subscriptions retain fixed-target configuration. Server-side public-address checks and TCP/UDP port allowlists are unchanged. Android/Go builds and device/runtime QA NOT RUN.

## SUBSCRIPTION-ROUTING-LINK — source implemented / NOT RUN
- Named routing presets and built-in routing references are selectable per transport (inherit global / off / named). Runtime resolves the candidate server preset, including balanced and backup attempts. Global routing and app selection remain independent. Import INCY routing headers, supported JSON metadata, Base64/percent-encoded URI, case variants, separate VPN/Direct DNS and Hosts, fallback and DomainStrategy, and persist provider settings with stable source reuse. Incomplete rules are saved with explicit diagnostics and not automatically linked; unsupported geo categories and unverified provider geodata URLs remain unsupported, UseChunkFiles is inert, FakeDNS only enabled with compatible routing. Preserve manual selection and edits. APK, regression tests and live provider import NOT RUN.


## TYPED-SUBSCRIPTION-CHAIN — source implemented / NOT RUN
- Select VPN, Proxy and Relay subscription members via typed dynamic All views and server search. DNS remains separate. Existing chain IDs retain the shared profile identity; no copied relay credentials or duplicate preset. A single compatible relay is inserted at position one and cannot be reordered after other nodes. Remaining compatible TCP proxy/VPN entries stay reorderable.
- Resolve stored igLA relay or explicitly TCP TURN URI (authenticated public IPv4, RFC 6062) at connection time. Existing protected authenticated local SOCKS relay is bound to the next compiled endpoint; require verified TLS/REALITY on that hop. Compile remaining TCP entries through the same detour compiler, with explicit incompatibility and no direct fallback. Separate configured relay or ByeDPI cannot be combined with a relay chain. Direct latency probes skipped with enabled chains. Unsupported raw TURN UDP/TLS, multiple/mid-chain carriers, UDP VPN exits and DNS chain nodes are not enabled. Existing VPN-only connect/scan policy stays unchanged. Build, device traffic and per-engine compatibility NOT RUN.

- Resolve stored igLA relay or explicitly TCP TURN URI (authenticated public IPv4, RFC 6062) at connection time. Existing protected authenticated local SOCKS relay is bound to the next compiled endpoint; require verified TLS/REALITY on that hop. Compile remaining TCP entries through the same detour compiler, with explicit incompatibility and no direct fallback. Separate configured relay or ByeDPI cannot be combined with a relay chain. Direct latency probes skipped with enabled chains. Unsupported raw TURN UDP/TLS, multiple/mid-chain carriers, UDP VPN exits and DNS chain nodes are not enabled. Existing VPN-only connect/scan policy stays unchanged. Build, device traffic and per-engine compatibility NOT RUN.

## RELAY-PRESET-LIST-PICKER — source implemented / NOT RUN
- Retain the existing manual transport-preset dialogs; select All Relays or a named Relay subscription, then search compatible entries by name, protocol or endpoint. Populate editable credentials, TURN mode, S3 fields, DNSTT/SSH parameters and local UDP option from the selected record, without saving until the existing preset confirmation. Presets retain a snapshot, not an automatically updated subscription reference; unsupported TURN variants are not offered. Existing chains and native carriers are unchanged. APK/build/device QA NOT RUN.
