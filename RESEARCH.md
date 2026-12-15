# igLA VPN 0.7 — предварительное техническое исследование
Дата: 13.12.2026. Статус: анализ исходников и документации; сборка и испытания не проводились.

## 1. Методика и границы
Сначала фиксируем критерии: наличие исходников и лицензии, версия и происхождение артефакта, Android API/ABI, управление TUN и сокетами, поддержка TCP/UDP, статистика, воспроизводимость сборки. Первичные источники — документация Android и репозитории разработчиков; сведения о производительности принимаются только с указанием автора и условий. Наличие функции в документации не равно её работоспособности в igLA. APK INCY заново не анализировался, поэтому полная идентичность его меню не заявляется. Независимых сравнительных испытаний Ferrum не получено.

Поисковые запросы текущей проверки (группы):
- sing-box for Android libbox platform interface openTun protect socket stats clash API license official github
- Hysteria2 official Go core client API Android embedding SOCKS5 UDP license github
- xray-rust aimalygin Android SDK github license mobile
- Android VpnService tethering hotspot local proxy WireGuard userspace netstack Android official docs
- INCY documentation settings Ferrum Xray full config
- site:github.com/SagerNet/sing-box releases stable sing-box December 2026
- site:sing-box.sagernet.org configuration outbound hysteria2 hysteria wireguard mixed inbound urltest
- site:github.com/apernet/hysteria releases December 2026 license MIT
- site:github.com/WireGuard/wireguard-go tun netstack CreateNetTUN
- site:github.com/amnezia-vpn/amneziawg-android license tunnel android
- site:developer.android.com 16 KB page size native libraries Android
- Android VPN tethering hotspot VPN not shared without root proxy Every Proxy
- site:github.com/apernet/hysteria/releases Hysteria release 2026 December
- site:github.com/SagerNet/sing-box-for-android libbox build gomobile
- site:github.com/SagerNet/sing-box LICENSE GPL; site:github.com/apernet/hysteria LICENSE MIT; site:github.com/aimalygin/xray-rust LICENSE MPL

## 2. Исходная версия
Репозиторий https://github.com/igla-pro/igla-vpn; ветка igla-vpn-0.6, проверенный commit `9b178b906c6a8cdf5c372e3c803f4cbc8e5f5c17`. Ветка main содержит более старую 0.4, использовать её нельзя.
- Java, minSdk 26, compile/targetSdk 35, applicationId pro.igla.vpn, versionCode 6.
- AndroidLibXrayLite v26.12.11, Xray-core 26.11.9 по README. AAR загружается с проверкой SHA-256 `228e169a49c44a7f49474c8eff900201c035f2e1abe16088dfeeaee491544d20`.
- TunnelService владеет TUN, Xray дублирует FD. Есть проверка HTTPS, выбор первого успешного из максимум 12 серверов (до 3 параллельно), переключение и rollback.
- IglaApp сохраняет список/выбор; URL подписки не сохраняется, отдельного шифрования профилей нет. Subscription.decode игнорирует исключения отдельных строк. XrayConfig генерирует один outbound и TUN inbound; не поддерживает произвольный JSON, Salamander, hopping и часть транспорта. DNS фиксирован на 1.1.1.1/1.0.0.1; UID приложения исключён из VPN.
- Проверка задержки не измеряет пропускную способность. Always-on отключён. Раздачи нет.
- Ранее проверенная мобильная подписка содержала 144 VLESS, 3 VMess, 2 Trojan, 1 Hysteria2; это изменяемый снимок, не эталон для теста. Все три соответствующие ссылки были синтаксически совместимы по наблюдаемым полям, но соединения не проверены.

Источники: [README](https://github.com/igla-pro/igla-vpn/blob/igla-vpn-0.6/README.md), [Gradle](https://github.com/igla-pro/igla-vpn/blob/igla-vpn-0.6/app/build.gradle), [Java-код](https://github.com/igla-pro/igla-vpn/tree/igla-vpn-0.6/app/src/main/java/pro/igla/vpn), [AndroidLibXrayLite](https://github.com/2dust/AndroidLibXrayLite/tree/2588aa7d8eb8879a05ba98f263d13faf4facdaf1).

## 3. Движки: решение и степень готовности
| Компонент | Версия-кандидат | Интеграция | Лицензия / блокер |
|---|---|---|---|
| Xray Go | существующий 26.11.9 / AAR v26.12.11 | оставить адаптер текущей библиотеки | MPL-2.0 core, LGPL-3.0 wrapper по README; проверить notices и условия релинковки |
| sing-box | v1.14.9, 11.12.2026, commit prefix 45705f2 | официальная сборка libbox из тега, не случайный AAR | GPL-3.0; решение по распространению до включения в APK |
| Hysteria2 | app/v2.14.0, 15.11.2026, c2b181e | upstream Go core + собственный небольшой binding; app-тег не обязательно версия Go-модуля | MIT заявлена ранее; сверить точные LICENSE и зависимости перед сборкой |
| xray-rust | v0.11.0, SDK 0.11.0, C ABI 1.18 | Maven AAR io.github.aimalygin:xray-rust-mobile:0.11.0 | MPL-2.0; экспериментальный, проверить совместимость service/FD |
| AmneziaWG | тег пока не выбран | исходники tunnel module, адаптировать GoBackend | проверить лицензии всего дерева и зависимости; публичный Maven не подтверждён |
| Ferrum | не фиксируется | не интегрировать без публичного SDK и разрешения | лицензия и публичные исходники не подтверждены |

### sing-box
На 13 декабря найден стабильный v1.14.9; v1.15.0-beta.1 не брать в production. Официальный upstream содержит сборщик `cmd/internal/build_libbox` и платформенный интерфейс `experimental/libbox/platform.go`. На выбранном теге сверить точные Java API через javap, собрать исходный AAR, записать полный commit, Go/NDK/gomobile версии, SHA-256 и список ABI. Не переносить имена API из testing вслепую. Наличие AAR у стороннего издателя не устанавливает подлинность. Документация перечисляет Hysteria/Hysteria2, URLTest и другие outbound; проверить изменения схемы WireGuard endpoint и устаревшие поля на теге 1.14.9.

Источники: https://github.com/SagerNet/sing-box/releases ; https://github.com/SagerNet/sing-box ; https://github.com/SagerNet/sing-box/blob/testing/cmd/internal/build_libbox/main.go ; https://github.com/SagerNet/sing-box/blob/testing/experimental/libbox/platform.go ; https://sing-box.sagernet.org/en/docs/configuration/outbound/ ; https://sing-box.sagernet.org/configuration/outbound/hysteria2/ .

### Hysteria2
Официальный релиз app/v2.14.0 публикует Android arm64/armv7/amd64/386 executables, не универсальный AAR SDK. Не выдавать бинарник за JNI-библиотеку. Для встраивания изучить Go client core, API TCP/UDP и существующий Bedlam (Kotlin + upstream Go). Предпочтителен контролируемый binding и явная защита исходящих сокетов через платформенный callback. При невозможности корректно передать TUN использовать проверенную связку TUN-to-proxy с локальным SOCKS и явной проверкой UDP; не считать TCP-only реализацию полноценной. Hysteria1 и 2 несовместимы; Hysteria1 — отдельная возможность sing-box, не отдельного HY2 core.

Источники: https://github.com/HyNetworks/hysteria/releases ; https://www.hy2.io/docs/advanced/Full-Client-Config/ ; https://github.com/0xSVV/Bedlam .

### Rust и Ferrum
Документация xray-rust сообщает SDK API 24+, четыре ABI, выравнивание 16 KiB, совместимость с Xray 26.11.9 и поддержку современных протоколов. Legacy VMess не поддерживается. Не запускать SDK VpnService одновременно с нашим сервисом; подтвердить возможность host-owned FD или использовать взаимно исключающие service-адаптеры. Не считать Ferrum и xray-rust одним проектом. Документация INCY подтверждает использование Ferrum для адаптированных Xray JSON; публичного пригодного для интеграции Ferrum SDK не установлено. Никаких обещаний ускорения Rust без собственных испытаний.

Источники: https://github.com/aimalygin/xray-rust/blob/main/docs/status.md ; https://github.com/aimalygin/xray-rust-mobile ; https://docs.incy.cc/full-xray-config/ ; https://github.com/INCY-DEV/incy-platforms .

### AmneziaWG / дополнительные протоколы
Android tunnel module существует, но issue #100 касается отсутствия публичного Maven-артефакта. Нужен отдельный source build и лицензирование. OpenConnect и SSTP — отдельные корпоративные протоколы, не обязательные для релиза 0.7; без проверенного адаптера не добавлять фиктивные пункты. Lua не требуется для пользовательских правил, назначение Lua в INCY не подтверждено.
Источники: https://github.com/amnezia-vpn/amneziawg-android ; https://github.com/amnezia-vpn/amneziawg-android/issues/100 ; https://gitlab.com/openconnect/openconnect ; https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sstp/ .

## 4. Матрица возможностей (кандидаты, не результаты тестов)
| Функция | Xray 0.6 | sing-box | HY2 native | Rust |
|---|---|---|---|---|
| VLESS/REALITY/Vision, VMess, Trojan, SS | реализовано в генераторе | кандидат | нет | современный набор, legacy VMess нет |
| Hysteria1 | нет | кандидат | нет | не заявлять |
| Hysteria2 | базовая схема | кандидат | основная функция | кандидат |
| Salamander / hopping | отклоняется или не реализовано | проверить отдельно | документировано, проверить binding | проверить |
| TUIC / AnyTLS | нет | кандидат | нет | проверить |
| WireGuard | базовый outbound | проверить endpoint | нет | кандидат |
| Балансировка | не реализована в 0.6 | URLTest | отдельный менеджер | проверить |
| GeoIP/GeoSite | нет | rule sets, не прямой перенос формата | не заявлять | проверить |
| TLS fragmentation, noise, Mux | нет в UI | не считать эквивалентными между ядрами | не применимо автоматически | проверить |
Каждый флаг capabilities становится доступен только после теста конкретного адаптера и конфигурации. Отсутствие поддержки должно быть видно пользователю.

## 5. Раздача без root: выводы
Android VPN обслуживает выбранный трафик устройства, а системный tethering — отдельный путь. Раздача через HTTP CONNECT/SOCKS5 с явной настройкой клиента реализуема; прозрачная раздача без настройки клиента не гарантируется. На текущем приложении исключён UID из VPN, значит обычный Java HTTP-запрос может выйти напрямую: локальный прокси обязан явно использовать активное ядро, а не системный сетевой стек. WireGuard сервер с userspace netstack требует отдельного forwarding-пути в outbound; пример HTTP server в wireguard-go доказывает существование netstack, не готовую маршрутизацию всего IP. Не обещать ICMP и произвольные IP-протоколы, пока не проверены. Не обещать защиту трафика, который клиент отправляет мимо прокси.
Источники: https://developer.android.com/develop/connectivity/vpn ; https://developer.android.com/reference/android/net/VpnService ; https://github.com/WireGuard/wireguard-go/blob/master/tun/netstack/examples/http_server.go ; https://hide.me/en/blog/how-to-share-a-vpn-connection-via-hotspot/ .

## 6. Скорость и настройки INCY
Текущий HTTPS latency — не ping и не Мбит/с. Live rate из разности счётчиков байтов по монотонному времени; активный Download/Upload — отдельные ограниченные тесты через явный outbound. Не суммировать двойные счётчики TUN и LAN. Для Hysteria2 и Rust точный API статистики надо подтвердить по выбранной версии. INCY документирует full Xray JSON, routing, balancers, observatories; не утверждать, что все найденные в APK строки доступны пользователю. Источник: https://docs.incy.cc/en/full-xray-config/ .

## 7. Лицензии и поставка
Наличие GPL-кода не запрещает коммерческую продажу, но распространяемый комбинированный APK может требовать GPL-совместимого лицензирования и предоставления corresponding source. Решение владельца о лицензии проекта — обязательный gate. Без решения не распространять full APK с sing-box. Не считать отдельный процесс автоматически достаточным обходом GPL. Для всех артефактов — SBOM, SPDX, notices, проверка SHA, фиксация зависимостей и исходников. Сохранить подпись 0.6. Поддержка 16 KiB на Android 15+: проверять все ELF и упаковку, не только основной движок. https://developer.android.com/guide/practices/page-sizes .

## 8. Открытые вопросы до выпуска
Требуют практического подтверждения: сборка AAR на точных тегах, реальные API, ABI и размер APK, FD lifecycle, гонки при смене движков, локальная доступность по Wi-Fi/USB на TECNO LI6, UDP forwarding, DNS/IPv6, WireGuard forwarding, лицензии транзитивных зависимостей, тестирование скорости/батареи. Не замещать ни один из этих тестов декларацией. Выбор версий и архитектуры — предварительное решение автора ТЗ, а не результат испытаний.

## 9. Дополнение: редактирование, экспорт и массовый отбор (ревизия 2)
Из уже проверенного baseline: IglaApp хранит один импортированный список, Subscription.decode отбрасывает отдельные неверные строки, проверка ограничена 12 профилями и измеряет только HTTPS latency. Поэтому редактирование списка, обратимый экспорт и batch throughput — самостоятельные обязательные функции, а не изменение названия кнопки.

Решение: сохранять нормализованные поля и исходные расширения, отдельно пользовательские overrides; экспортировать URI TXT/Base64 и собственный версионированный JSON. Полный JSON одного ядра не является универсальным форматом подписки. Фактическая поддержка импорта/экспорта каждого протокола подтверждается round-trip fixtures. Список прошедших тесты — независимый снимок/фильтр, не разрушительное удаление.

Массовый тест: предварительная проверка доступности, затем реальное измерение download/upload через тот же кандидат, не по RTT и не через прямой интернет. Наличие measureOutboundDelay в 0.6 не доказывает наличие изолированного API throughput; адаптеры должны подтвердить такой API или реализовать отдельный контролируемый probe. Последовательные скоростные пробы уменьшают конкуренцию за канал; общая скорость и устойчивость зависят от сети, endpoint и времени. Начальные пороги (5/1 Мбит/с, 500 мс, 2 из 3) — настраиваемое проектное решение, а не статистически подтверждённый стандарт. При 4380 профилях и 20 MiB на профиль теоретический payload-бюджет около 85.55 GiB без учёта повторов и служебного трафика; поэтому предупреждение, лимит и честный статус непроверенных обязательны.

В этом дополнении новые сетевые библиотеки и реальное устройство не тестировались; требования разработаны на основании уже описанных источников и baseline, не заявляются как результаты новых экспериментов.


## 10. Ревизия 3: единый вход через буфер обмена
Новое требование владельца: добавление VPN-конфигураций и URL новых подписок только по явному нажатию «Вставить из буфера обмена»; форматы URI/TXT/Base64/JSON сохранены. Исключены прямой ввод нового конфига, входящий импорт файлов, QR и share/deep links. Уже сохранённые подписки могут автоматически обновляться; редактирование существующих профилей, экспорт файла/текста/буфера и выдача QR для клиентской раздачи сохраняются. Это решение UX, не новый результат испытаний. Android clipboard следует читать только при видимом приложении и явном действии; не запрашивать фонового доступа, не выводить секреты в журналы. Тесты на устройстве остаются обязательными.


## 11. Ревизия 4: дизайн Codex как источник истины
Требование владельца: не заменять дизайн 0.6 концептуальными макетами из переписки и не копировать визуальный стиль INCY. INCY — функциональный референс, Codex/0.6 — визуальный референс.
Проверены исходники фиксированного commit `9b178b906c6a8cdf5c372e3c803f4cbc8e5f5c17`: [MainActivity.java](https://github.com/igla-pro/igla-vpn/blob/9b178b906c6a8cdf5c372e3c803f4cbc8e5f5c17/app/src/main/java/pro/igla/vpn/MainActivity.java), [Landscape.java](https://github.com/igla-pro/igla-vpn/blob/9b178b906c6a8cdf5c372e3c803f4cbc8e5f5c17/app/src/main/java/pro/igla/vpn/Landscape.java), [ic_igla.xml](https://github.com/igla-pro/igla-vpn/blob/9b178b906c6a8cdf5c372e3c803f4cbc8e5f5c17/app/src/main/res/drawable/ic_igla.xml), [strings.xml](https://github.com/igla-pro/igla-vpn/blob/9b178b906c6a8cdf5c372e3c803f4cbc8e5f5c17/app/src/main/res/values/strings.xml).

| Элемент | Фактический дизайн 0.6 |
|---|---|
| Цвета | BG #09121F, PANEL #132135, INK #F2F6FF, MUTED #A5B6D1, MINT #6AE9C3, BLUE #A0BAFF, PEACH #FFB591 |
| Бренд | существующий векторный щит igLA, верхняя панель, «Журнал», импорт |
| Hero | Landscape: горный пейзаж, звёзды, светило; синий idle / зелёный active; радиус 22dp, высота 130/104dp |
| Список | карточки 17dp, номер 40×40dp с радиусом 12dp, название 16sp, подзаголовок 12sp, выбранная карточка #142F35 с MINT-обводкой |
| Управление | поиск, счётчик, автоподбор; фиксированная нижняя панель подключения/отключения; кнопки 14dp, основная высота 50dp |
| Типографика | Android sans-serif, sans-serif-medium для акцентов; 16dp горизонтальные поля, компактный режим при высоте <640dp, узкий при ширине <360dp |

Новых скриншотов и визуальных тестов APK не проводилось; эти значения получены из исходников, не реконструированы по памяти. Светлая тема и новые экраны не имеют готового baseline: если реализуются, наследуют композицию и компоненты Codex, не меняют стандартную тёмную тему. До изменений сделать скриншоты baseline на устройстве/эмуляторе, затем сравнить с новой сборкой. Это уточнение дизайна не отменяет никаких функциональных требований ревизии 3.


## Дополнение 2026-12-15 — геоданные и совместимость megovpn
Проверка документации Xray, sing-box и INCY, сопоставление текущего RoutingManager/Subscription, ограничения и критерии приёмки: [docs/ROADMAP-0.9.md](docs/ROADMAP-0.9.md). UseChunkFiles не реализовывать; Xray полные .dat, sing-box нативные rule-set. IPIfNonMatch требует проверки текущего catch-all. Оригинальный megovpn конфиг и runtime замеры не получены в этой ревизии.
