# igLA VPN 0.5

Android 8–15 (minSdk 26, targetSdk 35), `pro.igla.vpn`, versionCode 5.

## Подключение

1. Вставьте HTTPS-ссылку на подписку, строку Base64 или ссылку на сервер. Нажмите «Импортировать».
2. Выберите сервер. Успешный импорт заменяет предыдущий список. Список и выбор сохраняются в закрытых настройках приложения, без отдельного шифрования. URL подписки не сохраняется. Резервное копирование и перенос настроек отключены.
3. Нажмите «Подключить» и подтвердите системный запрос VPN. Разрешение уведомлений необязательно. Чтобы сменить сервер, отключитесь в приложении или из уведомления.
4. «VPN включён» означает, что TUN и ядро запущены. «Подключено» с задержкой означает успешную проверку HTTPS через Xray (`connectivitycheck.gstatic.com/generate_204`). При неудачной проверке VPN остаётся включённым. Последние 50 ошибок хранятся в памяти до закрытия процесса, журнал можно очистить.

Поддерживаются VLESS, VMess (JSON в Base64), Trojan, Shadowsocks, SOCKS5, Hysteria2 и WireGuard в формате ссылок. Для VLESS доступны в том числе TLS, REALITY и Vision. Реализованы TCP/RAW, WS, gRPC, HTTPUpgrade, базовый XHTTP и Hysteria. Плагины Shadowsocks, обфускация Hysteria, смена портов, расширенный XHTTP и произвольные конфигурации JSON не поддерживаются. Проверка TLS не отключается через allowInsecure.

## Сборка и проверка

Нужны JDK 17, Android SDK Platform 35 и Build Tools 34.0.0. Задайте ANDROID_HOME или sdk.dir в local.properties. При первой сборке требуется доступ к Google Maven, Maven Central и релизам GitHub.

```sh
./gradlew clean testDebugUnitTest lintDebug assembleDebug
```

Путь APK — `app/build/outputs/apk/debug/app-debug.apk`. Локально используется ANDROID_KEYSTORE_PATH или стандартный ~/.android/debug.keystore. Для обновления установленной версии используйте артефакт `igla-vpn-debug` из GitHub Actions. Workflow восстанавливает постоянный ключ из секрета ANDROID_KEYSTORE_BASE64 и проверяет SHA-256 сертификата.

Для дополнительной проверки девяти тестовых конфигураций передайте путь к исполняемому файлу Xray 26.11.9.

```sh
XRAY_BIN=/path/to/xray ./gradlew testDebugUnitTest --rerun-tasks
```

## Реализация

- [AndroidLibXrayLite v26.12.11](https://github.com/2dust/AndroidLibXrayLite/tree/2588aa7d8eb8879a05ba98f263d13faf4facdaf1) (LGPL-3.0) подключён как AAR. Gradle сверяет SHA-256 при загрузке и повторном использовании.
- [Xray-core 26.11.9](https://github.com/XTLS/Xray-core/blob/676eaf66f8f0/proxy/tun/tun_android.go) (MPL-2.0) дублирует дескриптор TUN. Сервис вызывает startLoop(config, fd), при отключении вызывает stopLoop() и закрывает исходный ParcelFileDescriptor.
- Схема инициализации и исключение UID приложения из VPN сверены с [v2rayNG](https://github.com/2dust/v2rayNG/tree/ea08ab06671a72de70b3c915d512e7ff06de1f44/V2rayNG/app/src/main/java/com/v2ray/ang). Оба маршрута по умолчанию (IPv4 и IPv6) и запросы к DNS 1.1.1.1 и 1.0.0.1 идут через TUN. Сокеты самого приложения исключены для предотвращения петли.
- На Android 14–15 сервис использует foregroundServiceType specialUse. Запуск происходит из открытого приложения после согласия пользователя. Always-on VPN отключён.
