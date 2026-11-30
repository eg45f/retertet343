# KleverVPN (Android)

Ваша страница `index.html` (лежит в `app/src/main/assets/`) работает внутри WebView.
Нативная часть реализует мост `window.Android`, который страница уже вызывает:

| Страница вызывает      | Что происходит                                              |
|------------------------|-------------------------------------------------------------|
| `Android.connect(key)` | запрос VPN-разрешения, ключ -> конфиг Xray, запуск туннеля  |
| `Android.disconnect()` | остановка туннеля                                           |
| `Android.httpGet(url)` | загрузка подписки без CORS (+ `lastTitle()` — имя подписки) |
| `Android.openUrl(url)` | открытие Telegram и других ссылок                           |
| `window.onVpnState`    | приложение сообщает странице об ошибке или отключении       |

Поддерживаемые ключи: `vless://` (tcp, ws, grpc, httpupgrade, xhttp; tls, reality),
`vmess://`, `trojan://`, `ss://`. Ключи `hysteria`, `hy2`, `tuic` ядро Xray не открывает.

## Сборка без Android Studio (GitHub Actions)
1. Создайте пустой репозиторий на GitHub и загрузите в него всё содержимое этой папки.
2. Вкладка **Actions** -> **Build APK** -> **Run workflow**.
3. Через пару минут скачайте артефакт **KleverVPN-apk**, распакуйте и установите `app-debug.apk`.

## Сборка в Android Studio
1. Скачайте `libv2ray.aar` из релизов https://github.com/2dust/AndroidLibXrayLite/releases
   и положите в `app/libs/`.
2. Откройте папку проекта в Android Studio -> Run.
