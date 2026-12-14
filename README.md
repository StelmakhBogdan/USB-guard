# USBGuard

Блокування USB-флешок і зовнішніх дисків (SSD/HDD) на **Windows 10/11** за білим списком серійних номерів. Готовий результат — один portable `USBGuard.exe`, якому не потрібні сторонні програми.

- Список підключених носіїв: модель, серійний номер, VID:PID, літери дисків, розмір, стан. Кнопка «Додати» в рядку.
- Білий список: імпорт/експорт TXT, додавання вручну, видалення.
- Блокування через штатні політики Windows *Device Installation Restrictions*. Блокується лише клас USB Mass Storage, тож клавіатури й миші працюють.
- Налаштування пишуться в **локальну групову політику** (`Registry.pol`, видно в `gpedit.msc`) і в реєстр, тож Windows сама блокує носії навіть без запущеної програми.
- Фоновий агент — задача Планувальника `\USBGuard\USBGuard` (SYSTEM, при старті і кожні 5 хв). Він вмикає носії з білого списку, навіть якщо ПК бачить їх уперше, а видалену політику відновлює за 2 с.
- Події пишуться у **Windows Event Log** (журнал Application, джерело `USBGuard`).
- Меню ⚙: зміна пароля, **повне видалення всіх налаштувань** (з підтвердженням) і вихід.
- Відкриття програми захищене паролем (типовий `Sziadmin`, хеш PBKDF2), після 5 невдалих спроб вхід блокується на хвилину.
- Сповіщення Windows для користувача, текст можна змінювати в інтерфейсі.
- Інтерфейс українською та англійською (випадний список із прапорцями праворуч угорі).

Інструкція для кінцевого користувача: [`docs/USER_GUIDE_uk.txt`](docs/USER_GUIDE_uk.txt).

---

## Швидкий старт для розробника

### Потрібно
| Інструмент | Для чого |
|---|---|
| **Go 1.24+** ([go.dev/dl](https://go.dev/dl/)) | компіляція (обов'язково) |
| **Node.js 18+** | npm-скрипти з `package.json` (зручно, але не обов'язково) |
| LLVM (`llvm-windres`) або MinGW (`windres`) | лише якщо змінюєте іконку чи маніфест |
| Python 3 + Pillow | лише для `tools/make_icon.py` |

Сторонніх Go-модулів і npm-залежностей немає, тож `npm install` не потрібен.

### PyCharm / WebStorm / GoLand
1. **File → Open…** і виберіть папку репозиторію.
2. Відкрийте `package.json`: біля кожного скрипта з'явиться ▶. Усі скрипти також є у вікні **npm** (View → Tool Windows → npm).
3. Для підсвітки та автодоповнення Go у PyCharm встановіть плагін **Go** (Settings → Plugins) і вкажіть GOROOT. У GoLand усе працює одразу.

### npm-скрипти
| Команда | Що робить |
|---|---|
| `npm run dev` | Запускає інтерфейс з **імітацією пристроїв** на будь-якій ОС: http://127.0.0.1:8765/?t=dev. `assets/ui.html` читається з диска при кожному оновленні сторінки, тож HTML/CSS/JS можна правити без перезапуску. Права адміністратора не потрібні, систему не змінює. Пароль: `Sziadmin`. |
| `npm start` | `go run .` — справжній запуск (лише Windows, запитає UAC). **Змінює політики системи!** |
| `npm test` | Модульні тести (`go test ./...`) |
| `npm run vet` | `go vet` для всіх варіантів збірки (Linux/Windows × real/mock) |
| `npm run fmt` | `gofmt -w .` |
| `npm run build` | `dist/USBGuard.exe` (Windows x64, версія береться з `package.json`) |
| `npm run package` | exe + `dist/USBGuard-<версія>-portable.zip` для поширення |
| `npm run build:res` | Перегенерувати `rsrc_windows_amd64.syso` (іконка, маніфест, версія файлу) |
| `npm run clean` | Видалити `dist/` |

Без Node те саме можна зробити напряму:
```bash
go run -tags mock . --dev 8765 dev                     # розробка
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 \
  go build -trimpath -ldflags "-H windowsgui -s -w -X main.AppVersion=3.0.0" -o dist/USBGuard.exe .
```
У PowerShell: `$env:GOOS="windows"; $env:GOARCH="amd64"; go build ...`

### Випуск нової версії
1. Змініть `"version"` у `package.json`.
2. `npm run build:res`, щоб номер версії потрапив у властивості exe (потрібен windres; без нього крок можна пропустити).
3. `npm run package`, потім додайте `dist/USBGuard-<версія>-portable.zip` у GitHub Release.

---

## Структура

```
├── main.go               точка входу: запуск, UAC, режими --agent/--serve/--block/--unblock/--notify/--dev
├── common.go             спільна логіка: модель пристрою, білий список, enforce(), агент, журнал, сповіщення
├── web.go                локальний HTTP-сервер інтерфейсу (127.0.0.1 + токен + сесія після пароля) і API
├── gpo.go                локальна групова політика: формат Registry.pol (PReg) і gpt.ini
├── auth.go               пароль програми: PBKDF2, захист від підбору
├── eventlog_windows.go   Windows Event Log, налаштування в реєстрі, файл з хешем пароля
├── platform_windows.go   WinAPI: SetupAPI, CfgMgr32, реєстр/політики, UAC, планувальник, відкриття вікна Edge
├── notify_windows.go     toast-сповіщення в сеансі користувача (WTSQueryUserToken + CreateProcessAsUser)
├── platform_mock.go      імітація Windows для розробки (тег збірки `mock` або не-Windows ОС)
├── *_test.go            тести (логіка, Registry.pol/gpt.ini, пароль, події)
├── assets/
│   ├── ui.html           увесь інтерфейс (HTML/CSS/JS, словники uk/en); __ICON__ підставляється сервером
│   ├── icon64.png        іконка для вікна інтерфейсу
│   └── toast.png         іконка для сповіщень
├── winres/               app.ico, app.manifest, app.rc → rsrc_windows_amd64.syso
├── rsrc_windows_amd64.syso  скомпільовані ресурси (лежать у git, щоб збирати без windres)
├── scripts/build.mjs     збірка/пакування без npm-залежностей
├── tools/make_icon.py    генератор іконки
├── examples/whitelist_example.txt
└── docs/USER_GUIDE_uk.txt
```

### Як це працює
- **Запуск.** Exe без прав адміністратора стартує копію себе через UAC з параметрами `--serve <порт> <токен>`. Інтерфейс відкривається окремим вікном Edge (`--app=`) від імені звичайного користувача. Сервер слухає лише `127.0.0.1`, перевіряє заголовок `Host` і секретний токен, а через 45 с після закриття вікна завершується.
- **Блокування.** Значення пишуться в `HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions`:
  - `DenyDeviceIDs = USB\Class_08`;
  - `AllowInstanceIDs` — Instance ID дозволених носіїв;
  - `AllowDenyLayered = 1`.

  Уже підключені недозволені носії видаляються (`DiUninstallDevice`) і після повторного сканування не встановлюються.
- **Групова політика.** Блокування пишеться в локальну GPO (`C:\Windows\System32\GroupPolicy\Machine\Registry.pol` + версія в `gpt.ini`), тому видно в `gpedit.msc`. Сторонні політики у файлі зберігаються, наші записи використовують `**delvals.`, як це робить gpedit.
- **Агент.** Exe копіюється в `C:\Program Files\USBGuard\USBGuard.exe`, реєструється задача `\USBGuard\USBGuard` (SYSTEM; тригери «при старті» і «кожні 5 хв», `IgnoreNew`). Кожні 2 с агент порівнює «відбиток» стану: носії, білий список, наявність політики в реєстрі та GPO. За будь-якої зміни він викликає `enforce()`. Якщо політику видалено, вона відновлюється, а в Event Log пишеться подія 200.
- **Пароль.** Хеш PBKDF2-HMAC-SHA256 (210 000 ітерацій) лежить у `C:\ProgramData\USBGuard\auth.dat` з ACL лише для SYSTEM/Адміністраторів. Без файла діє типовий `Sziadmin`. API, крім `/api/hello`, `/api/login` і `/api/lang`, вимагає заголовок `X-Session`. `--unblock` з командного рядка вимагає `--password`.
- **Event Log.** ID подій описані в `docs/USER_GUIDE_uk.txt` і константах `Ev*` у `common.go`.
- **Дані.**
  - `C:\ProgramData\USBGuard\whitelist.txt` і `usbguard.log`: користувачі можуть лише читати.
  - Налаштування в `HKLM\SOFTWARE\UsbGuard`: `Enabled`, `PolicyApplied`, `Lang`, `NotifyEnabled`, `NotifyTitle`, `NotifyText`.

### Розробка інтерфейсу
- Увесь UI — у файлі `assets/ui.html`, без фреймворків.
- Тексти лежать у словнику `I18N` (`uk`, `en`). Новий рядок додавайте в обидві мови й підключайте через `data-i18n="ключ"` або `t("ключ")`.
- Сервер повертає помилки кодами `E_*`, а інтерфейс перекладає їх через той самий словник.
- Журнал на диску ведеться українською. Для англійської рядки перекладаються в UI масивом `LOG_EN`, тож новий `logf(...)` варто додати і туди.

### Обмеження
- Windows 10 2004+ / Windows 11, x64.
- Доменна GPO з тими самими політиками перекриває налаштування програми.
- Телефони (MTP) і NVMe-диски через Thunderbolt/USB4 (PCIe) не блокуються.
