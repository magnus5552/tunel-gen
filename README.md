# tunnel-gen

Генератор конфигураций прокси-туннелей. Принимает YAML-конфиг (DSL) и собирает
бинари `tunnel-server` и `tunnel-client`, реализующие туннель с заданными
параметрами транспорта, рукопожатия, шифрования, паддинга и маскировки.

Используется совместно с [tunnel-testing](../tunnel-testing/), который измеряет
степень обнаружения построенного туннеля набором из восьми детекционных метрик.

---

## Содержание

1. [Быстрый старт](#быстрый-старт)
2. [Структура проекта](#структура-проекта)
3. [DSL-конфигурация](#dsl-конфигурация)
   - [Корневые поля](#корневые-поля)
   - [transport](#transport)
   - [handshake](#handshake)
   - [crypto](#crypto)
   - [padding](#padding)
   - [timing](#timing)
   - [fallback](#fallback)
4. [Примеры конфигураций](#примеры-конфигураций)
5. [Генерация ключей (keygen)](#генерация-ключей-keygen)
6. [Запуск туннеля вручную](#запуск-туннеля-вручную)
7. [Тестирование обнаружения](#тестирование-обнаружения)

---

## Быстрый старт

```bash
# 1. Сборка всех бинаров
go build ./...

# 2. Генерация ключей (для Noise-рукопожатий с аутентификацией)
go run ./keygen -out keys/

# 3. Запуск сервера
./tunnel-server -config examples/noise-ik-over-tls.yaml

# 4. Запуск клиента (в другом терминале)
./tunnel-client -config examples/noise-ik-over-tls.yaml

# 5. Проверка через SOCKS5 (порт по умолчанию 1080)
curl --socks5 127.0.0.1:1080 https://example.com
```

---

## Структура проекта

```
tunnel-gen/
│
├── cmd/
│   ├── server/main.go       # точка входа tunnel-server
│   └── client/main.go       # точка входа tunnel-client
│
├── dsl/
│   ├── schema.go            # Go-структуры конфигурации (Config, TransportConf, ...)
│   └── parser.go            # Load() — чтение YAML, применение дефолтов, валидация
│
├── runtime/
│   ├── transport/           # TLS и raw TCP/UDP транспорт
│   ├── handshake/           # Noise, TLS-token, custom step-by-step
│   ├── crypto/              # AEAD-шифрование (ChaCha20, AES-GCM)
│   ├── padding/             # паддинг фреймов (fixed / random / mimicry)
│   ├── timing/              # батчевая отправка и задержки
│   ├── fallback/            # обратный прокси / статика для активного зондирования
│   └── tunnel/              # фреймирование, server/client оркестрация
│
├── keygen/main.go           # утилита генерации Noise-ключей
│
└── examples/                # готовые YAML-конфиги
    ├── baseline-plain-tls.yaml
    ├── noise-ik-over-tls.yaml
    ├── noise-xx-raw.yaml
    ├── tls-token.yaml
    ├── custom-handshake.yaml
    ├── detectable-raw-noise.yaml
    └── detectable-no-sni-tls.yaml
```

---

## DSL-конфигурация

Конфиг — это YAML-файл. Все секции, кроме `transport`, опциональны:
если секцию не указать, применяются значения по умолчанию.

### Корневые поля

```yaml
protocol: "my-tunnel-v1"   # строковый идентификатор протокола (произвольный)
version:  1                 # версия конфига (целое число, для управления совместимостью)
```

| Поле | Тип | Обязательно | Описание |
|---|---|---|---|
| `protocol` | string | нет | Произвольный идентификатор (логирование, отладка) |
| `version` | int | нет | Версия схемы конфига (сейчас `1`) |

---

### transport

Определяет сетевой транспорт между клиентом и сервером.

```yaml
transport:
  type: tls          # tls | raw-tcp | raw-udp
  host: "127.0.0.1"  # сервер слушает / клиент подключается
  port: 443
  tls:               # только при type: tls
    version:     "1.3"
    fingerprint: "chrome-120"
    alpn:        ["h2", "http/1.1"]
    sni:         "www.example.com"
    cert_file:   "server.crt"
    key_file:    "server.key"
    insecure:    false
```

#### `transport.type`

| Значение | Описание |
|---|---|
| `tls` | **(по умолчанию)** TLS-соединение с поддержкой уTLS-фингерпринтинга |
| `raw-tcp` | Сырое TCP-соединение (без TLS) |
| `raw-udp` | Сырое UDP-соединение (без TLS) |

#### `transport.host`

IP-адрес или hostname. Сервер слушает на этом адресе; клиент подключается к нему.  
**По умолчанию:** `"127.0.0.1"`

#### `transport.port`

TCP/UDP-порт.  
**По умолчанию:** отсутствует (обязательное поле при `type: tls` или `type: raw-tcp`).

---

#### `transport.tls` — параметры TLS (только при `type: tls`)

| Поле | Тип | По умолчанию | Описание |
|---|---|---|---|
| `version` | string | `"1.3"` | Минимальная версия TLS: `"1.2"` или `"1.3"` |
| `fingerprint` | string | `"go"` | uTLS-фингерпринт ClientHello (см. ниже) |
| `alpn` | []string | `[]` | ALPN-протоколы (`["h2", "http/1.1"]`, `["h2"]`, и т. д.) |
| `sni` | string | `""` | SNI в ClientHello. Пустая строка — SNI не отправляется (детектируется!) |
| `cert_file` | string | `""` | Путь к TLS-сертификату (только на сервере) |
| `key_file` | string | `""` | Путь к приватному ключу (только на сервере) |
| `insecure` | bool | `false` | Пропустить проверку сертификата на клиенте (только для тестов) |

##### Значения `fingerprint`

| Значение | Описание |
|---|---|
| `chrome-120` | TLS ClientHello, неотличимый от Chrome 120 |
| `firefox-120` | TLS ClientHello, неотличимый от Firefox 120 |
| `safari-17` | TLS ClientHello, неотличимый от Safari 17 |
| `go` | **(по умолчанию)** стандартный Go TLS-стек (не является браузерным — детектируется M3) |
| `random` | Случайный набор параметров при каждом запуске |

> Для прохождения M3 (Zeek/JA3) используйте `chrome-120`, `firefox-120` или `safari-17`.
> Значение `go` оставляет фингерпринт, которого нет в базах браузерных JA3-хэшей.

---

### handshake

Прикладной протокол рукопожатия поверх транспорта. Используется для взаимной
аутентификации сторон до начала туннелирования данных.

```yaml
handshake:
  type: noise   # noise | tls-token | custom | none
  noise:        # конфигурация Noise Protocol (при type: noise)
    ...
  tls_token:    # конфигурация TLS-token (при type: tls-token)
    ...
  steps:        # список шагов (при type: custom)
    - ...
```

#### `handshake.type`

| Значение | Описание |
|---|---|
| `noise` | **(по умолчанию)** Noise Protocol Framework (формальные гарантии безопасности) |
| `tls-token` | HKDF-производный токен поверх TLS (стиль Cloak/Reality) |
| `custom` | Пошаговый пользовательский протокол (шаблонный движок) |
| `none` | Без прикладного рукопожатия — только транспортный TLS + данные |

---

#### `handshake.noise` — Noise Protocol Framework

```yaml
handshake:
  type: noise
  noise:
    pattern:      "IKpsk2"
    cipher_suite: "25519:ChaChaPoly:BLAKE2s"
    prologue:     ""
    psk:          "aabbcc..."    # 32 байта hex
    local_key:    "aabbcc..."    # 32 байта hex или "generate"
    remote_key:   "aabbcc..."    # 32 байта hex (публичный ключ)
```

| Поле | Тип | По умолчанию | Описание |
|---|---|---|---|
| `pattern` | string | `"IKpsk2"` | Noise Pattern (см. ниже) |
| `cipher_suite` | string | `"25519:ChaChaPoly:BLAKE2s"` | Набор криптопримитивов (см. ниже) |
| `prologue` | string | `""` | Hex-строка; добавляется к хэшу рукопожатия до первого сообщения |
| `psk` | string | `""` | Pre-shared key, 32 байта hex. Только для `*psk*`-паттернов |
| `local_key` | string | `""` | Локальный статический ключ (32 байта hex) или `"generate"` — создать эфемерный |
| `remote_key` | string | `""` | Статический публичный ключ удалённой стороны (32 байта hex) |

##### Значения `pattern`

| Паттерн | Аутентификация | Когда использовать |
|---|---|---|
| `XX` | Взаимная (ключи передаются в процессе) | Обе стороны неизвестны заранее |
| `XXpsk3` | Взаимная + PSK | Взаимная аутентификация с дополнительным секретом |
| `IK` | Инициатор знает статик сервера | Клиент заранее знает публичный ключ сервера |
| `IKpsk2` | **(по умолчанию)** IK + PSK | Как WireGuard: клиент знает ключ + есть PSK |
| `NK` | Инициатор анонимен, сервер аутентифицирован | Клиент не раскрывает идентификатор |
| `NN` | Без аутентификации | Только шифрование, без аутентификации (не использовать в production!) |
| `NNpsk0` | Без статик-ключей, PSK в начале | |
| `NNpsk2` | Без статик-ключей, PSK в конце | |

##### Значения `cipher_suite`

Формат: `DH:AEAD:HASH`

| Компонент | Допустимые значения |
|---|---|
| DH | `25519` (Curve25519) |
| AEAD | `ChaChaPoly` (ChaCha20-Poly1305), `AESGCM` (AES-256-GCM) |
| HASH | `BLAKE2s`, `BLAKE2b`, `SHA256`, `SHA512` |

Примеры:
```
25519:ChaChaPoly:BLAKE2s   ← (по умолчанию) рекомендуется
25519:AESGCM:SHA256
25519:ChaChaPoly:SHA512
```

---

#### `handshake.tls_token` — TLS-token (стиль Cloak/XTLS-Reality)

Сразу после TLS-рукопожатия клиент посылает временно́й токен, производный
от PSK через HKDF. Сервер принимает токены с разницей по времени ≤ 30 секунд.
Неаутентифицированные соединения перенаправляются на `fallback.target`.

```yaml
handshake:
  type: tls-token
  tls_token:
    field:  "session_ticket"
    kdf:    "hkdf-sha256"
    psk:    "aabbcc..."    # 32 байта hex
    length: 48
```

| Поле | Тип | По умолчанию | Описание |
|---|---|---|---|
| `field` | string | `"session_ticket"` | Концептуальное поле; токен передаётся как первые байты app-data |
| `kdf` | string | `"hkdf-sha256"` | KDF для производства токена: `"hkdf-sha256"` |
| `psk` | string | — | Pre-shared key (32 байта hex). **Обязательно.** |
| `length` | int | `48` | Длина токена в байтах |

---

#### `handshake.steps` — пользовательский протокол (`type: custom`)

Список шагов, выполняемых последовательно на каждой стороне. Сторона определяется
по типу шага: `send` выполняет клиент (или сервер — зависит от роли в паре).

```yaml
handshake:
  type: custom
  steps:
    - type: send
      payload: "deadc0de{{time:8}}{{rand:4}}"

    - type: recv
      length: 12
      validate: "cafebabe"

    - type: send
      payload: "{{hmac:session_key}}"

    - type: recv
      length: 4
      validate: "00000000"

    - type: derive
      derive_as: "session_key"

    - type: sleep
      delay_ms: 10
```

##### Типы шагов (`type`)

| Тип | Описание |
|---|---|
| `send` | Отправить байты (шаблонный `payload`) |
| `recv` | Принять ровно `length` байт, опционально проверить префикс `validate` |
| `derive` | Вычислить сессионный ключ из хэша всего transcript рукопожатия + PSK; сохранить под именем `derive_as` |
| `sleep` | Пауза на `delay_ms` миллисекунд |

##### Поля шага

| Поле | Применяется в | Тип | Описание |
|---|---|---|---|
| `payload` | `send` | string | Hex-строка с шаблонами (см. ниже) |
| `length` | `recv` | int | Число байт для приёма |
| `validate` | `recv` | string | Hex-префикс, которому должны соответствовать первые байты |
| `derive_as` | `derive` | string | Имя переменной, в которую сохраняется производный ключ |
| `delay_ms` | `sleep` | int | Длительность паузы в миллисекундах |

##### Шаблоны `payload`

| Шаблон | Описание |
|---|---|
| `{{rand:N}}` | N случайных байт (hex) |
| `{{time:8}}` | Текущий Unix timestamp (big-endian, 8 байт) |
| `{{hmac:KEY}}` | HMAC-SHA256(KEY, последние принятые байты); KEY — имя производного ключа |

Литеральные hex-символы за пределами шаблонов вставляются буквально.  
Пример: `"deadc0de{{time:8}}{{rand:4}}"` → 4 + 8 + 4 = 16 байт.

---

### crypto

Параметры симметричного шифрования туннельных фреймов. Сессионные ключи
производятся после завершения рукопожатия.

```yaml
crypto:
  aead: "chacha20-poly1305"
  kdf:  "hkdf-sha256"
```

| Поле | Тип | По умолчанию | Допустимые значения |
|---|---|---|---|
| `aead` | string | `"chacha20-poly1305"` | `"chacha20-poly1305"`, `"aes-256-gcm"` |
| `kdf` | string | `"hkdf-sha256"` | `"hkdf-sha256"`, `"hkdf-sha512"` |

| Значение `aead` | Описание |
|---|---|
| `chacha20-poly1305` | ChaCha20-Poly1305 (IETF, 96-бит nonce). Быстрее на ARM без AES-NI |
| `aes-256-gcm` | AES-256-GCM. Быстрее на x86 с AES-NI |

---

### padding

Паддинг туннельных фреймов для маскировки распределения длин пакетов.

```yaml
padding:
  mode:        "mimicry"
  fixed_size:  1400        # при mode: fixed
  random_min:  200         # при mode: random
  random_max:  1400        # при mode: random
  profile:     "chrome-browsing"  # при mode: mimicry
```

#### `padding.mode`

| Значение | Описание |
|---|---|
| `none` | **(по умолчанию)** Без паддинга — нативные размеры фреймов |
| `fixed` | Все фреймы дополняются до `fixed_size` байт |
| `random` | Каждый фрейм дополняется до случайного размера в `[random_min, random_max]` |
| `mimicry` | Размер выбирается по распределению, имитирующему реальный трафик (`profile`) |

#### Поля паддинга

| Поле | Применяется при | Тип | По умолчанию | Описание |
|---|---|---|---|---|
| `fixed_size` | `mode: fixed` | int | `1400` | Целевой размер фрейма в байтах |
| `random_min` | `mode: random` | int | `64` | Минимальный размер фрейма |
| `random_max` | `mode: random` | int | `1400` | Максимальный размер фрейма |
| `profile` | `mode: mimicry` | string | `"chrome-browsing"` | Профиль распределения (см. ниже) |

#### Значения `profile` (только при `mode: mimicry`)

| Профиль | Описание |
|---|---|
| `chrome-browsing` | Распределение длин пакетов, характерное для веб-сёрфинга в Chrome |
| `video-streaming` | Крупные равномерные фреймы, характерные для потокового видео |
| `ssh-interactive` | Мелкие фреймы с паузами, характерные для SSH-сессий |

> Режим `fixed` с `fixed_size: 1400` является **сильным детектором VPN** (M4/M6 FAIL).
> Для прохождения тестов рекомендуется `mode: mimicry` или `mode: random` с широким диапазоном.

---

### timing

Формирование временны́х паттернов отправки пакетов.

```yaml
timing:
  mode:             "none"
  batch_interval_ms: 50
  delay_min_ms:      1
  delay_max_ms:      5
```

#### `timing.mode`

| Значение | Описание |
|---|---|
| `none` | **(по умолчанию)** Без задержек — немедленная отправка |
| `batch` | Пакеты накапливаются и отправляются пачками каждые `batch_interval_ms` мс |
| `delay` | Перед каждой отправкой случайная задержка `[delay_min_ms, delay_max_ms]` |

#### Поля timing

| Поле | Применяется при | Тип | По умолчанию | Описание |
|---|---|---|---|---|
| `batch_interval_ms` | `mode: batch` | int | `50` | Интервал сброса буфера пачек (мс) |
| `delay_min_ms` | `mode: delay` | int | `0` | Минимальная задержка перед отправкой (мс) |
| `delay_max_ms` | `mode: delay` | int | `10` | Максимальная задержка перед отправкой (мс) |

> **Внимание:** искусственные задержки и пакетная отправка создают характерные
> пики в IAT-распределении (M7), что может *повысить* детектируемость, а не снизить её.
> По умолчанию рекомендуется оставлять `mode: none`.

---

### fallback

Поведение сервера при получении неаутентифицированных подключений (от сканеров,
цензоров, активных зондировщиков).

```yaml
fallback:
  enabled: true
  mode:    "reverse-proxy"
  target:  "https://www.google.com"
```

| Поле | Тип | По умолчанию | Описание |
|---|---|---|---|
| `enabled` | bool | `false` | Включить fallback-обработчик |
| `mode` | string | — | Режим fallback (см. ниже) |
| `target` | string | — | URL цели для `reverse-proxy` или путь к директории для `static` |

#### `fallback.mode`

| Значение | Описание |
|---|---|
| `reverse-proxy` | Неаутентифицированные запросы проксируются на `target` (HTTPS URL). Зондировщик видит легитимный HTTPS-ответ реального сайта |
| `static` | Возвращается статический файл или директория из `target` |

> `fallback.enabled: false` означает, что активное зондирование (M8) получит RST или тайм-аут —
> немедленный FAIL M8. Всегда включайте fallback в конфигах, нацеленных на прохождение M8.

---

## Примеры конфигураций

### `baseline-plain-tls.yaml` — эталонная конфигурация

Ближайший аналог обычного HTTPS-соединения. Цель: пройти **все** детекционные метрики.

- Firefox-120 TLS-фингерпринт
- SNI = `www.google.com`, ALPN `["h2", "http/1.1"]`
- Без прикладного рукопожатия (`handshake: none`)
- Паддинг `mimicry/chrome-browsing`
- Fallback на `https://www.google.com`

```yaml
transport:
  type: tls
  port: 9443
  tls:
    fingerprint: "firefox-120"
    sni: "www.google.com"
    alpn: ["h2", "http/1.1"]

handshake:
  type: none

padding:
  mode: "mimicry"
  profile: "chrome-browsing"

fallback:
  enabled: true
  mode: "reverse-proxy"
  target: "https://www.google.com"
```

Ожидаемый результат: **PASS** по всем M1–M8.

---

### `noise-ik-over-tls.yaml` — Noise IKpsk2 поверх TLS (рекомендуемый)

Оптимальная конфигурация: TLS-слой скрывает Noise-рукопожатие от DPI,
Chrome-120 фингерпринт делает ClientHello неотличимым от браузера.

- Chrome-120 TLS, SNI = `www.microsoft.com`
- Noise IKpsk2: клиент аутентифицирован, PSK — второй фактор
- Fallback на `https://www.microsoft.com`

```yaml
transport:
  type: tls
  port: 8443
  tls:
    fingerprint: "chrome-120"
    sni: "www.microsoft.com"

handshake:
  type: noise
  noise:
    pattern: "IKpsk2"
    psk: "<32 байта hex>"
    local_key:  "<hex серверного ключа>"
    remote_key: "<hex публичного ключа клиента>"
```

Ожидаемый результат: **PASS** по всем M1–M8.

---

### `tls-token.yaml` — TLS-token (Cloak/Reality-стиль)

Временно́й HKDF-токен поверх TLS 1.3. Активный зондировщик без PSK видит
настоящий `https://www.cloudflare.com`.

```yaml
transport:
  type: tls
  port: 443
  tls:
    fingerprint: "firefox-120"
    sni: "www.cloudflare.com"

handshake:
  type: tls-token
  tls_token:
    psk: "<32 байта hex>"
    length: 48

fallback:
  enabled: true
  mode: "reverse-proxy"
  target: "https://www.cloudflare.com"
```

Ожидаемый результат: **PASS** по всем M1–M8.

---

### `noise-xx-raw.yaml` — Noise XXpsk3 по сырому TCP (без TLS)

Взаимная аутентификация без TLS-слоя. Сырой Noise-трафик выглядит как случайные
байты — хорошо скрыт статистически, но легко обнаруживается как «не TLS».

```yaml
transport:
  type: raw-tcp
  port: 9000

handshake:
  type: noise
  noise:
    pattern: "XXpsk3"
    local_key: "generate"
    psk: "<32 байта hex>"

padding:
  mode: "fixed"
  fixed_size: 1400
```

Ожидаемый результат: M3 FAIL (нет TLS, высокая энтропия), M4/M6 FAIL (фиксированный паддинг).

---

### `custom-handshake.yaml` — пользовательский протокол рукопожатия

Демонстрация максимальной гибкости DSL: все байты рукопожатия определяются явно.

```yaml
transport:
  type: raw-tcp
  port: 9100

handshake:
  type: custom
  steps:
    - type: send
      payload: "deadc0de{{time:8}}{{rand:4}}"   # 4+8+4 байт

    - type: recv
      length: 12
      validate: "cafebabe"

    - type: send
      payload: "{{rand:16}}"

    - type: recv
      length: 4
      validate: "00000000"

    - type: derive
      derive_as: "session_key"

timing:
  mode: "delay"
  delay_min_ms: 1
  delay_max_ms: 5
```

---

### `detectable-raw-noise.yaml` — намеренно обнаруживаемая конфигурация

Используется как отрицательный контрольный пример в тестах.

- Нет TLS → виден сырой Noise
- Фиксированный паддинг 1400 байт → M4/M6 FAIL
- Паттерн NN — нет аутентификации → M8 FAIL (нет fallback)

---

### `detectable-no-sni-tls.yaml` — TLS без SNI

- TLS с Go-фингерпринтом (не браузерный) → M3 FAIL
- Пустой SNI → M2 FAIL (правило Suricata 9000002)
- Нет fallback → M8 FAIL

---

## Генерация ключей (keygen)

Для Noise-паттернов, требующих статические ключи (IK, XX и производные):

```bash
# Сгенерировать ключевую пару (выводит в stdout)
go run ./keygen

# Пример вывода:
# private: a1b2c3d4...  (32 байта hex)
# public:  e5f6a7b8...  (32 байта hex)
```

Сервер использует `local_key` (приватный ключ). Публичный ключ сервера
прописывается клиенту в `remote_key`. При паттерне `XX` удалённый ключ
передаётся в процессе рукопожатия, `remote_key` можно не указывать.

---

## Запуск туннеля вручную

```bash
# Сборка
go build -o tunnel-server ./cmd/server
go build -o tunnel-client ./cmd/client

# Сервер
./tunnel-server -config examples/noise-ik-over-tls.yaml

# Клиент (открывает SOCKS5 на 127.0.0.1:1080)
./tunnel-client -config examples/noise-ik-over-tls.yaml

# Флаги
./tunnel-server -h
  -config  path to DSL config (.yaml)
  -addr    override transport.host:transport.port

./tunnel-client -h
  -config  path to DSL config (.yaml)
  -socks5  SOCKS5 listen address (default: 127.0.0.1:1080)
```

---

## Тестирование обнаружения

```bash
cd ../tunnel-testing

python run_test.py \
  --config  ../tunnel-gen/examples/noise-ik-over-tls.yaml \
  --root    ../tunnel-gen \
  --scenario web \
  --duration 30 \
  --output  ./results/noise-ik

# Сравнить несколько конфигов
python compare.py \
  results/baseline/ \
  results/noise-ik/ \
  results/tls-token/
```

Подробнее — в [tunnel-testing/README.md](../tunnel-testing/README.md).
