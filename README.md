# NEXO Server

Готовый учебный backend для мобильного приложения NEXO.

## Развёртывание на Linterna

1. Загрузи **содержимое архива** непосредственно в корень файлов сервера. `server.js`, `package.json` и `.env` должны находиться рядом.
2. В поле **JS file** укажи `server.js`.
3. Дай хостингу установить зависимости из `package.json` (если установка запускается автоматически, отдельно ничего делать не нужно).
4. Открой `.env` и параметры MariaDB уже внесены в `.env`; вручную менять их не требуется.
5. Запусти сервер. При первом запуске он сам создаст таблицы `users`, `conversations`, `conversation_members`, `messages`.

## Проверка

- `GET /health` — процесс отвечает.
- `GET /ready` — MariaDB подключена и доступна.
- При успешном запуске в логе будет `Database connected; tables checked/created.`

## API

Все защищённые запросы используют заголовок `Authorization: Bearer <token>`.

- `POST /api/auth/register` JSON: `{"username":"alex","displayName":"Alex","password":"secret123"}`
- `POST /api/auth/login` JSON: `{"username":"alex","password":"secret123"}`
- `GET /api/users/me`
- `GET /api/users?q=alex`
- `POST /api/conversations` JSON: `{"userId":2}`
- `GET /api/conversations`
- `GET /api/conversations/:id/messages`
- `POST /api/conversations/:id/messages` JSON: `{"body":"Привет!"}`

### Авторизация нового приложения Bingo

Сервер поддерживает новые окна регистрации, входа и восстановления пароля:

- `POST /api/auth/register/start` — JSON: `{"nickname":"alex","contact":"alex@example.com"}`
- `POST /api/auth/register/verify` — JSON: `{"nickname":"alex","contact":"alex@example.com","code":"123456"}`
- `POST /api/auth/register/complete` — JSON: `{"verificationToken":"...","password":"..."}`
- `POST /api/auth/login` — JSON: `{"identifier":"alex или email или +телефон","password":"..."}`
- `POST /api/auth/password/reset/start` — JSON: `{"contact":"alex@example.com"}`
- `POST /api/auth/password/reset/verify` — JSON: `{"contact":"alex@example.com","code":"123456"}`
- `POST /api/auth/password/reset/complete` — JSON: `{"verificationToken":"...","password":"..."}`

Код подтверждения состоит из 6 цифр, действует 10 минут; предусмотрены лимиты отправки и проверки. Пароли хешируются bcrypt. Для почты требуется Resend, для SMS — Twilio. В окружение сервера нужно добавить:

- `OTP_SECRET` — случайная секретная строка (не менее 32 символов; если не задана, используется JWT_SECRET)
- `RESEND_API_KEY` и `EMAIL_FROM` — для отправки email
- `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`, `TWILIO_FROM_NUMBER` — для отправки SMS

Пока эти параметры не настроены, соответствующая отправка вернёт понятную ошибку конфигурации, а не будет делать вид, что код отправлен. Существующие учётные записи сохраняются; у старых аккаунтов без привязанного подтверждённого контакта сброс пароля через контакт не сработает, пока контакт не будет подтверждён.

Таблица `auth_verifications` и дополнительные поля пользователей создаются автоматически при запуске. Старый прямой endpoint регистрации отключён, чтобы нельзя было обойти подтверждение контакта.

## Realtime (Socket.IO)

Подключение: адрес сервера, передать `auth: { token }`.

События клиента:
- `conversation:join` с `{ "conversationId": 1 }`
- `message:send` с `{ "conversationId": 1, "body": "Привет!" }`

Событие сервера:
- `message:new` — новое сохранённое сообщение в комнате диалога.

Сообщения, отправленные через REST или Socket.IO, сохраняются в MariaDB и доставляются участникам, подключённым к комнате диалога.

## Важные значения

В `.env` уже указаны ранее сообщённые параметры БД: host `121.127.37.7`, port `3306`, database `s100520_nexo`. Проверь их по панели Linterna, если они изменились. Логин и пароль базы уже внесены в `.env` по данным, предоставленным владельцем проекта. Порт приложения `4053` должен совпадать с портом, выделенным серверу в панели. Параметры БД уже находятся в `.env`.
