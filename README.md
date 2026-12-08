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
