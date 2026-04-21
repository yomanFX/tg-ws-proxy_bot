# Bot API Proxy

Этот прокси поддерживает проксирование запросов к Telegram Bot API через те же порт и адрес, что и основной MTProto прокси. Это позволяет использовать его для обхода блокировок Telegram Bot API (api.telegram.org) в условиях DPI.

## Как это работает

Приложение автоматически определяет тип входящего соединения:
1. **MTProto** — для обычных Telegram клиентов (Telegram Desktop, мобильные приложения).
2. **SOCKS5** — для ботов и скриптов.
3. **HTTP CONNECT** — для ботов и скриптов.

Для трафика ботов применяются следующие техники обхода DPI:
- **TCP Fragmentation**: Первый пакет (TLS ClientHello) разбивается на мелкие части (по умолчанию по 2 байта), что не позволяет многим системам DPI увидеть SNI (имя хоста) и заблокировать соединение.
- **WebSocket Bridging**: (Опционально) Трафик оборачивается в WebSocket и передается через промежуточный узел (например, Cloudflare Worker), что делает его похожим на обычный веб-трафик.

## Настройка ботов

### Python (python-telegram-bot)

```python
from telegram import Bot
from telegram.request import HTTPXRequest

# HTTP Proxy
request = HTTPXRequest(proxy_url="http://127.0.0.1:1443")
bot = Bot(token="YOUR_TOKEN", request=request)

# SOCKS5 Proxy
request = HTTPXRequest(proxy_url="socks5h://127.0.0.1:1443")
bot = Bot(token="YOUR_TOKEN", request=request)
```

### Python (aiogram 3.x)

```python
from aiogram import Bot
from aiogram.client.session.aiohttp import AiohttpSession

session = AiohttpSession(proxy="http://127.0.0.1:1443")
bot = Bot(token="YOUR_TOKEN", session=session)
```

### Node.js (node-telegram-bot-api)

```javascript
const TelegramBot = require('node-telegram-bot-api');
const Agent = require('socks-proxy-agent');

const agent = new Agent('socks5h://127.0.0.1:1443');
const bot = new TelegramBot('YOUR_TOKEN', {
  polling: true,
  request: { agent }
});
```

## WebSocket Bridging (Продвинутый уровень)

Если фрагментация не помогает, вы можете настроить свой мост на Cloudflare Workers.

### 1. Создание Cloudflare Worker

Создайте новый Worker в панели Cloudflare и вставьте следующий код:

```javascript
export default {
  async fetch(request, env) {
    const upgradeHeader = request.headers.get('Upgrade');
    if (!upgradeHeader || upgradeHeader !== 'websocket') {
      return new Response('Expected Upgrade: websocket', { status: 426 });
    }

    const webSocketPair = new WebSocketPair();
    const [client, server] = Object.values(webSocketPair);

    server.accept();

    // Telegram Bot API IP range
    const targetAddress = "149.154.167.220";
    const targetPort = 443;

    try {
      const tcpSocket = connect({
        hostname: targetAddress,
        port: targetPort,
      });

      const writer = tcpSocket.writable.getWriter();
      server.addEventListener('message', event => {
        writer.write(event.data);
      });

      tcpSocket.readable.pipeTo(new WritableStream({
        write(chunk) {
          server.send(chunk);
        }
      }));

    } catch (e) {
      return new Response("Socket connection failed: " + e.message, { status: 500 });
    }

    return new Response(null, {
      status: 101,
      webSocket: client,
    });
  }
};
```

### 2. Настройка прокси

В настройках TG WS Proxy (вкладка Bot API Proxy) укажите домен вашего воркера в поле **WS Bridge домен**.

Теперь все запросы ботов будут туннелироваться через ваш Cloudflare Worker.
