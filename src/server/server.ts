/**
 * The relay server. It logs users in, hands out public keys and passes on
 * encrypted messages. It never receives a secret key or a readable message.
 */
import { randomBytes } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { extname, resolve, sep } from 'node:path';
import { WebSocketServer, type WebSocket } from 'ws';
import { sameBytes } from '../protocol/ratchet.ts';
import { NONCE_BYTES, verifyLogin } from '../protocol/login.ts';
import { verifyBundle, X25519_KEY_BYTES, type PrekeyBundle } from '../protocol/prekeys.ts';
import { requireLength, u32 } from '../protocol/bytes.ts';
import { decodeJson, encodeJson } from '../shared/json.ts';
import {
  USERNAME_PATTERN,
  type ClientMessage,
  type Envelope,
  type ServerMessage,
} from '../shared/wire.ts';
import type { Store, StoredMessage } from './store.ts';

/** Lets the attack lab act as a compromised server. Unused in the normal app. */
export interface Interceptor {
  bundle(owner: string, requester: string): PrekeyBundle | null;
  /** Return the envelopes to deliver in place of the original. */
  envelope(from: string, to: string, envelope: Envelope): Envelope[];
}

export interface ServerOptions {
  store: Store;
  /** Folder of the built web app. */
  webRoot?: string;
  /** Page served at `/`. */
  indexPage?: string;
  interceptor?: Interceptor;
  /** Extra WebSocket endpoint used by the attack lab. */
  labConnection?: (socket: WebSocket) => void;
}

export interface MessengerServer {
  http: Server;
  deliver(from: string, to: string, envelope: Envelope): boolean;
  disconnectAll(): void;
  close(): Promise<void>;
}

const MAX_MESSAGE_BYTES = 64 * 1024;

export function createMessengerServer(options: ServerOptions): MessengerServer {
  const { store, interceptor } = options;
  const online = new Map<string, WebSocket>();
  const http = createServer((request, response) => void serveFile(options, request, response));
  const sockets = new WebSocketServer({ noServer: true, maxPayload: MAX_MESSAGE_BYTES });

  http.on('upgrade', (request, socket, head) => {
    const path = request.url?.split('?')[0];
    const handler =
      path === '/ws' ? handleClient : path === '/lab' ? options.labConnection : undefined;
    if (!handler || !isSameOrigin(request)) {
      socket.end('HTTP/1.1 403 Forbidden\r\n\r\n');
      return;
    }
    sockets.handleUpgrade(request, socket, head, (client) => {
      client.on('error', () => client.close());
      handler(client);
    });
  });

  function handleClient(socket: WebSocket): void {
    const nonce = new Uint8Array(randomBytes(NONCE_BYTES));
    let username: string | null = null;
    const send = (message: ServerMessage) => socket.send(encodeJson(message));
    const refuse = (reason: string) => {
      send({ type: 'refused', reason });
      socket.close();
    };
    send({ type: 'challenge', nonce });

    socket.on('close', () => {
      if (username && online.get(username) === socket) online.delete(username);
    });

    socket.on('message', (data) => {
      try {
        const message = decodeJson(String(data)) as ClientMessage;
        if (username === null) {
          if (message.type !== 'login') return refuse('Log in first');
          login(message);
        } else {
          handle(username, message);
        }
      } catch {
        // Never echo details of malformed input.
        refuse('Invalid request');
      }
    });

    function login(message: Extract<ClientMessage, { type: 'login' }>): void {
      const { username: name, signingKey, signature } = message;
      if (typeof name !== 'string' || !USERNAME_PATTERN.test(name)) {
        return refuse('This username is not valid');
      }
      if (!verifyLogin(signingKey, signature, nonce, name)) return refuse('Login failed');
      if (!sameBytes(store.claimUsername(name, signingKey), signingKey)) {
        return refuse('This username is already taken');
      }

      const previous = online.get(name);
      online.set(name, socket);
      username = name;
      if (previous) {
        const reason = 'This account was opened in another window';
        previous.send(encodeJson({ type: 'refused', reason } satisfies ServerMessage));
        previous.close();
      }
      send({
        type: 'ready',
        hasBundle: store.hasBundle(name),
        oneTimePrekeys: store.countOneTimePrekeys(name),
      });
      for (const waiting of store.waitingMessages(name)) send(toWire(waiting));
    }

    function handle(user: string, message: ClientMessage): void {
      switch (message.type) {
        case 'publish': {
          const { bundle, oneTimePrekeys } = message;
          verifyBundle(bundle);
          const owner = store.claimUsername(user, bundle.identity.signingKey);
          if (!sameBytes(owner, bundle.identity.signingKey)) return refuse('These are not your keys');
          for (const { id, publicKey } of oneTimePrekeys) {
            u32(id);
            requireLength(publicKey, X25519_KEY_BYTES, 'one-time prekey');
          }
          store.saveBundle(user, bundle);
          store.addOneTimePrekeys(user, oneTimePrekeys);
          break;
        }

        case 'getBundle': {
          const { username: owner } = message;
          if (typeof owner !== 'string') return refuse('Invalid request');
          const bundle = interceptor ? interceptor.bundle(owner, user) : store.takeBundle(owner);
          send({ type: 'bundle', username: owner, bundle });
          break;
        }

        case 'send': {
          const { id, to, envelope } = message;
          if (typeof id !== 'string' || typeof to !== 'string' || !envelope?.message) {
            return refuse('Invalid request');
          }
          if (!store.hasBundle(to)) {
            return send({ type: 'undeliverable', id, reason: 'Unknown user' });
          }
          const envelopes = interceptor ? interceptor.envelope(user, to, envelope) : [envelope];
          const delivered = envelopes.every((item) => deliver(user, to, item));
          send(
            delivered
              ? { type: 'accepted', id }
              : { type: 'undeliverable', id, reason: 'This mailbox is full' },
          );
          break;
        }

        case 'ack':
          u32(message.id);
          store.deleteMessage(user, message.id);
          break;

        default:
          refuse('Invalid request');
      }
    }
  }

  function deliver(from: string, to: string, envelope: Envelope): boolean {
    const stored = store.addMessage(to, from, envelope);
    if (!stored) return false;
    online.get(to)?.send(encodeJson(toWire(stored)));
    return true;
  }

  function disconnectAll(): void {
    for (const socket of online.values()) socket.close();
    online.clear();
  }

  return {
    http,
    deliver,
    disconnectAll,
    close: () =>
      new Promise((done) => {
        for (const socket of sockets.clients) socket.terminate();
        http.close(() => done());
        http.closeAllConnections();
      }),
  };
}

const toWire = ({ id, sender, envelope }: StoredMessage): ServerMessage => ({
  type: 'message',
  id,
  from: sender,
  envelope,
});

/** Stop other websites from connecting through the user's browser. */
function isSameOrigin(request: IncomingMessage): boolean {
  const { origin, host } = request.headers;
  if (!origin) return true; // Not a browser.
  return URL.canParse(origin) && new URL(origin).host === host;
}

const CONTENT_TYPES: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.webp': 'image/webp',
  '.woff2': 'font/woff2',
  '.txt': 'text/plain; charset=utf-8',
};

async function serveFile(
  { webRoot, indexPage = 'index.html' }: ServerOptions,
  request: IncomingMessage,
  response: ServerResponse,
): Promise<void> {
  response.setHeader(
    'Content-Security-Policy',
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; " +
      "base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  );
  response.setHeader('X-Content-Type-Options', 'nosniff');
  response.setHeader('Referrer-Policy', 'no-referrer');
  response.setHeader('Cache-Control', 'no-cache');
  try {
    if (!webRoot || request.method !== 'GET') throw new Error('Not found');
    const root = resolve(webRoot);
    const path = decodeURIComponent(request.url!.split('?')[0]!);
    const file = resolve(root, `.${path === '/' ? `/${indexPage}` : path}`);
    const type = CONTENT_TYPES[extname(file)];
    if (!file.startsWith(root + sep) || !type) throw new Error('Not found');
    const content = await readFile(file);
    response.writeHead(200, { 'Content-Type': type }).end(content);
  } catch {
    response.writeHead(404, { 'Content-Type': 'text/plain' }).end('Not found');
  }
}
