from __future__ import annotations

import asyncio
import logging
import struct
import socket as _socket
from typing import Optional, Tuple

from .config import proxy_config
from .stats import stats
from .raw_websocket import RawWebSocket

log = logging.getLogger('tg-mtproto-proxy')

async def handle_bot_proxy(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, first_byte: bytes):
    peer = writer.get_extra_info('peername')
    label = f"{peer[0]}:{peer[1]}" if peer else "?"

    if first_byte == b'\x05':
        await _handle_socks5(reader, writer, label)
    elif first_byte.isalpha():
        await _handle_http(reader, writer, label, first_byte)
    else:
        log.debug("[%s] Bot proxy: unknown protocol start 0x%02X", label, first_byte[0])
        writer.close()

async def _handle_socks5(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, label: str):
    # Already read 1st byte (VER=0x05)
    try:
        nmethods_raw = await reader.readexactly(1)
        nmethods = nmethods_raw[0]
        methods = await reader.readexactly(nmethods)

        # We only support NO AUTH (0x00)
        if b'\x00' not in methods:
            log.warning("[%s] SOCKS5: No supported auth methods", label)
            writer.write(b'\x05\xff')
            await writer.drain()
            writer.close()
            return

        writer.write(b'\x05\x00')
        await writer.drain()

        # Read request
        header = await reader.readexactly(4)
        ver, cmd, rsv, atyp = header
        if ver != 0x05 or cmd != 0x01: # Only CONNECT
            log.warning("[%s] SOCKS5: Unsupported command %d", label, cmd)
            writer.write(b'\x05\x07') # Command not supported
            await writer.drain()
            writer.close()
            return

        if atyp == 0x01: # IPv4
            addr = _socket.inet_ntop(_socket.AF_INET, await reader.readexactly(4))
        elif atyp == 0x03: # Domain
            addr_len = (await reader.readexactly(1))[0]
            addr = (await reader.readexactly(addr_len)).decode()
        elif atyp == 0x04: # IPv6
            addr = _socket.inet_ntop(_socket.AF_INET6, await reader.readexactly(16))
        else:
            log.warning("[%s] SOCKS5: Unknown ATYP %d", label, atyp)
            writer.close()
            return

        port = struct.unpack('>H', await reader.readexactly(2))[0]

        log.info("[%s] SOCKS5 CONNECT to %s:%d", label, addr, port)

        # Try to connect to target via WS bridge if configured
        ws = None
        if proxy_config.bot_ws_bridge and ("telegram" in addr.lower() or "91.108." in addr or "149.154." in addr):
            try:
                log.info("[%s] SOCKS5: Using WS bridge %s for %s", label, proxy_config.bot_ws_bridge, addr)
                ws = await RawWebSocket.connect(proxy_config.bot_ws_bridge, proxy_config.bot_ws_bridge)
            except Exception as e:
                log.warning("[%s] SOCKS5: WS bridge failed: %s", label, e)

        if ws:
            writer.write(b'\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00')
            await writer.drain()
            await _bridge_ws_raw(reader, writer, ws, label, addr)
        else:
            try:
                remote_reader, remote_writer = await asyncio.wait_for(
                    asyncio.open_connection(addr, port), timeout=10)
            except Exception as e:
                log.warning("[%s] SOCKS5: Failed to connect to %s:%d: %s", label, addr, port, e)
                writer.write(b'\x05\x01') # General failure
                await writer.drain()
                writer.close()
                return

            writer.write(b'\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00')
            await writer.drain()
            await _bridge_raw(reader, writer, remote_reader, remote_writer, label, addr)

    except Exception as e:
        log.debug("[%s] SOCKS5 error: %s", label, e)
        writer.close()

async def _handle_http(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, label: str, first_byte: bytes):
    try:
        line = await reader.readline()
        request_line = (first_byte + line).decode().strip()
        if not request_line.startswith("CONNECT"):
            log.warning("[%s] HTTP Proxy: Only CONNECT supported, got: %s", label, request_line)
            writer.write(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
            await writer.drain()
            writer.close()
            return

        parts = request_line.split()
        if len(parts) < 2:
            writer.close()
            return

        target = parts[1]
        if ":" in target:
            host, port_s = target.rsplit(":", 1)
            port = int(port_s)
        else:
            host = target
            port = 443

        # Read remaining headers
        while True:
            h_line = await reader.readline()
            if h_line in (b'\r\n', b'\n', b''):
                break

        log.info("[%s] HTTP CONNECT to %s:%d", label, host, port)

        ws = None
        if proxy_config.bot_ws_bridge and ("telegram" in host.lower() or "91.108." in host or "149.154." in host):
            try:
                log.info("[%s] HTTP: Using WS bridge %s for %s", label, proxy_config.bot_ws_bridge, host)
                ws = await RawWebSocket.connect(proxy_config.bot_ws_bridge, proxy_config.bot_ws_bridge)
            except Exception as e:
                log.warning("[%s] HTTP: WS bridge failed: %s", label, e)

        if ws:
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
            await _bridge_ws_raw(reader, writer, ws, label, host)
        else:
            try:
                remote_reader, remote_writer = await asyncio.wait_for(
                    asyncio.open_connection(host, port), timeout=10)
            except Exception as e:
                log.warning("[%s] HTTP Proxy: Failed to connect to %s:%d: %s", label, host, port, e)
                writer.write(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                await writer.drain()
                writer.close()
                return

            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
            await _bridge_raw(reader, writer, remote_reader, remote_writer, label, host)

    except Exception as e:
        log.debug("[%s] HTTP Proxy error: %s", label, e)
        writer.close()

async def _bridge_raw(reader, writer, remote_reader, remote_writer, label, target_host):
    # Determine if we should use fragmentation
    use_fragmentation = False
    if proxy_config.bot_fragment_size > 0:
        if "telegram" in target_host.lower():
            use_fragmentation = True
            log.debug("[%s] Enabling fragmentation for %s", label, target_host)

    async def forward_up():
        try:
            first = True
            while True:
                data = await reader.read(65536)
                if not data:
                    break

                if first and use_fragmentation:
                    first = False
                    # Fragment the first packet (likely TLS ClientHello)
                    frag_size = proxy_config.bot_fragment_size
                    for i in range(0, len(data), frag_size):
                        remote_writer.write(data[i:i+frag_size])
                        await remote_writer.drain()
                        # Small delay to ensure packets are sent separately
                        await asyncio.sleep(0.01)
                else:
                    remote_writer.write(data)
                    await remote_writer.drain()
        except Exception:
            pass
        finally:
            remote_writer.close()

    async def forward_down():
        try:
            while True:
                data = await remote_reader.read(65536)
                if not data:
                    break
                writer.write(data)
                await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()

    await asyncio.gather(forward_up(), forward_down())

async def _bridge_ws_raw(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, ws: RawWebSocket, label: str, target_host: str):
    async def forward_up():
        try:
            while True:
                data = await reader.read(65536)
                if not data:
                    break
                await ws.send(data)
        except Exception:
            pass
        finally:
            await ws.close()

    async def forward_down():
        try:
            while True:
                data = await ws.recv()
                if data is None:
                    break
                writer.write(data)
                await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()

    await asyncio.gather(forward_up(), forward_down())
