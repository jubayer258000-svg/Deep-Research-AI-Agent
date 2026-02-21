#!/usr/bin/env python3
from __future__ import annotations

import asyncio
import ipaddress
import logging
import os
import random
import re
import shlex
import signal
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
)
LOG = logging.getLogger("irc-engine")


@dataclass(slots=True)
class ProxyConfig:
    host: str
    port: int
    username: Optional[str] = None
    password: Optional[str] = None


@dataclass(slots=True)
class ServerConfig:
    name: str
    host: str
    port: int = 6667
    ssl: bool = False
    nickname: str = "asyncHarvester"
    username: str = "asyncHarvester"
    realname: str = "Autonomous Harvester"
    channels: tuple[str, ...] = field(default_factory=tuple)
    password: Optional[str] = None
    proxy: Optional[ProxyConfig] = None
    min_human_delay_s: float = 0.8
    max_human_delay_s: float = 2.2
    read_timeout_s: float = 240.0
    connect_timeout_s: float = 25.0
    max_backoff_s: float = 300.0


@dataclass(slots=True)
class TriggerConfig:
    trigger_pattern: re.Pattern
    command_pattern: re.Pattern


@dataclass(slots=True)
class DCCSend:
    sender_nick: str
    filename: str
    ip: str
    port: int
    size: int


class Socks5Error(RuntimeError):
    pass


class IRCProtocolError(RuntimeError):
    pass


def sanitize_filename(name: str) -> str:
    cleaned = name.replace("\\", "_").replace("/", "_").strip()
    if not cleaned:
        cleaned = f"file_{int(time.time())}"
    return cleaned


class IRCConnection:
    DCC_RE = re.compile(
        r"^:(?P<nick>[^!]+)!\S+\s+PRIVMSG\s+\S+\s+:\x01DCC\s+SEND\s+"
        r"(?P<filename>(?:\"[^\"]+\"|\S+))\s+"
        r"(?P<ip>\d+)\s+(?P<port>\d{1,5})\s+(?P<size>\d+)\x01$",
        re.IGNORECASE,
    )

    PRIVMSG_RE = re.compile(
        r"^:(?P<nick>[^!]+)!\S+\s+PRIVMSG\s+(?P<target>\S+)\s+:(?P<msg>.*)$"
    )

    def __init__(self, cfg: ServerConfig, trigger_cfg: TriggerConfig, dcc_dir: Path) -> None:
        self.cfg = cfg
        self.trigger_cfg = trigger_cfg
        self.dcc_dir = dcc_dir
        self.reader: asyncio.StreamReader | None = None
        self.writer: asyncio.StreamWriter | None = None
        self.stop_event = asyncio.Event()
        self.log = logging.getLogger(f"irc.{cfg.name}")
        self._download_tasks: set[asyncio.Task] = set()

    async def run_forever(self) -> None:
        attempt = 0
        while not self.stop_event.is_set():
            try:
                await self._connect()
                attempt = 0
                await self._register()
                await self._join_channels()
                await self._read_loop()
            except (asyncio.TimeoutError, OSError, IRCProtocolError, Socks5Error) as exc:
                if self.stop_event.is_set():
                    break
                attempt += 1
                delay = min((2**attempt) + random.uniform(0.3, 1.7), self.cfg.max_backoff_s)
                self.log.warning("Disconnected (%s). Reconnect in %.1fs", exc, delay)
                await asyncio.sleep(delay)
            finally:
                await self._close_stream()

    async def stop(self) -> None:
        self.stop_event.set()
        await self._close_stream()
        for task in list(self._download_tasks):
            task.cancel()
        if self._download_tasks:
            await asyncio.gather(*self._download_tasks, return_exceptions=True)

    async def _connect(self) -> None:
        self.log.info("Connecting to %s:%s", self.cfg.host, self.cfg.port)
        if self.cfg.proxy:
            reader, writer = await self._open_via_socks5()
        else:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(self.cfg.host, self.cfg.port),
                timeout=self.cfg.connect_timeout_s,
            )
        self.reader = reader
        self.writer = writer

    async def _open_via_socks5(self) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        p = self.cfg.proxy
        assert p is not None
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(p.host, p.port),
            timeout=self.cfg.connect_timeout_s,
        )

        methods = [0x00]
        if p.username and p.password:
            methods.append(0x02)
        writer.write(bytes([0x05, len(methods), *methods]))
        await writer.drain()
        greeting = await asyncio.wait_for(reader.readexactly(2), timeout=10)
        if greeting[0] != 0x05:
            raise Socks5Error("Invalid SOCKS version in greeting")
        method = greeting[1]
        if method == 0xFF:
            raise Socks5Error("SOCKS server rejected auth methods")

        if method == 0x02:
            user = (p.username or "").encode()
            pwd = (p.password or "").encode()
            if len(user) > 255 or len(pwd) > 255:
                raise Socks5Error("SOCKS credentials too long")
            writer.write(bytes([0x01, len(user)]) + user + bytes([len(pwd)]) + pwd)
            await writer.drain()
            auth_resp = await asyncio.wait_for(reader.readexactly(2), timeout=10)
            if auth_resp[1] != 0x00:
                raise Socks5Error("SOCKS auth failed")
        elif method != 0x00:
            raise Socks5Error(f"Unsupported SOCKS auth method: {method}")

        req = bytearray([0x05, 0x01, 0x00])
        try:
            ip = ipaddress.ip_address(self.cfg.host)
            if ip.version == 4:
                req.append(0x01)
            else:
                req.append(0x04)
            req.extend(ip.packed)
        except ValueError:
            host_b = self.cfg.host.encode("idna")
            if len(host_b) > 255:
                raise Socks5Error("Domain too long for SOCKS5")
            req.extend([0x03, len(host_b)])
            req.extend(host_b)

        req.extend(self.cfg.port.to_bytes(2, "big"))
        writer.write(req)
        await writer.drain()

        resp = await asyncio.wait_for(reader.readexactly(4), timeout=12)
        if resp[0] != 0x05 or resp[1] != 0x00:
            raise Socks5Error(f"SOCKS connect failed code={resp[1]}")

        atyp = resp[3]
        if atyp == 0x01:
            await reader.readexactly(4)
        elif atyp == 0x03:
            ln = await reader.readexactly(1)
            await reader.readexactly(ln[0])
        elif atyp == 0x04:
            await reader.readexactly(16)
        else:
            raise Socks5Error("SOCKS returned unknown address type")
        await reader.readexactly(2)
        return reader, writer

    async def _register(self) -> None:
        assert self.writer is not None
        if self.cfg.password:
            await self._send(f"PASS {self.cfg.password}")
        await self._send(f"NICK {self.cfg.nickname}")
        await self._send(f"USER {self.cfg.username} 0 * :{self.cfg.realname}")

    async def _join_channels(self) -> None:
        for ch in self.cfg.channels:
            await asyncio.sleep(self._human_delay())
            await self._send(f"JOIN {ch}")

    def _human_delay(self) -> float:
        return random.uniform(self.cfg.min_human_delay_s, self.cfg.max_human_delay_s)

    async def _send(self, line: str) -> None:
        if self.writer is None:
            raise IRCProtocolError("Socket unavailable")
        self.writer.write((line + "\r\n").encode("utf-8", errors="ignore"))
        await self.writer.drain()

    async def _read_loop(self) -> None:
        assert self.reader is not None
        while not self.stop_event.is_set():
            raw = await asyncio.wait_for(self.reader.readline(), timeout=self.cfg.read_timeout_s)
            if not raw:
                raise IRCProtocolError("Socket closed")
            line = raw.decode("utf-8", errors="ignore").rstrip("\r\n")
            await self._handle_line(line)

    async def _handle_line(self, line: str) -> None:
        if line.startswith("PING "):
            await asyncio.sleep(self._human_delay() / 3)
            await self._send("PONG " + line[5:])
            return

        dcc = self._parse_dcc(line)
        if dcc:
            task = asyncio.create_task(self._download_dcc(dcc), name=f"dcc-{self.cfg.name}-{dcc.filename}")
            self._download_tasks.add(task)
            task.add_done_callback(self._download_tasks.discard)
            return

        pm = self.PRIVMSG_RE.match(line)
        if not pm:
            return

        msg = pm.group("msg")
        if not self.trigger_cfg.trigger_pattern.search(msg):
            return

        cmd_match = self.trigger_cfg.command_pattern.search(msg)
        if not cmd_match:
            return

        command = cmd_match.group(0).strip()
        target = pm.group("target")
        await asyncio.sleep(self._human_delay())
        await self._send(f"PRIVMSG {target} :{command}")
        self.log.info("Sent extracted command: %s", command)

    def _parse_dcc(self, line: str) -> Optional[DCCSend]:
        m = self.DCC_RE.match(line)
        if not m:
            return None

        filename = m.group("filename")
        if filename.startswith('"') and filename.endswith('"'):
            filename = filename[1:-1]
        else:
            try:
                filename = shlex.split(filename)[0]
            except Exception:
                pass

        ip_raw = m.group("ip")
        ip_int = int(ip_raw)
        ip = str(ipaddress.IPv4Address(ip_int))
        port = int(m.group("port"))
        size = int(m.group("size"))
        if port <= 0 or port > 65535 or size < 0:
            return None

        return DCCSend(
            sender_nick=m.group("nick"),
            filename=sanitize_filename(filename),
            ip=ip,
            port=port,
            size=size,
        )

    async def _download_dcc(self, dcc: DCCSend) -> None:
        self.dcc_dir.mkdir(parents=True, exist_ok=True)
        out_path = self.dcc_dir / dcc.filename
        if out_path.exists():
            stem, suffix = out_path.stem, out_path.suffix
            out_path = self.dcc_dir / f"{stem}_{int(time.time())}{suffix}"

        self.log.info("DCC download from %s %s:%s => %s (%d bytes)", dcc.sender_nick, dcc.ip, dcc.port, out_path, dcc.size)
        received = 0
        reader: asyncio.StreamReader
        writer: asyncio.StreamWriter
        reader, writer = await asyncio.open_connection(dcc.ip, dcc.port)

        try:
            with out_path.open("wb") as fh:
                while True:
                    chunk = await asyncio.wait_for(reader.read(65536), timeout=90)
                    if not chunk:
                        break
                    fh.write(chunk)
                    received += len(chunk)
                    writer.write(received.to_bytes(4, "big", signed=False))
                    await writer.drain()
                    if dcc.size and received >= dcc.size:
                        break
            self.log.info("DCC complete: %s (%d bytes)", out_path, received)
        finally:
            writer.close()
            await writer.wait_closed()

    async def _close_stream(self) -> None:
        if self.writer:
            try:
                self.writer.close()
                await self.writer.wait_closed()
            except Exception:
                pass
            finally:
                self.writer = None
                self.reader = None


class HarvesterEngine:
    def __init__(self, servers: list[ServerConfig], trigger_cfg: TriggerConfig, dcc_dir: Path) -> None:
        self.connections = [IRCConnection(cfg, trigger_cfg, dcc_dir) for cfg in servers]
        self._tasks: list[asyncio.Task] = []

    async def run(self) -> None:
        loop = asyncio.get_running_loop()
        stop_signal = asyncio.Event()

        def _stop() -> None:
            stop_signal.set()

        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, _stop)
            except NotImplementedError:
                pass

        self._tasks = [asyncio.create_task(conn.run_forever(), name=f"irc-{conn.cfg.name}") for conn in self.connections]
        await stop_signal.wait()
        await self.shutdown()

    async def shutdown(self) -> None:
        await asyncio.gather(*(c.stop() for c in self.connections), return_exceptions=True)
        await asyncio.gather(*self._tasks, return_exceptions=True)


def build_default_config() -> tuple[list[ServerConfig], TriggerConfig, Path]:
    # Replace with real network/channel details.
    servers = [
        ServerConfig(
            name="irchighway",
            host="irc.irchighway.net",
            port=6667,
            nickname="asyncHarvA",
            channels=("#ebooks",),
            proxy=None,
        ),
        ServerConfig(
            name="rizon",
            host="irc.rizon.net",
            port=6667,
            nickname="asyncHarvB",
            channels=("#bookz",),
            proxy=None,
        ),
    ]

    trigger_regex = re.compile(
        r"(?:\\bebook\\b|\\bepub\\b|\\bmobi\\b|\\bpdf\\b|request|trigger)",
        re.IGNORECASE,
    )
    command_regex = re.compile(
        r"!download\s+[^\s]+(?:\s+[^\s]+){0,6}",
        re.IGNORECASE,
    )

    trigger_cfg = TriggerConfig(
        trigger_pattern=trigger_regex,
        command_pattern=command_regex,
    )

    dcc_dir = Path(os.getenv("DCC_DOWNLOAD_DIR", "./dcc_downloads")).resolve()
    return servers, trigger_cfg, dcc_dir


async def main() -> None:
    servers, trigger_cfg, dcc_dir = build_default_config()
    engine = HarvesterEngine(servers, trigger_cfg, dcc_dir)
    await engine.run()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
