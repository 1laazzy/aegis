import asyncio
from ipaddress import ip_address, ip_network
import json
import os
from pathlib import Path
import shutil
import subprocess

import aiohttp


HTTP_PORT = 18000
WS_PORT = 18765
LOOPBACK = "127.0.0.1"
TAILSCALE_NETWORKS = (ip_network("100.64.0.0/10"), ip_network("fd7a:115c:a1e0::/48"))


def tailscale_status():
    command = shutil.which("tailscale")
    if not command and os.name == "nt":
        installed = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Tailscale" / "tailscale.exe"
        if installed.is_file():
            command = str(installed)
    if not command:
        return {}
    try:
        result = subprocess.run(
            [command, "status", "--json"], capture_output=True, check=True, timeout=4,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        status = json.loads(result.stdout)
    except (OSError, ValueError, subprocess.SubprocessError):
        return {}
    return status if status.get("BackendState") == "Running" else {}


def node_addresses(node):
    addresses = []
    for raw in node.get("TailscaleIPs") or []:
        try:
            address = ip_address(raw)
        except ValueError:
            continue
        if any(address in network for network in TAILSCALE_NETWORKS):
            addresses.append(address)
    return [str(address) for address in sorted(set(addresses), key=lambda ip: (ip.version, int(ip)))]


def endpoints(address):
    host = f"[{address}]" if ":" in address else address
    return f"http://{host}:{HTTP_PORT}", f"ws://{host}:{WS_PORT}"


async def probe(session, address):
    api_url, ws_url = endpoints(address)
    try:
        async with asyncio.timeout(3):
            async with session.get(f"{api_url}/openapi.json", allow_redirects=False) as response:
                if response.status != 200:
                    return False
                try:
                    await response.content.readexactly(32769)
                except asyncio.IncompleteReadError as exc:
                    data = exc.partial
                else:
                    return False
                paths = json.loads(data).get("paths", {})
                if not {"/keys/me", "/contacts", "/direct-chats/{peer_id}"}.issubset(paths):
                    return False
            async with session.ws_connect(ws_url, max_msg_size=1024) as ws:
                message = await ws.receive()
                return message.type == aiohttp.WSMsgType.CLOSE and message.data == 1008
    except (aiohttp.ClientError, OSError, ValueError, TimeoutError, TypeError, AttributeError):
        return False


async def find_servers(session, preferred=None, local_only=False):
    if not preferred and await probe(session, LOOPBACK):
        return [("Локальный сервер", LOOPBACK)]
    if local_only:
        return []

    status = await asyncio.to_thread(tailscale_status)
    nodes = list((status.get("Peer") or {}).values())
    if preferred:
        nodes.append(status.get("Self") or {})
        preferred = preferred.strip().strip("[]").rstrip(".").casefold()

    limit = asyncio.Semaphore(12)

    async def find_node(node):
        addresses = node_addresses(node)
        names = [name.rstrip(".") for name in (node.get("HostName"), node.get("DNSName")) if name]
        if preferred:
            if preferred in addresses:
                addresses = [preferred]
            elif preferred not in [name.casefold() for name in names]:
                return None
        async with limit:
            for address in addresses:
                if await probe(session, address):
                    return (names[0] if names else address, address)
        return None

    matches = await asyncio.gather(*(find_node(node) for node in nodes))
    return sorted(set(match for match in matches if match))
