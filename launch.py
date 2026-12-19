import asyncio
import errno
import os
from pathlib import Path
import secrets
import socket
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent / "client"))

from tailnet import HTTP_PORT, LOOPBACK, WS_PORT, node_addresses, probe, tailscale_status


async def run_server():
    import uvicorn
    from websockets.asyncio.server import serve

    os.environ.setdefault("JWT_SECRET_KEY", secrets.token_urlsafe(48))
    from backend.server import aegis, handler

    config = uvicorn.Config(aegis, host=LOOPBACK, port=HTTP_PORT, access_log=False, proxy_headers=False,
                            loop="asyncio", http="h11", ws="none", lifespan="on")
    hosts = [LOOPBACK]
    if os.getenv("AEGIS_LOCAL_ONLY") != "1":
        status = await asyncio.to_thread(tailscale_status)
        hosts.extend(node_addresses(status.get("Self") or {}))

    http_sockets = []
    try:
        for host in hosts:
            family = socket.AF_INET6 if ":" in host else socket.AF_INET
            http_sockets.append(socket.create_server((host, HTTP_PORT), family=family))
        async with serve(handler, hosts, WS_PORT, max_size=16384, max_queue=16, compression=None):
            for host in hosts:
                print(f"Aegis: {host} (API {HTTP_PORT}, WebSocket {WS_PORT})", flush=True)
            instance = uvicorn.Server(config)
            running = asyncio.create_task(instance.serve(sockets=http_sockets))
            try:
                await asyncio.shield(running)
            except asyncio.CancelledError:
                instance.should_exit = True
                await running
                raise
    finally:
        for listener in http_sockets:
            listener.close()


async def start_server():
    import aiohttp

    try:
        await run_server()
    except OSError as exc:
        if exc.errno not in (errno.EADDRINUSE, 10048) and getattr(exc, "winerror", None) != 10048:
            raise
        async with aiohttp.ClientSession() as session:
            for attempt in range(3):
                if attempt:
                    await asyncio.sleep(0.5)
                if await probe(session, LOOPBACK):
                    print("Сервер Aegis уже запущен.")
                    return
        raise


if __name__ == "__main__":
    for stream in ("stdout", "stderr"):
        if getattr(sys, stream) is None:
            setattr(sys, stream, open(os.devnull, "w"))
    try:
        if "--server" in sys.argv:
            asyncio.run(start_server())
        elif "--gui" in sys.argv or getattr(sys, "frozen", False):
            from gui import main
            main()
        else:
            from main import main
            asyncio.run(main())
    except (KeyboardInterrupt, EOFError):
        pass
    except OSError as exc:
        print(f"Не удалось запустить Aegis. Проверьте адрес и порты {HTTP_PORT}, {WS_PORT}: {exc}")
        sys.exit(1)
