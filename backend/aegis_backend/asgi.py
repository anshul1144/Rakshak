"""
ASGI config for aegis_backend project with integrated WebSocket support.
"""
import os
import sys
import json
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'aegis_backend.settings')
os.environ["DJANGO_ALLOW_ASYNC_UNSAFE"] = "true"

import django
django.setup()

from django.core.asgi import get_asgi_application
from aegis_core import telemetry

django_http_app = get_asgi_application()

class AsgiWsWrapper:
    def __init__(self, send_func):
        self._send = send_func

    async def send_text(self, text: str):
        await self._send({
            "type": "websocket.send",
            "text": text
        })

async def websocket_handler(scope, receive, send):
    # Accept the websocket connection
    await send({"type": "websocket.accept"})
    
    ws_client = AsgiWsWrapper(send)
    telemetry.manager.add(ws_client)
    telemetry.start_telemetry_thread()

    # Immediately push latest cached telemetry snapshot on connect
    snapshot = telemetry.get_latest_snapshot()
    if snapshot:
        try:
            await ws_client.send_text(json.dumps(snapshot))
        except Exception:
            pass

    try:
        while True:
            message = await receive()
            msg_type = message.get("type")
            if msg_type == "websocket.disconnect":
                break
            elif msg_type == "websocket.receive":
                # Heartbeat or client ping
                pass
    except Exception:
        pass
    finally:
        telemetry.manager.remove(ws_client)

async def application(scope, receive, send):
    scope_type = scope.get("type")
    if scope_type == "http":
        await django_http_app(scope, receive, send)
    elif scope_type == "websocket":
        await websocket_handler(scope, receive, send)
    elif scope_type == "lifespan":
        # Handle lifespan startup and shutdown
        while True:
            message = await receive()
            if message["type"] == "lifespan.startup":
                telemetry.start_telemetry_thread()
                await send({"type": "lifespan.startup.complete"})
            elif message["type"] == "lifespan.shutdown":
                await send({"type": "lifespan.shutdown.complete"})
                return
    else:
        await django_http_app(scope, receive, send)
