import json
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse
from reporting.pack import incident_pack
from risk.scanner import scan
from verify.provider import enrich

router = APIRouter()


@router.post("/scan")
async def scan_message(request: Request) -> JSONResponse:
    if request.headers.get("content-type", "").split(";")[0] != "application/json":
        raise HTTPException(415, "Send a JSON message.")
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > 32768:
            raise HTTPException(413, "Shorten the message and retry.")
        body.extend(chunk)
    try:
        payload = json.loads(body)
    except (ValueError, UnicodeError, RecursionError):
        raise HTTPException(400, "Send valid JSON.") from None
    message = payload.get("message") if isinstance(payload, dict) else None
    if not isinstance(message, str) or not message.strip() or len(message) > 8000:
        raise HTTPException(422, "Enter a message between 1 and 8000 characters.")
    result = enrich(scan(message))
    result["incident_pack"] = incident_pack(result["flags"])
    return JSONResponse(result, headers={"Cache-Control": "no-store"})
