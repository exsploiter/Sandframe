"""Supabase Storage access with the secret key (download + delete of uploaded samples)."""

from __future__ import annotations

from urllib.parse import quote

import httpx

from sandframe import settings


def _headers() -> dict[str, str]:
    return {"Authorization": f"Bearer {settings.SUPABASE_SECRET_KEY}", "apikey": settings.SUPABASE_SECRET_KEY}


async def download(path: str, max_bytes: int) -> bytes:
    url = f"{settings.SUPABASE_URL}/storage/v1/object/{settings.STORAGE_BUCKET}/{quote(path)}"
    async with httpx.AsyncClient(timeout=60) as c:
        async with c.stream("GET", url, headers=_headers()) as r:
            if r.status_code == 404 or r.status_code == 400:
                raise FileNotFoundError(path)
            r.raise_for_status()
            buf = bytearray()
            async for chunk in r.aiter_bytes():
                buf.extend(chunk)
                if len(buf) > max_bytes:
                    raise ValueError(f"sample is larger than {max_bytes // (1024 * 1024)} MB")
            return bytes(buf)


async def delete(path: str) -> None:
    url = f"{settings.SUPABASE_URL}/storage/v1/object/{settings.STORAGE_BUCKET}"
    async with httpx.AsyncClient(timeout=20) as c:
        await c.request("DELETE", url, headers=_headers(), json={"prefixes": [path]})


async def object_size(path: str) -> int | None:
    url = f"{settings.SUPABASE_URL}/storage/v1/object/info/{settings.STORAGE_BUCKET}/{quote(path)}"
    async with httpx.AsyncClient(timeout=15) as c:
        r = await c.get(url, headers=_headers())
    if r.status_code != 200:
        return None
    j = r.json()
    return j.get("size") or (j.get("metadata") or {}).get("size")


async def upload(path: str, data: bytes, content_type: str = "application/octet-stream") -> None:
    url = f"{settings.SUPABASE_URL}/storage/v1/object/{settings.STORAGE_BUCKET}/{quote(path)}"
    async with httpx.AsyncClient(timeout=120) as c:
        r = await c.post(url, headers={**_headers(), "content-type": content_type, "x-upsert": "true"}, content=data)
        r.raise_for_status()
