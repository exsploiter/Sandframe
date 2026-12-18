"""Sandframe — FastAPI application entry point."""

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from sandframe.models.database import init_db

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)

app = FastAPI(
    title="Sandframe",
    description="Automated Malware Analysis Sandbox — REST API",
    version="1.0.0",
)

@app.on_event("startup")
async def startup_event():
    await init_db()
    logging.info("Sandframe database initialized")

# CORS for dashboard
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://localhost:3000", "http://127.0.0.1:5173", "http://127.0.0.1:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Register routers
from sandframe.api.auth import router as auth_router
from sandframe.api.samples import router as samples_router
from sandframe.api.jobs import router as jobs_router
from sandframe.api.reports import router as reports_router
from sandframe.api.stats import router as stats_router
from sandframe.api.settings import router as settings_router

app.include_router(auth_router)
app.include_router(samples_router)
app.include_router(jobs_router)
app.include_router(reports_router)
app.include_router(stats_router)
app.include_router(settings_router)


@app.get("/")
async def root():
    return {"name": "Sandframe", "version": "1.0.0", "status": "operational"}


@app.get("/health")
async def health():
    return {"status": "ok"}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("sandframe.main:app", host="127.0.0.1", port=8000, reload=True)
