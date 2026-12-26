from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import router
from app.core.config import FRONTEND_ORIGIN

app = FastAPI(
    title="Portable Network Lab API",
    version="0.1.0",
    description="Backend API for the Portable Network Lab desktop application.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[FRONTEND_ORIGIN],
    allow_methods=["GET"],
    allow_headers=["*"],
)

app.include_router(router, prefix="/api")
