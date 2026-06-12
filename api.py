from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from typing import List
import time

# Import your custom engine
from pii_guard import PIIGuard

app = FastAPI(title="PCI-DSS Redaction API")
guard = None

@app.on_event("startup")
async def load_engine():
    global guard
    print("Initializing PIIGuard NLP Models...")
    guard = PIIGuard()
    print("PIIGuard API is live and ready.")

# Define what the incoming request looks like
class BatchRequest(BaseModel):
    transaction_id: str
    log_lines: List[str]

# Define what the API sends back
class BatchResponse(BaseModel):
    transaction_id: str
    redacted_lines: List[str]
    entities_detected: List[str]
    processing_time_ms: float

@app.post("/redact", response_model=BatchResponse)
def redact_batch(request: BatchRequest):
    if not guard:
        raise HTTPException(status_code=503, detail="Engine not initialized")

    start_time = time.time()
    redacted = []
    all_entities = set()

    # Process the batch
    for line in request.log_lines:
        clean_line, entities = guard.redact(line)
        redacted.append(clean_line)
        all_entities.update(entities)

    return {
        "transaction_id": request.transaction_id,
        "redacted_lines": redacted,
        "entities_detected": list(all_entities),
        "processing_time_ms": (time.time() - start_time) * 1000
    }