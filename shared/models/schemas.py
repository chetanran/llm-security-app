from pydantic import BaseModel, Field


class ChatRequest(BaseModel):
    user_input: str = Field(..., min_length=1, max_length=4000)


class ChatResponse(BaseModel):
    output: str
    secure_mode: bool
    mitigations_applied: list[str] = []
    attack_detected: bool = False
