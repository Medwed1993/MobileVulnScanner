from pydantic import BaseModel


class User(BaseModel):
    id: int
    role: str  # "specialist" | "management"
    email: str
