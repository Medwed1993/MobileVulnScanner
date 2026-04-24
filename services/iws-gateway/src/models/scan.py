from pydantic import BaseModel


class ScanRequest(BaseModel):
    apk_hash: str
    masvs_level: str = "L1"
    approach: str = "BlackBox"
