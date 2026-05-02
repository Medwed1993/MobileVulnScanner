"""MobSF API wrapper — upload, static/dynamic analysis."""
import requests
from requests_toolbelt.multipart.encoder import MultipartEncoder


class MobSFScanner:
    def __init__(self, server: str, api_key: str) -> None:
        self.server = server.rstrip("/")
        self.api_key = api_key
        self.headers = {"Authorization": api_key, "X-Mobsf-Api-Key": api_key}

    def upload(self, file_path: str) -> dict:
        multipart = MultipartEncoder(
            fields={"file": (file_path, open(file_path, "rb"), "application/octet-stream")}
        )
        resp = requests.post(
            f"{self.server}/api/v1/upload",
            data=multipart,
            headers={**self.headers, "Content-Type": multipart.content_type},
        )
        resp.raise_for_status()
        return resp.json()

    def scan(self, file_hash: str, file_name: str, scan_type: str = "apk") -> dict:
        resp = requests.post(
            f"{self.server}/api/v1/scan",
            data={"hash": file_hash, "file_name": file_name, "scan_type": scan_type},
            headers=self.headers,
        )
        resp.raise_for_status()
        return resp.json()

    def report_json(self, file_hash: str) -> dict:
        resp = requests.post(
            f"{self.server}/api/v1/report_json",
            data={"hash": file_hash},
            headers=self.headers,
        )
        resp.raise_for_status()
        return resp.json()
