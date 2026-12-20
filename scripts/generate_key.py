"""Print a new random AES-256 key (base64). Store it outside the repo and the database."""
import base64
import secrets

print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())
