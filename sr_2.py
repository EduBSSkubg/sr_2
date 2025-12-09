import os
import json
import argparse
from dataclasses import dataclass
from typing import Dict, Optional
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.backends import default_backend

AES_KEY_SIZE = 32
NONCE_SIZE = 12
SALT_SIZE = 16
MASTER_KEY_SIZE = 32


def generate_aes_key() -> bytes:
    return os.urandom(AES_KEY_SIZE)


def encrypt_aes_gcm(key: bytes, plaintext: bytes, associated_data: Optional[bytes] = None) -> bytes:
    nonce = os.urandom(NONCE_SIZE)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data)
    return nonce + ciphertext


def decrypt_aes_gcm(key: bytes, data: bytes, associated_data: Optional[bytes] = None) -> bytes:
    if len(data) < NONCE_SIZE + 16:
        raise ValueError("Неправильні зашифровані дані")
    nonce = data[:NONCE_SIZE]
    ciphertext_and_tag = data[NONCE_SIZE:]
    aesgcm = AESGCM(key)
    plaintext = aesgcm.decrypt(nonce, ciphertext_and_tag, associated_data)
    return plaintext


@dataclass
class KeyRecord:
    key_id: str
    key: bytes
    is_current: bool = False


class KeyManager:
    def __init__(self, password: str, keystore_file: str = "keystore.bin"):
        self.password = password.encode("utf-8")
        self.keystore_file = keystore_file
        self.salt: Optional[bytes] = None
        self.keys: Dict[str, KeyRecord] = {}
        self._load_or_init()

    def _derive_master_key(self, salt: bytes) -> bytes:
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=MASTER_KEY_SIZE,
            salt=salt,
            iterations=200000,
            backend=default_backend(),
        )
        return kdf.derive(self.password)

    def _load_or_init(self):
        if not os.path.exists(self.keystore_file):
            self.salt = os.urandom(SALT_SIZE)
            self.keys = {}
            self._save_keystore()
            return
        with open(self.keystore_file, "rb") as f:
            raw = f.read()
        if len(raw) < SALT_SIZE + NONCE_SIZE + 16:
            raise ValueError("Файл сховища ключів пошкоджений")
        self.salt = raw[:SALT_SIZE]
        nonce = raw[SALT_SIZE:SALT_SIZE + NONCE_SIZE]
        ciphertext = raw[SALT_SIZE + NONCE_SIZE:]
        master_key = self._derive_master_key(self.salt)
        aesgcm = AESGCM(master_key)
        json_data = aesgcm.decrypt(nonce, ciphertext, None)
        data = json.loads(json_data.decode("utf-8"))
        self.keys = {
            key_id: KeyRecord(
                key_id=key_id,
                key=bytes.fromhex(rec["key"]),
                is_current=rec["is_current"],
            )
            for key_id, rec in data.get("keys", {}).items()
        }

    def _save_keystore(self):
        if self.salt is None:
            self.salt = os.urandom(SALT_SIZE)
        master_key = self._derive_master_key(self.salt)
        aesgcm = AESGCM(master_key)
        data = {
            "keys": {
                key_id: {
                    "key": rec.key.hex(),
                    "is_current": rec.is_current,
                }
                for key_id, rec in self.keys.items()
            }
        }
        json_data = json.dumps(data).encode("utf-8")
        nonce = os.urandom(NONCE_SIZE)
        ciphertext = aesgcm.encrypt(nonce, json_data, None)
        with open(self.keystore_file, "wb") as f:
            f.write(self.salt + nonce + ciphertext)

    def get_current_key(self) -> KeyRecord:
        for rec in self.keys.values():
            if rec.is_current:
                return rec
        return self.rotate_key()

    def get_key(self, key_id: str) -> KeyRecord:
        if key_id not in self.keys:
            raise KeyError(f"Ключ з ідентифікатором {key_id} не знайдено")
        return self.keys[key_id]

    def rotate_key(self) -> KeyRecord:
        key_id = f"k{len(self.keys) + 1}"
        new_key = generate_aes_key()
        for rec in self.keys.values():
            rec.is_current = False
        rec = KeyRecord(key_id=key_id, key=new_key, is_current=True)
        self.keys[key_id] = rec
        self._save_keystore()
        return rec

    def list_keys(self):
        return list(self.keys.values())


def encrypt_file(password: str, input_path: str, output_path: str):
    km = KeyManager(password)
    key_record = km.get_current_key()
    with open(input_path, "rb") as f:
        plaintext = f.read()
    encrypted = encrypt_aes_gcm(key_record.key, plaintext)
    key_id_bytes = key_record.key_id.encode("utf-8")
    if len(key_id_bytes) > 255:
        raise ValueError("Ідентифікатор ключа надто довгий")
    header = bytes([1, len(key_id_bytes)]) + key_id_bytes
    with open(output_path, "wb") as f:
        f.write(header + encrypted)
    print("Файл успішно зашифровано")


def decrypt_file(password: str, input_path: str, output_path: str):
    km = KeyManager(password)
    with open(input_path, "rb") as f:
        raw = f.read()
    if len(raw) < 2:
        raise ValueError("Неправильний формат зашифрованого файлу")
    version = raw[0]
    key_id_len = raw[1]
    if len(raw) < 2 + key_id_len + NONCE_SIZE + 16:
        raise ValueError("Неправильний формат зашифрованого файлу")
    key_id = raw[2:2 + key_id_len].decode("utf-8")
    ciphertext = raw[2 + key_id_len:]
    if version != 1:
        raise ValueError(f"Непідтримувана версія формату: {version}")
    key_record = km.get_key(key_id)
    plaintext = decrypt_aes_gcm(key_record.key, ciphertext)
    with open(output_path, "wb") as f:
        f.write(plaintext)
    print("Файл успішно розшифровано")


def rotate_key(password: str):
    km = KeyManager(password)
    rec = km.rotate_key()
    print(f"Створено новий ключ з ідентифікатором: {rec.key_id}")


def show_keys(password: str):
    km = KeyManager(password)
    keys = km.list_keys()
    if not keys:
        print("У сховищі ключів немає жодного ключа")
        return
    print("Список ключів у сховищі:")
    for rec in keys:
        status = "поточний" if rec.is_current else "старий"
        print(f"{rec.key_id}: {status}")


def main():
    parser = argparse.ArgumentParser(description="SR_2")
    parser.add_argument("mode", choices=["encrypt", "decrypt", "rotate", "keys"], help="Режим роботи")
    parser.add_argument("--input", dest="input_path", help="Шлях до вхідного файлу")
    parser.add_argument("--output", dest="output_path", help="Шлях до вихідного файлу")
    parser.add_argument("--password", required=True, help="Пароль для доступу до сховища ключів")
    args = parser.parse_args()
    if args.mode in ("encrypt", "decrypt") and (not args.input_path or not args.output_path):
        raise SystemExit("Для режимів encrypt/decrypt необхідно вказати параметри --input та --output")
    if args.mode == "encrypt":
        encrypt_file(args.password, args.input_path, args.output_path)
    elif args.mode == "decrypt":
        decrypt_file(args.password, args.input_path, args.output_path)
    elif args.mode == "rotate":
        rotate_key(args.password)
    elif args.mode == "keys":
        show_keys(args.password)


if __name__ == "__main__":
    main()
