import os
from datetime import datetime
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.backends import default_backend
from cryptography.fernet import Fernet

ASCII_BANNER = r"""
  _____   _____           _______ ____   ____  _      
 |  __ \ / ____|  /\     |__   __/ __ \ / __ \| |     
 | |__) | (___   /  \       | | | |  | | |  | | |     
 |  _  / \___ \ / /\ \      | | | |  | | |  | | |     
 | | \ \ ____) / ____ \     | | | |__| | |__| | |____ 
 |_|  \_\_____/_/    \_\    |_|  \____/ \____/|______|
"""

def clean_path(raw_path):
    return raw_path.strip().strip('"').strip("'")

def resolve_path(raw_path):
    script_dir = os.path.dirname(os.path.abspath(__file__))
    cleaned = clean_path(raw_path)
    if os.path.isabs(cleaned):
        return cleaned
    return os.path.join(script_dir, cleaned)

def generate_rsa_keys():
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )
    public_key = private_key.public_key()
    return private_key, public_key

def save_rsa_key(key, key_type="private", timestamp=None):
    if timestamp is None:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    script_dir = os.path.dirname(os.path.abspath(__file__))
    key_dir = os.path.join(script_dir, "keys", timestamp)
    os.makedirs(key_dir, exist_ok=True)
    if key_type == "private":
        filename = f"private_key_{timestamp}.pem"
        pem = key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption()
        )
        pem = pem.replace(b"-----BEGIN RSA PRIVATE KEY-----", b"-----BEGIN RSA PRIVATE KEY-----")
        pem = pem.replace(b"-----END RSA PRIVATE KEY-----", b"-----END RSA PRIVATE KEY-----")
    else:
        filename = f"public_key_{timestamp}.pem"
        pem = key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.PKCS1
        )
        pem = pem.replace(b"-----BEGIN RSA PUBLIC KEY-----", b"-----BEGIN RSA PUBLIC KEY-----")
        pem = pem.replace(b"-----END RSA PUBLIC KEY-----", b"-----END RSA PUBLIC KEY-----")
    full_path = os.path.join(key_dir, filename)
    with open(full_path, 'wb') as f:
        f.write(pem)
    return os.path.relpath(full_path, script_dir)

def load_rsa_key(path, key_type="public"):
    full_path = resolve_path(path)
    try:
        with open(full_path, 'rb') as f:
            pem_data = f.read()
        if key_type == "public":
            return serialization.load_pem_public_key(pem_data, backend=default_backend())
        else:
            return serialization.load_pem_private_key(pem_data, password=None, backend=default_backend())
    except Exception as e:
        print(f"Error loading key: {e}")
        return None

def encrypt_file_rsa(filename, public_key):
    file_path = resolve_path(filename)
    if not os.path.exists(file_path):
        print("Error: File not found.")
        return None
    try:
        aes_key = Fernet.generate_key()
        f = Fernet(aes_key)
        with open(file_path, 'rb') as original_file:
            original_data = original_file.read()
        encrypted_data_aes = f.encrypt(original_data)
        encrypted_aes_key = public_key.encrypt(
            aes_key,
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
        )
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        script_dir = os.path.dirname(os.path.abspath(__file__))
        enc_dir = os.path.join(script_dir, "encrypted", timestamp)
        os.makedirs(enc_dir, exist_ok=True)
        encrypted_filename = os.path.basename(file_path)
        full_path = os.path.join(enc_dir, encrypted_filename)
        with open(full_path, 'wb') as enc_file:
            enc_file.write(len(encrypted_aes_key).to_bytes(4, 'big'))
            enc_file.write(encrypted_aes_key)
            enc_file.write(encrypted_data_aes)
        return os.path.relpath(full_path, script_dir)
    except Exception as e:
        print(f"Error encrypting file: {e}")
        return None

def decrypt_file_rsa(filename_enc, private_key, key_name=""):
    file_path_enc = resolve_path(filename_enc)
    if not os.path.exists(file_path_enc):
        print("Error: File not found.")
        return None
    try:
        with open(file_path_enc, 'rb') as enc_file:
            len_key = int.from_bytes(enc_file.read(4), 'big')
            encrypted_aes_key = enc_file.read(len_key)
            encrypted_data_aes = enc_file.read()
        aes_key = private_key.decrypt(
            encrypted_aes_key,
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
        )
        f = Fernet(aes_key)
        decrypted_data = f.decrypt(encrypted_data_aes)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        script_dir = os.path.dirname(os.path.abspath(__file__))
        dec_dir = os.path.join(script_dir, "decrypted", timestamp)
        os.makedirs(dec_dir, exist_ok=True)
        decrypted_filename = os.path.basename(file_path_enc)
        full_path = os.path.join(dec_dir, decrypted_filename)
        with open(full_path, 'wb') as dec_file:
            dec_file.write(decrypted_data)
        return os.path.relpath(full_path, script_dir)
    except Exception:
        print(f"Error: File '{filename_enc}' cannot be decrypted with key '{key_name}' (wrong key or corrupted file).")
        return None

def encryption_menu():
    filename = input("Filename: ")
    key_name = input("Public key file: ")
    pub = load_rsa_key(key_name, "public")
    if pub:
        res = encrypt_file_rsa(filename, pub)
        if res:
            print(f"Saved as: {res}")

def decryption_menu():
    filename = input("Filename: ")
    key_name = input("Private key file: ")
    priv = load_rsa_key(key_name, "private")
    if priv:
        res = decrypt_file_rsa(filename, priv, key_name)
        if res:
            print(f"Decrypted to file: {res}")

def main_menu():
    while True:
        print(f"\n{ASCII_BANNER}\n1. Generate keys\n2. Encrypt\n3. Decrypt\n4. Exit")
        choice = input("> ")
        if choice == "1":
            priv, pub = generate_rsa_keys()
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            print(f"Saved: {save_rsa_key(priv, 'private', timestamp)}")
            print(f"Saved: {save_rsa_key(pub, 'public', timestamp)}")
        elif choice == "2":
            encryption_menu()
        elif choice == "3":
            decryption_menu()
        elif choice == "4":
            break

if __name__ == "__main__":
    main_menu()