from flask import Flask, render_template, request, send_from_directory
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from PIL import Image
import stepic
import base64
import os

app = Flask(__name__)

# Define the fixed sender_files directory inside the project
SENDER_FILES_FOLDER = "sender_files"
os.makedirs(SENDER_FILES_FOLDER, exist_ok=True)  # Ensure the folder exists

# Allowed image formats
ALLOWED_EXTENSIONS = {"jpg", "jpeg", "png"}

def allowed_file(filename):
    """ Checks if the uploaded file has a valid image extension. """
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS

def derive_key(password: bytes) -> bytes:
    """ Derives a 256-bit encryption key using HKDF. """
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"encryption key"
    ).derive(password)

def encrypt_data(data: bytes, password: bytes) -> tuple[bytes, str]:
    """ Encrypts data using AES-GCM. """
    derived_key = derive_key(password)
    iv = os.urandom(12)
    cipher = Cipher(algorithms.AES(derived_key), modes.GCM(iv))
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(data) + encryptor.finalize()
    tag = encryptor.tag

    # Package IV, Tag, and Ciphertext
    encrypted_package = iv + tag + ciphertext

    # Compute Hash for Integrity
    digest = hashes.Hash(hashes.SHA3_256())
    digest.update(encrypted_package)
    hash_value = digest.finalize().hex()

    return base64.b64encode(encrypted_package), hash_value

@app.route("/", methods=["GET", "POST"])
def index():
    if request.method == "POST":
        cover_image = request.files.get("cover_image")
        password = request.form.get("password").encode()
        message = request.form.get("message", "").strip()
        document = request.files.get("document")

        # Validate cover image and password
        if not cover_image or not password:
            return "Error: Cover image and password are required!", 400
        
        # Check if the uploaded file has an allowed extension
        if not allowed_file(cover_image.filename):
            return "Error: Only JPG, JPEG, and PNG files are allowed!", 400

        # Save the uploaded cover image
        cover_image_path = os.path.join(SENDER_FILES_FOLDER, "cover_image.png")
        cover_image.save(cover_image_path)

        # Process the secret message or document
        if document:
            file_extension = "document"
            file_data = base64.b64encode(document.read())  # Keep as bytes, remove extra encoding
        elif message:
            file_extension = "text"
            file_data = message.encode("utf-8")
        else:
            return "Error: Enter a message or upload a document!", 400

        # Save file type in file_type.txt
        file_type_path = os.path.join(SENDER_FILES_FOLDER, "file_type.txt")
        with open(file_type_path, "w") as f:
            f.write(file_extension)

        # Encrypt the data
        encrypted_data, hash_value = encrypt_data(file_data, password)

        try:
            image = Image.open(cover_image_path).convert("RGB")
            encoded_image = stepic.encode(image, encrypted_data)  # Pass bytes directly without decoding

            # Save Encrypted Image
            encrypted_image_path = os.path.join(SENDER_FILES_FOLDER, "encoded_image.png")
            encoded_image.save(encrypted_image_path)

            # Save Compressed Image
            compressed_image_path = os.path.join(SENDER_FILES_FOLDER, "encoded_image_compressed.jpg")
            encoded_image.save(compressed_image_path, "JPEG", quality=50)

            # Save Hash File
            hash_file_path = os.path.join(SENDER_FILES_FOLDER, "encoded_image.hash")
            with open(hash_file_path, "w") as hash_file:
                hash_file.write(hash_value)

            return render_template("result.html", 
                                   image_path=encrypted_image_path, 
                                   compressed_path=compressed_image_path, 
                                   hash_path=hash_file_path,
                                   file_type_path=file_type_path)
        except Exception as e:
            return f"Error embedding message: {e}", 500

    return render_template("index.html")

@app.route("/download/<filename>")
def download_file(filename: str):
    """ Allows users to download files from the sender_files folder. """
    return send_from_directory(SENDER_FILES_FOLDER, filename, as_attachment=True)

if __name__ == "__main__":
    app.run(debug=True)