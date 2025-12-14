from flask import Flask, render_template, request, send_from_directory
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from PIL import Image
import stepic
import base64
import os
import binascii

app = Flask(__name__)

# Define folders
SENDER_FILES_FOLDER = "sender_files"
RECEIVER_FILES_FOLDER = "receiver_folder"
os.makedirs(RECEIVER_FILES_FOLDER, exist_ok=True)

def derive_key(password):
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"encryption key"
    ).derive(password.encode())

@app.route("/", methods=["GET"])
def index():
    return render_template("indexr.html")

@app.route("/decrypt", methods=["POST"])
def decrypt():
    password = request.form.get("password")
    if not password:
        return "Error: Password is required!", 400

    # File paths
    encoded_image_path = os.path.join(SENDER_FILES_FOLDER, "encoded_image.png")
    hash_file_path = os.path.join(SENDER_FILES_FOLDER, "encoded_image.hash")
    compressed_image_path = os.path.join(SENDER_FILES_FOLDER, "encoded_image_compressed.jpg")
    file_type_path = os.path.join(SENDER_FILES_FOLDER, "file_type.txt")

    # Check required files
    if not all(os.path.exists(path) for path in [encoded_image_path, hash_file_path, file_type_path]):
        return "Error: Required files are missing!", 400

    # Read file type
    with open(file_type_path, "r") as type_file:
        file_type = type_file.read().strip()

    # Decompress image if needed
    if os.path.exists(compressed_image_path):
        try:
            decompressed_image_path = os.path.join(RECEIVER_FILES_FOLDER, "encoded_image_decompressed.png")
            compressed_image = Image.open(compressed_image_path)
            compressed_image.save(decompressed_image_path, "PNG")
        except Exception as e:
            return f"Error during decompression: {e}", 500

    # Extract encrypted message from image
    try:
        extracted_message = stepic.decode(Image.open(encoded_image_path))
        retrieved_ciphertext = base64.b64decode(extracted_message)
    except Exception as e:
        return f"Error extracting or decoding message: {e}", 500

    # Verify hash
    digest = hashes.Hash(hashes.SHA3_256())
    digest.update(retrieved_ciphertext)
    verification_hash = digest.finalize()
    with open(hash_file_path, "r") as hash_file:
        saved_hash_value = bytes.fromhex(hash_file.read())

    if verification_hash != saved_hash_value:
        return "Error: Integrity verification failed!", 400

    # Derive key
    derived_key = derive_key(password)

    # Extract IV, Tag, Ciphertext
    iv, tag, ciphertext = retrieved_ciphertext[:12], retrieved_ciphertext[12:28], retrieved_ciphertext[28:]

    # AES Decryption
    try:
        cipher = Cipher(algorithms.AES(derived_key), modes.GCM(iv, tag))
        decryptor = cipher.decryptor()
        decrypted_message = decryptor.update(ciphertext) + decryptor.finalize()
    except Exception as e:
        return f"Decryption failed! Error: {e}", 500

    # Process based on file type
    if file_type == "text":
        try:
            secret_message = decrypted_message.decode("utf-8")
            secret_message_path = os.path.join(RECEIVER_FILES_FOLDER, "decrypted_message.txt")
            with open(secret_message_path, "w") as file:
                file.write(secret_message)
            return render_template("resultr.html", decrypted_text=secret_message, decrypted_file=os.path.basename(secret_message_path))
        except UnicodeDecodeError:
            return "Error: Failed to decode UTF-8 text!", 500

    elif file_type == "document":
        try:
            decrypted_file_path = os.path.join(RECEIVER_FILES_FOLDER, "decrypted_document.pdf")
            
            # Ensure the file is not open
            if os.path.exists(decrypted_file_path):
                os.remove(decrypted_file_path)  # Delete before writing
            
            with open(decrypted_file_path, "wb") as file:
                file.write(base64.b64decode(decrypted_message))

            return render_template("resultr.html", decrypted_file=os.path.basename(decrypted_file_path))
        
        except PermissionError:
            return "Error: Permission denied while saving the decrypted document. Close the file and try again.", 500
        except binascii.Error:
            return "Error: Base64 decoding failed, incorrect padding!", 500
    else:
        decrypted_file_path = os.path.join(RECEIVER_FILES_FOLDER, "decrypted_output.bin")
        with open(decrypted_file_path, "wb") as file:
            file.write(decrypted_message)
        return render_template("resultr.html", decrypted_file=os.path.basename(decrypted_file_path))

@app.route("/download/<filename>")
def download_file(filename):
    return send_from_directory(RECEIVER_FILES_FOLDER, filename, as_attachment=True)

if __name__ == "__main__":
    app.run(debug=True, port=5001)