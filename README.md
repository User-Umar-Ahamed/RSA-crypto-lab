# 🔐 RSA Crypto Lab  
### 🧪 Secure Encryption & Decryption System (Python)  
### 👨‍💻 Developed by Umar Ahamed  

---

## 📌 Overview  

**RSA Crypto Lab** is a Python-based cryptographic project that demonstrates the full implementation of the **RSA (Rivest–Shamir–Adleman) algorithm** for secure communication.  

This project showcases real-world encryption workflows including **key generation, secure file transfer, encryption/decryption, and integrity verification using SHA-256**.

---

## 🎯 Project Objective  

- Implement RSA public-key cryptography in Python  
- Demonstrate secure communication between users  
- Validate encryption correctness and data integrity  
- Apply RSA in a real-world organizational scenario  

---

## 🚀 Features  

✨ **Core Functionalities**  
- 🔑 RSA Key Pair Generation (Public & Private Keys)  
- 🔐 Secure Encryption using Public Key  
- 🔓 Decryption using Private Key  
- 🧾 SHA-256 Hash Verification for Integrity  
- 🔄 Base64 & Hexadecimal Encoding Support  

📂 **File Support**  
- 📄 Text Files  
- 📦 ZIP Files  
- 📑 PDF Files  

📊 **Advanced Features**  
- 🧑‍🤝‍🧑 Multi-user simulation (Sender & Receiver)  
- 📝 Structured logging system  
- 🔍 Key fingerprint validation  
- ⚙️ Automatic chunking for large files  

---

## 🧠 How RSA Works  

RSA is an **asymmetric encryption algorithm** that uses two keys:

- 🔓 **Public Key (e, n)** → Used for encryption  
- 🔐 **Private Key (d, n)** → Used for decryption  

📌 Workflow:
1. Generate two large prime numbers  
2. Create public & private keys  
3. Encrypt data using public key  
4. Decrypt using private key  
5. Verify integrity using SHA-256  

---

## 🧪 Example Workflow  

👤 **User01 (Sender)**  
➡️ Encrypts file using User02's public key  

📡 **Transmission**  
➡️ Encrypted data sent securely  

👤 **User02 (Receiver)**  
➡️ Decrypts using private key  
➡️ Verifies integrity using hash  

---

## 📥 Installation & Usage  

```bash
# Install dependency
pip install pycryptodome

# Run the script
python RSA.py
```

## 📂 Project Structure  

```bash
rsa-crypto-lab/
│── RSA.py
│── README.md
│── examples/
│   └── sample.txt
│── screenshots/
```
## 🧠 Use Cases  

- Quick secure file transfer between users  
- Academic demonstration of cryptography  
- Learning asymmetric encryption concepts  
- Testing encryption workflows  
- Cybersecurity student portfolio project  

---

## 🔐 Security & Transparency  

- ✅ No external services used  
- ✅ Fully local execution  
- ✅ No hidden processes  
- ✅ Uses standard cryptographic libraries  
- ✅ Open-source and auditable  

---

## ⚠️ Important Notes  

- 🔑 Do NOT upload private keys to public repositories  
- 🔐 Use strong key sizes (2048+ bits recommended)  
- ⚠️ This project is for educational purposes  

---

## 📄 License  

This project is licensed under the **MIT License**.  

You are free to use, modify, and distribute it with proper attribution.  

---

## 🧑‍💻 Built By  

**Umar Ahamed**  
🎓 Cybersecurity Student • Sri Lanka  

💡 Passionate about:  

- 🔐 Cryptography  
- 🛡️ Cybersecurity  
- ⚙️ Automation  

🔗 GitHub: https://github.com/User-Umar-Ahamed  
