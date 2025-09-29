from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
import base64


#CRIPTOGRAFIA SIMÉTRICA (FERNET - AES)

print("=== Criptografia Simétrica (Fernet/AES) ===")

# Geração da chave simétrica
chave_simetrica = Fernet.generate_key()
fernet = Fernet(chave_simetrica)

# Mensagem a ser cifrada
mensagem_simetrica = b"Dados confidenciais do cliente"

# Cifrar a mensagem
cifrado_sim = fernet.encrypt(mensagem_simetrica)

# Decifrar a mensagem
decifrado_sim = fernet.decrypt(cifrado_sim)

# Exibição dos resultados
print(f"Chave simétrica (base64): {chave_simetrica.decode()}")
print(f"Mensagem original: {mensagem_simetrica.decode()}")
print(f"Mensagem cifrada: {cifrado_sim.decode()}")
print(f"Mensagem decifrada: {decifrado_sim.decode()}\n")


#CRIPTOGRAFIA ASSIMÉTRICA (RSA)

print("=== Criptografia Assimétrica (RSA) ===")
# Geração do par de chaves
chave_privada = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048,
)
chave_publica = chave_privada.public_key()
mensagem_assimetrica = b"Mensagem secreta do cliente para a empresa"
cifrado_assim = chave_publica.encrypt(
    mensagem_assimetrica,
    padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None
    )
)
# Decifrar com a chave privada
decifrado_assim = chave_privada.decrypt(
    cifrado_assim,
    padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None
    )
)
# Exportar chave pública em PEM (poderia ser compartilhada com o cliente)
chave_publica_pem = chave_publica.public_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PublicFormat.SubjectPublicKeyInfo
)
# Exibição dos resultados
print(f"Chave pública (PEM):\n{chave_publica_pem.decode()}")
print(f"Mensagem original: {mensagem_assimetrica.decode()}")
print(f"Mensagem cifrada (base64): {base64.b64encode(cifrado_assim).decode()}")
print(f"Mensagem decifrada: {decifrado_assim.decode()}")
