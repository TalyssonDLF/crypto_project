use aes_gcm::{
    aead::{Aead, AeadCore, KeyInit, OsRng},
    Aes256Gcm, Nonce,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use rsa::{oaep::Oaep, RsaPrivateKey, RsaPublicKey};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct EncryptedEnvelope {
    pub version: String,
    pub filename: String,
    pub encrypted_session_key: String,
    pub aes_nonce: String,
    pub ciphertext: String,
    pub original_hash: String,
}

pub fn encrypt_document(
    plaintext: &[u8],
    filename: &str,
    recipient_pub: &RsaPublicKey,
) -> EncryptedEnvelope {
    use sha2::{Digest, Sha256};

    // 1. Hash do documento original
    let mut hasher = Sha256::new();
    hasher.update(plaintext);
    let original_hash = hex::encode(hasher.finalize());

    // 2. Gerar chave de sessão AES aleatória
    let session_key = Aes256Gcm::generate_key(OsRng);

    // 3. Cifrar chave de sessão com RSA público de Bob
    let padding = Oaep::new::<Sha256>();
    let encrypted_session_key = recipient_pub
        .encrypt(&mut rand::rngs::OsRng, padding, &session_key)
        .expect("Falha ao cifrar chave de sessão");

    // 4. Cifrar documento com AES-256-GCM
    let aes_cipher = Aes256Gcm::new(&session_key);
    let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
    let ciphertext = aes_cipher
        .encrypt(&nonce, plaintext)
        .expect("Falha na cifragem AES");

    // 5. Montar envelope
    EncryptedEnvelope {
        version: "1.0".to_string(),
        filename: filename.to_string(),
        encrypted_session_key: B64.encode(&encrypted_session_key),
        aes_nonce: B64.encode(nonce),
        ciphertext: B64.encode(&ciphertext),
        original_hash,
    }
}

pub fn decrypt_document(
    envelope: &EncryptedEnvelope,
    recipient_priv: &RsaPrivateKey,
) -> Result<Vec<u8>, String> {
    use sha2::{Digest, Sha256};

    // 1. Decifrar chave de sessão com RSA privada de Bob
    let encrypted_session_key = B64
        .decode(&envelope.encrypted_session_key)
        .map_err(|e| format!("Erro ao decodificar chave: {e}"))?;

    let padding = Oaep::new::<Sha256>();
    let session_key_bytes = recipient_priv
        .decrypt(padding, &encrypted_session_key)
        .map_err(|e| format!("Erro RSA: {e}"))?;

    // 2. Reconstruir cipher AES com a chave recuperada
    let key = aes_gcm::Key::<Aes256Gcm>::from_slice(&session_key_bytes);
    let aes_cipher = Aes256Gcm::new(key);

    let nonce_bytes = B64
        .decode(&envelope.aes_nonce)
        .map_err(|e| format!("Erro nonce: {e}"))?;
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = B64
        .decode(&envelope.ciphertext)
        .map_err(|e| format!("Erro ciphertext: {e}"))?;

    // 3. Decifrar com AES-GCM
    let plaintext = aes_cipher
        .decrypt(nonce, ciphertext.as_ref())
        .map_err(|_| "ADULTERAÇÃO DETECTADA — AES-GCM rejeitou o dado!".to_string())?;

    // 4. Verificar hash SHA-256
    let mut hasher = Sha256::new();
    hasher.update(&plaintext);
    let recovered_hash = hex::encode(hasher.finalize());

    if recovered_hash != envelope.original_hash {
        return Err(format!(
            "HASH DIVERGENTE!\nEsperado:  {}\nCalculado: {}",
            envelope.original_hash, recovered_hash
        ));
    }

    Ok(plaintext)
}
