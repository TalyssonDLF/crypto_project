use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

pub struct SenderKeys {
    pub signing_key: SigningKey,
    pub verifying_key: VerifyingKey,
}

impl SenderKeys {
    pub fn generate() -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        let verifying_key = signing_key.verifying_key();
        Self {
            signing_key,
            verifying_key,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SignedPackage {
    pub envelope_json: String,
    pub hmac: String,
    pub signature: String,
    pub sender_verifying_key: String,
    pub sender_id: String,
}

pub fn sign_envelope(
    envelope_json: &str,
    signing_key: &SigningKey,
    sender_id: &str,
) -> SignedPackage {
    // 1. Calcular HMAC-SHA256 do envelope
    let hmac_key = signing_key.verifying_key().to_bytes();
    let hmac_key = &hmac_key[..32];
    let mut mac = HmacSha256::new_from_slice(hmac_key)
        .expect("HMAC init falhou");
    mac.update(envelope_json.as_bytes());
    let hmac_result = mac.finalize().into_bytes();
    let hmac_b64 = B64.encode(hmac_result);

    // 2. Assinar o HMAC com Ed25519
    let signature: Signature = signing_key.sign(hmac_b64.as_bytes());
    let signature_b64 = B64.encode(signature.to_bytes());

    let verifying_key_b64 = B64.encode(signing_key.verifying_key().to_bytes());

    SignedPackage {
        envelope_json: envelope_json.to_string(),
        hmac: hmac_b64,
        signature: signature_b64,
        sender_verifying_key: verifying_key_b64,
        sender_id: sender_id.to_string(),
    }
}

#[derive(Debug)]
pub struct VerificationResult {
    pub hmac_valid: bool,
    pub signature_valid: bool,
    pub sender_confirmed: bool,
}

pub fn verify_package(
    package: &SignedPackage,
    expected_verifying_key: &VerifyingKey,
) -> VerificationResult {
    // 1. Verificar se a chave declarada é a esperada
    let declared_key_bytes = match B64.decode(&package.sender_verifying_key) {
        Ok(b) => b,
        Err(_) => return VerificationResult {
            hmac_valid: false,
            signature_valid: false,
            sender_confirmed: false,
        },
    };

    let sender_confirmed = declared_key_bytes == expected_verifying_key.to_bytes().as_slice();

    // 2. Verificar assinatura Ed25519
    let verifying_key = match VerifyingKey::from_bytes(
        declared_key_bytes.as_slice().try_into().unwrap_or(&[0u8; 32])
    ) {
        Ok(k) => k,
        Err(_) => return VerificationResult {
            hmac_valid: false,
            signature_valid: false,
            sender_confirmed,
        },
    };

    let sig_bytes = match B64.decode(&package.signature) {
        Ok(b) => b,
        Err(_) => return VerificationResult {
            hmac_valid: false,
            signature_valid: false,
            sender_confirmed,
        },
    };

    let sig_array: [u8; 64] = match sig_bytes.as_slice().try_into() {
        Ok(a) => a,
        Err(_) => return VerificationResult {
            hmac_valid: false,
            signature_valid: false,
            sender_confirmed,
        },
    };
    let signature = Signature::from_bytes(&sig_array);

    let signature_valid = verifying_key
        .verify(package.hmac.as_bytes(), &signature)
        .is_ok();

    // 3. Verificar HMAC
    let hmac_key = &declared_key_bytes[..32.min(declared_key_bytes.len())];
    let mut mac = HmacSha256::new_from_slice(hmac_key)
        .unwrap_or_else(|_| HmacSha256::new_from_slice(&[0u8; 32]).unwrap());
    mac.update(package.envelope_json.as_bytes());
    let expected_hmac = B64.encode(mac.finalize().into_bytes());
    let hmac_valid = expected_hmac == package.hmac;

    VerificationResult {
        hmac_valid,
        signature_valid,
        sender_confirmed,
    }
}

