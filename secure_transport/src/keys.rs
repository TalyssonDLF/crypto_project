use rand::rngs::OsRng;
use rsa::{RsaPrivateKey, RsaPublicKey};

const RSA_KEY_BITS: usize = 2048;

pub struct RecipientKeys {
    pub public_key: RsaPublicKey,
    pub private_key: RsaPrivateKey,
}

impl RecipientKeys {
    pub fn generate() -> Self {
        println!("Gerando par de chaves RSA-2048...");
        println!("(Pode levar alguns segundos)\n");

        let private_key =
            RsaPrivateKey::new(&mut OsRng, RSA_KEY_BITS)
                .expect("Falha ao gerar chave RSA");

        let public_key = RsaPublicKey::from(&private_key);

        Self {
            public_key,
            private_key,
        }
    }
}