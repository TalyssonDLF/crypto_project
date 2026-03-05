mod keys;
mod crypto;
mod signature;

use keys::RecipientKeys;
use crypto::{encrypt_document, decrypt_document};
use signature::{SenderKeys, sign_envelope, verify_package};
use std::fs;

fn main() {
    println!("=== Módulo 2+3 — Transporte Seguro + Assinatura ===\n");

    // 1. Gerar chaves
    let bob = RecipientKeys::generate();
    let alice = SenderKeys::generate();
    println!("Chaves de Alice e Bob geradas.\n");

    // 2. Documento
    let documento = b"CONTRATO CONFIDENCIAL
Partes: Alice Corp e Bob Industries
Valor: R$ 1.500.000,00
Data: 2025-01-15
Este documento e de acesso restrito.";

    // 3. Alice cifra
    println!("Alice cifrando documento...");
    let envelope = encrypt_document(documento, "contrato.pdf", &bob.public_key);
    let envelope_json = serde_json::to_string(&envelope)
        .expect("Falha ao serializar");

    // 4. Alice assina o envelope cifrado
    println!("Alice assinando envelope...\n");
    let package = sign_envelope(&envelope_json, &alice.signing_key, "Alice");

    // Salvar pacote final
    let package_json = serde_json::to_string_pretty(&package)
        .expect("Falha ao serializar pacote");
    fs::write("pacote_assinado.json", &package_json)
        .expect("Falha ao salvar");
    println!("Pacote assinado salvo em: pacote_assinado.json\n");

    // 5. Bob verifica ANTES de decifrar
    println!("Bob verificando pacote...");
    let result = verify_package(&package, &alice.verifying_key);

    println!("  Assinatura Ed25519: {}", if result.signature_valid { "✅ VÁLIDA" } else { "❌ INVÁLIDA" });
    println!("  HMAC-SHA256:        {}", if result.hmac_valid { "✅ VÁLIDO" } else { "❌ INVÁLIDO" });
    println!("  Remetente:          {}", if result.sender_confirmed { "✅ ALICE CONFIRMADA" } else { "❌ NÃO RECONHECIDO" });

    if !result.signature_valid || !result.hmac_valid {
        println!("\nPacote rejeitado — não é seguro prosseguir.");
        return;
    }

    // 6. Bob decifra
    println!("\nBob decifrando documento...");
    let envelope_recebido: crypto::EncryptedEnvelope = serde_json::from_str(&package.envelope_json)
        .expect("Falha ao deserializar envelope");

    match decrypt_document(&envelope_recebido, &bob.private_key) {
        Ok(plaintext) => {
            println!("\nDocumento recuperado:\n");
            println!("{}\n", String::from_utf8(plaintext).unwrap());
            println!("Integridade: OK — hash verificado");
        }
        Err(e) => println!("ERRO: {}", e),
    }
}