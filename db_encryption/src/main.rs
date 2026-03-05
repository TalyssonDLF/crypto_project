use aes_gcm::{
    aead::{Aead, AeadCore, KeyInit, OsRng},
    Aes256Gcm, Key, Nonce,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use pbkdf2::pbkdf2_hmac;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

const KDF_SALT: &[u8] = b"crypto_project_2025_academico_salt_v1";
const KDF_ITERATIONS: u32 = 100_000;

#[derive(Debug, Serialize, Deserialize)]
struct Patient {
    id: Option<i64>,
    nome: String,
    cpf: String,
    diagnostico: String,
    created_at: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct EncryptedField {
    nonce: String,
    ciphertext: String,
}

fn derive_key(password: &str) -> [u8; 32] {
    let mut key = [0u8; 32];
    pbkdf2_hmac::<Sha256>(
        password.as_bytes(),
        KDF_SALT,
        KDF_ITERATIONS,
        &mut key,
    );
    key
}

fn encrypt_field(cipher: &Aes256Gcm, plaintext: &str) -> String {
    let nonce = Aes256Gcm::generate_nonce(&mut OsRng);

    let ciphertext = cipher
        .encrypt(&nonce, plaintext.as_bytes())
        .expect("Falha na cifragem");

    let envelope = EncryptedField {
        nonce: B64.encode(nonce),
        ciphertext: B64.encode(&ciphertext),
    };

    serde_json::to_string(&envelope).expect("Falha na serialização")
}

fn decrypt_field(cipher: &Aes256Gcm, encrypted_json: &str) -> String {
    let envelope: EncryptedField =
        serde_json::from_str(encrypted_json).expect("JSON inválido");

    let nonce_bytes = B64.decode(&envelope.nonce).expect("Nonce inválido");
    let ciphertext = B64.decode(&envelope.ciphertext).expect("Ciphertext inválido");
    let nonce = Nonce::from_slice(&nonce_bytes);

    let plaintext = cipher
        .decrypt(nonce, ciphertext.as_ref())
        .expect("Falha na decifragem — dados adulterados!");

    String::from_utf8(plaintext).expect("UTF-8 inválido")
}

fn init_database(conn: &Connection) {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS patients (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            nome        TEXT NOT NULL,
            cpf         TEXT NOT NULL,
            diagnostico TEXT NOT NULL,
            created_at  DATETIME DEFAULT CURRENT_TIMESTAMP
        );",
    )
    .expect("Falha ao criar tabela");
}

fn insert_patient(conn: &Connection, cipher: &Aes256Gcm, patient: &Patient) {
    let nome_enc = encrypt_field(cipher, &patient.nome);
    let cpf_enc = encrypt_field(cipher, &patient.cpf);
    let diag_enc = encrypt_field(cipher, &patient.diagnostico);

    conn.execute(
        "INSERT INTO patients (nome, cpf, diagnostico) VALUES (?1, ?2, ?3)",
        params![nome_enc, cpf_enc, diag_enc],
    )
    .expect("Falha ao inserir paciente");
}

fn fetch_all_patients(conn: &Connection, cipher: &Aes256Gcm) -> Vec<Patient> {
    let mut stmt = conn
        .prepare("SELECT id, nome, cpf, diagnostico, created_at FROM patients")
        .expect("Falha ao preparar query");

    stmt.query_map([], |row| {
        let nome_enc: String = row.get(1)?;
        let cpf_enc: String = row.get(2)?;
        let diag_enc: String = row.get(3)?;

        Ok((
            row.get::<_, i64>(0)?,
            nome_enc,
            cpf_enc,
            diag_enc,
            row.get::<_, String>(4)?,
        ))
    })
    .expect("Falha na query")
    .map(|r| {
        let (id, nome_enc, cpf_enc, diag_enc, created_at) = r.unwrap();
        Patient {
            id: Some(id),
            nome: decrypt_field(cipher, &nome_enc),
            cpf: decrypt_field(cipher, &cpf_enc),
            diagnostico: decrypt_field(cipher, &diag_enc),
            created_at: Some(created_at),
        }
    })
    .collect()
}

fn main() {
    println!("=== Módulo 1 — Criptografia em Repouso ===\n");

    // 1. Derivar chave
    let senha = "minha_senha_2025";
    let key_bytes = derive_key(senha);
    let key = Key::<Aes256Gcm>::from_slice(&key_bytes);
    let cipher = Aes256Gcm::new(key);

    println!("Chave derivada: {}\n", hex::encode(key_bytes));

    // 2. Criar banco e tabela
    let conn = Connection::open("hospital.db").expect("Falha ao abrir banco");
    init_database(&conn);

    // 3. Inserir pacientes cifrados
    let pacientes = vec![
        Patient {
            id: None,
            nome: "Maria Oliveira".to_string(),
            cpf: "123.456.789-00".to_string(),
            diagnostico: "Hipertensão - CID I10".to_string(),
            created_at: None,
        },
        Patient {
            id: None,
            nome: "João Pereira".to_string(),
            cpf: "987.654.321-11".to_string(),
            diagnostico: "Diabetes tipo 2 - CID E11".to_string(),
            created_at: None,
        },
    ];

    for p in &pacientes {
        insert_patient(&conn, &cipher, p);
        println!("Inserido: {}", p.nome);
    }

    // 4. Recuperar e decifrar
    println!("\n--- Dados recuperados ---");
    let recuperados = fetch_all_patients(&conn, &cipher);

    for p in &recuperados {
        println!("\nPaciente #{}", p.id.unwrap_or(0));
        println!("  Nome:        {}", p.nome);
        println!("  CPF:         {}", p.cpf);
        println!("  Diagnóstico: {}", p.diagnostico);
        println!("  Criado em:   {}", p.created_at.as_deref().unwrap_or("?"));
    }
}