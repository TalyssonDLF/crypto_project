# 🔐 Crypto Project

Projeto acadêmico desenvolvido para a disciplina de Criptografia e segurança.  
Implementa criptografia em repouso e em trânsito usando **Rust**, com os mesmos
algoritmos utilizados em sistemas como TLS, PGP e Signal.

---

## 🧩 Estrutura
```
crypto_project/
├── db_encryption/       # Módulo 1 — Criptografia em Repouso
└── secure_transport/    # Módulos 2 e 3 — Transporte Seguro + Assinatura
```

---

## 📦 Módulo 1 — Criptografia em Repouso

Simula um banco de dados hospitalar onde campos sensíveis são cifrados
individualmente antes de serem armazenados no SQLite.

**Algoritmos:**
- `PBKDF2-HMAC-SHA256` — deriva uma chave AES-256 a partir de uma senha (100.000 iterações)
- `AES-256-GCM` — cifra cada campo com nonce único, garantindo confidencialidade e integridade

**Propriedade de segurança:** mesmo com acesso direto ao arquivo `.db`,
os dados são completamente ilegíveis sem a senha mestra.

**Executar:**
```bash
cargo run -p db_encryption
```

---

## 📦 Módulos 2 e 3 — Transporte Seguro + Assinatura Digital

Implementa o envio seguro de qualquer arquivo binário de Alice para Bob,
garantindo confidencialidade, integridade, autenticidade e não-repúdio.

**Algoritmos:**
- `RSA-2048 OAEP` — distribui a chave de sessão de forma assimétrica
- `AES-256-GCM` — cifra o documento (cifra híbrida)
- `HMAC-SHA256` — garante integridade do envelope completo
- `Ed25519` — assinatura digital do remetente

**Padrão adotado:** `Encrypt-then-Sign` — o envelope é cifrado primeiro
e assinado depois. Bob verifica a assinatura **antes** de decifrar,
prevenindo ataques de maleabilidade.

**Executar:**
```bash
cargo run -p secure_transport
```

---

## 🔒 Propriedades de Segurança

| Propriedade | Mecanismo | Algoritmo |
|---|---|---|
| Confidencialidade | Cifra híbrida | AES-256-GCM + RSA-OAEP |
| Integridade | AEAD + MAC | GCM tag + HMAC-SHA256 |
| Autenticidade | Assinatura digital | Ed25519 |
| Não-repúdio | Chave privada única | Ed25519 |
| Dados em repouso | Cifra de campo | AES-256-GCM + PBKDF2 |

---

## ⚔️ Ataques Prevenidos

**Ataque de maleabilidade** — AES-CBC permite alterar o ciphertext sem
detecção. AES-GCM rejeita qualquer dado adulterado via tag de autenticação.

**Two-time pad** — reutilizar o mesmo nonce com a mesma chave expõe o
conteúdo via XOR. Prevenido com nonce aleatório único por operação.

**Força bruta em senhas** — SHA256 direto permite bilhões de tentativas
por segundo. PBKDF2 com 100.000 iterações reduz para ~10.000/segundo.

**Falsificação de identidade** — Ed25519 garante que apenas Alice, com
sua chave privada, consegue produzir uma assinatura válida.

---

## 🦀 Por que Rust?

- **Segurança de memória** — zero buffer overflows ou use-after-free em tempo de compilação
- **Erros explícitos** — `Result<T,E>` obriga o tratamento de falhas; impossível ignorar silenciosamente
- **Performance** — equivalente a C sem abrir mão de abstrações seguras
- **RustCrypto** — crates auditados por especialistas de segurança

---

## 📚 Referências

- NIST SP 800-38D — Recommendation for GCM (2007)
- NIST SP 800-132 — Password-Based Key Derivation (2010)
- Bernstein, D.J. — Ed25519: High-speed high-security signatures (2011)
- Bellare & Namprempre — Authenticated Encryption (2008)
- [RustCrypto](https://github.com/RustCrypto)