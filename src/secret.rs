use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine as _};
use ed25519_dalek::{Signature, Signer, Verifier, SigningKey, VerifyingKey};
use pkcs8::{DecodePrivateKey, DecodePublicKey};
use serde_json;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::model::MessageBlock;

static PUBLIC_KEY: OnceLock<VerifyingKey> = OnceLock::new();
static PRIVATE_KEY: OnceLock<SigningKey> = OnceLock::new();

pub fn set_public_key(pem_bytes: &[u8]) -> Result<()> {
    let pem_str = std::str::from_utf8(pem_bytes)?;
    let vk = VerifyingKey::from_public_key_pem(pem_str)
        .map_err(|e| anyhow!("failed to decode public key: {}", e))?;
    PUBLIC_KEY.set(vk).map_err(|_| anyhow!("public key already set"))?;
    Ok(())
}

pub fn set_private_key(pem_bytes: &[u8]) -> Result<()> {
    let pem_str = std::str::from_utf8(pem_bytes)?;
    // SigningKey implements DecodePrivateKey in ed25519-dalek 2.x with pkcs8 feature
    // Actually, it might be via the SecretKey or from_pkcs8_pem
    let sk = SigningKey::from_pkcs8_pem(pem_str)
        .map_err(|e| anyhow!("failed to decode private key: {}", e))?;
    PRIVATE_KEY.set(sk).map_err(|_| anyhow!("private key already set"))?;
    Ok(())
}

pub fn verify(message: &[u8], signature: &[u8]) -> bool {
    let vk = PUBLIC_KEY.get().expect("public key not initialized");
    let sig = match Signature::from_slice(signature) {
        Ok(s) => s,
        Err(_) => return false,
    };
    vk.verify(message, &sig).is_ok()
}

pub fn verify_base64(message_b64: &str, signature_b64: &str) -> Result<(Vec<u8>, bool)> {
    let msg = STANDARD_NO_PAD.decode(message_b64)?;
    let sig = STANDARD_NO_PAD.decode(signature_b64)?;
    let ok = verify(&msg, &sig);
    Ok((msg, ok))
}

pub fn verify_raw(raw_msg: &str) -> Option<String> {
    let parts: Vec<&str> = raw_msg.split('.').collect();
    if parts.len() != 2 {
        return None;
    }

    let (msg_bytes, ok) = verify_base64(parts[0], parts[1]).ok()?;
    if !ok {
        return None;
    }

    let msg_block: MessageBlock = serde_json::from_slice(&msg_bytes).ok()?;
    
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("Time went backwards")
        .as_secs() as i64;
        
    if now >= msg_block.expired_at {
        return None;
    }

    Some(msg_block.user_name)
}

pub fn generate_sig(msg: &MessageBlock) -> Result<String> {
    let sk = PRIVATE_KEY.get().ok_or_else(|| anyhow!("private key not initialized"))?;
    let msg_bytes = serde_json::to_vec(msg)?;
    let signature = sk.sign(&msg_bytes);
    
    let msg_b64 = STANDARD_NO_PAD.encode(&msg_bytes);
    let sig_b64 = STANDARD_NO_PAD.encode(signature.to_bytes());
    
    Ok(format!("{}.{}", msg_b64, sig_b64))
}
