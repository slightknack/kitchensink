//! Kitchensink: a joke suite, not an audited protocol. More ingredients do not imply more security.
//! Classic McEliece adds 261,120 bytes
//! to the recipient public key and 96 bytes to each exchange packet.
//! RSA-OAEP uses a 3072-bit modulus (the standard size for a 128-bit classical security target).
//! The 32-byte random secret encrypted by OAEP is a payload, not the RSA private key.
//! Use 32-byte random symmetric keys. Never repeat a nonce with the same key and operation.
//! The exchange does not authenticate peers: authenticate the recipient's public key separately.
//!
//! ```
//! let (secret, public) = kitchensink::keypair()?;
//! let (packet, sender) = kitchensink::encapsulate(&public)?;
//! let receiver = secret.decapsulate(&packet)?;
//! let nonce = [0; 12]; // first message under this fresh session key
//! let sealed = kitchensink::seal(&sender, &nonce, b"menu", b"soup")?;
//! assert_eq!(kitchensink::open(&receiver, &nonce, b"menu", &sealed)?, b"soup");
//! # Ok::<(), kitchensink::Error>(())
//! ```
#![forbid(unsafe_code)]
use aes::cipher::{KeyIvInit, StreamCipher};
use ascon_aead::{aead::AeadInPlace, AsconAead128};
pub use aws_lc_rs::error::Unspecified as Error;
use aws_lc_rs::{digest, encoding::AsDer, kem, rand, rsa};
use classic_mceliece_rust as mc;
use hmac::{Hmac, Mac};
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

/// SHA-256 XOR SHA3-256 XOR BLAKE3-256 XOR the first 32 bytes of Whirlpool.
pub fn hash(data: &[u8]) -> [u8; 32] {
    let mut out: [u8; 32] = Sha256::digest(data).into();
    let sha3 = digest::digest(&digest::SHA3_256, data);
    let blake = blake3::hash(data);
    let whirl = whirlpool::Whirlpool::digest(data);
    for (i, byte) in out.iter_mut().enumerate() {
        *byte ^= sha3.as_ref()[i] ^ blake.as_bytes()[i] ^ whirl[i];
    }
    out
}

fn subkey(key: &[u8; 32], label: &str) -> [u8; 32] {
    blake3::derive_key(label, key)
}
fn tag(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Hmac::<Sha256>::new_from_slice(&subkey(key, "kitchensink v2 hmac")).unwrap();
    let mut b = blake3::Hasher::new_keyed(&subkey(key, "kitchensink v2 keyed blake3"));
    let mut c =
        cmac::Cmac::<aes::Aes256>::new_from_slice(&subkey(key, "kitchensink v2 cmac")).unwrap();
    for part in parts {
        let len = (part.len() as u64).to_be_bytes();
        h.update(&len);
        h.update(part);
        b.update(&len);
        b.update(part);
        c.update(&len);
        c.update(part);
    }
    // Bind the entire 16-byte CMAC into the 32-byte result without repeating or padding it.
    h.update(&c.finalize().into_bytes());
    let mut out: [u8; 32] = h.finalize().into_bytes().into();
    for (x, y) in out.iter_mut().zip(b.finalize().as_bytes()) {
        *x ^= y;
    }
    out
}
/// A 32-byte tag. Use constant-time equality when verifying standalone tags.
pub fn mac(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    tag(key, &[data])
}

/// XOR AES-256-CTR, ChaCha20 and HC-256 keystreams in place. Unauthenticated; prefer `seal`.
/// Nonce is 12 bytes; both counters start at zero. Call once per message, not per chunk.
pub fn stream(key: &[u8; 32], nonce: &[u8; 12], data: &mut [u8]) -> Result<(), Error> {
    let mut iv = [0; 16];
    iv[..12].copy_from_slice(nonce);
    chacha20::ChaCha20::new(&subkey(key, "kitchensink v2 chacha20").into(), nonce.into())
        .try_apply_keystream(data)
        .map_err(|_| Error)?;
    ctr::Ctr32BE::<aes::Aes256>::new(&subkey(key, "kitchensink v2 aes ctr").into(), &iv.into())
        .apply_keystream(data);
    let mut hc_iv = [0; 32];
    hc_iv[..12].copy_from_slice(nonce);
    hc_256::Hc256::new(&subkey(key, "kitchensink v2 hc256").into(), &hc_iv.into())
        .apply_keystream(data);
    Ok(())
}
fn ascon(key: &[u8; 32], nonce: &[u8; 12]) -> (AsconAead128, ascon_aead::AsconAead128Nonce) {
    let mut n = [0; 16];
    n[..12].copy_from_slice(nonce);
    let k = subkey(key, "kitchensink v2 ascon");
    (
        ascon_aead::aead::KeyInit::new_from_slice(&k[..16]).unwrap(),
        n.into(),
    )
}
/// Stream encryption, then Ascon-AEAD128, then an outer MAC (48 bytes total overhead).
pub fn seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], plain: &[u8]) -> Result<Vec<u8>, Error> {
    let mut out = plain.to_vec();
    stream(&subkey(key, "kitchensink v2 seal"), nonce, &mut out)?;
    let (cipher, n) = ascon(key, nonce);
    cipher
        .encrypt_in_place(&n, aad, &mut out)
        .map_err(|_| Error)?;
    let t = tag(key, &[nonce, aad, &out]);
    out.extend(t);
    Ok(out)
}
/// Authenticate before releasing any plaintext.
pub fn open(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>, Error> {
    let (ct, t) = sealed.split_at(sealed.len().checked_sub(32).ok_or(Error)?);
    if !bool::from(tag(key, &[nonce, aad, ct]).ct_eq(t)) {
        return Err(Error);
    }
    let mut out = ct.to_vec();
    let (cipher, n) = ascon(key, nonce);
    cipher
        .decrypt_in_place(&n, aad, &mut out)
        .map_err(|_| Error)?;
    stream(&subkey(key, "kitchensink v2 seal"), nonce, &mut out)?;
    Ok(out)
}

/// Recipient's private RSA-3072, X25519, ML-KEM-768 and Classic McEliece 348864 keys.
pub struct Secret {
    rsa: rsa::OaepPrivateDecryptingKey,
    x: StaticSecret,
    pq: kem::DecapsulationKey,
    mc: mc::SecretKey<'static>,
    id: [u8; 32],
}
const PQ_PK: usize = 1184;
const PQ_CT: usize = 1088;
const RSA_CT: usize = 384;
const RSA_PK_OFFSET: usize = 32 + PQ_PK + mc::CRYPTO_PUBLICKEYBYTES;
const RSA_CT_OFFSET: usize = 32 + PQ_CT + mc::CRYPTO_CIPHERTEXTBYTES;
fn mc_rng() -> Result<ChaCha20Rng, Error> {
    Ok(ChaCha20Rng::from_seed(*fresh()?))
}
fn fresh() -> Result<Zeroizing<[u8; 32]>, Error> {
    let mut s = Zeroizing::new([0; 32]);
    rand::fill(&mut s[..])?;
    Ok(s)
}
/// Generate a recipient. Public bytes: X25519 || ML-KEM-768 || McEliece || RSA SPKI DER.
pub fn keypair() -> Result<(Secret, Vec<u8>), Error> {
    let rsa = rsa::PrivateDecryptingKey::generate(rsa::KeySize::Rsa3072)?;
    let pq = kem::DecapsulationKey::generate(&kem::ML_KEM_768)?;
    let x = StaticSecret::from(*fresh()?);
    let mut pk = PublicKey::from(&x).as_bytes().to_vec();
    pk.extend_from_slice(pq.encapsulation_key()?.key_bytes()?.as_ref());
    let (mc_pk, mc) = mc::keypair_boxed(&mut mc_rng()?);
    pk.extend_from_slice(mc_pk.as_ref());
    pk.extend_from_slice(rsa.public_key().as_der()?.as_ref());
    Ok((
        Secret {
            rsa: rsa::OaepPrivateDecryptingKey::new(rsa)?,
            x,
            pq,
            mc,
            id: hash(&pk),
        },
        pk,
    ))
}
fn merge(
    id: &[u8; 32],
    packet: &[u8],
    dh: &[u8; 32],
    pq: &[u8],
    rsa: &[u8],
    mc: &[u8],
) -> [u8; 32] {
    let mut k = blake3::Hasher::new_derive_key("kitchensink v2 hybrid exchange");
    for part in [id.as_slice(), packet, dh, pq, rsa, mc] {
        k.update(&(part.len() as u64).to_be_bytes());
        k.update(part);
    }
    *k.finalize().as_bytes()
}
/// Return (packet, shared key). Packet: ephemeral X25519 || ML-KEM ciphertext || McEliece ciphertext || RSA-OAEP ciphertext.
pub fn encapsulate(pk: &[u8]) -> Result<(Vec<u8>, [u8; 32]), Error> {
    if !(RSA_PK_OFFSET + 1..=RSA_PK_OFFSET + 1024).contains(&pk.len()) {
        return Err(Error);
    }
    let rsa = rsa::PublicEncryptingKey::from_der(&pk[RSA_PK_OFFSET..]).map_err(|_| Error)?;
    if rsa.key_size_bits() != 3072 {
        return Err(Error);
    }
    let pq =
        kem::EncapsulationKey::new(&kem::ML_KEM_768, &pk[32..32 + PQ_PK]).map_err(|_| Error)?;
    let x = StaticSecret::from(*fresh()?);
    let peer: [u8; 32] = pk[..32].try_into().unwrap();
    let dh = x.diffie_hellman(&PublicKey::from(peer));
    if !dh.was_contributory() {
        return Err(Error);
    }
    let (ct, ss) = pq.encapsulate()?;
    let mc_bytes: Box<[u8; mc::CRYPTO_PUBLICKEYBYTES]> =
        Box::<[u8]>::from(&pk[32 + PQ_PK..RSA_PK_OFFSET])
            .try_into()
            .map_err(|_| Error)?;
    let (mc_ct, mc_ss) = mc::encapsulate_boxed(&mc_bytes.into(), &mut mc_rng()?);
    let r = fresh()?;
    let mut packet = PublicKey::from(&x).as_bytes().to_vec();
    packet.extend_from_slice(ct.as_ref());
    packet.extend_from_slice(mc_ct.as_ref());
    let mut buf = [0; RSA_CT];
    packet.extend_from_slice(rsa::OaepPublicEncryptingKey::new(rsa)?.encrypt(
        &rsa::OAEP_SHA256_MGF1SHA256,
        &r[..],
        &mut buf,
        None,
    )?);
    let key = merge(
        &hash(pk),
        &packet,
        dh.as_bytes(),
        ss.as_ref(),
        &r[..],
        mc_ss.as_ref(),
    );
    Ok((packet, key))
}
impl Secret {
    /// Recover the session key. Use authenticated messages for key confirmation.
    pub fn decapsulate(&self, packet: &[u8]) -> Result<[u8; 32], Error> {
        if packet.len() != RSA_CT_OFFSET + RSA_CT {
            return Err(Error);
        }
        let peer: [u8; 32] = packet[..32].try_into().unwrap();
        let dh = self.x.diffie_hellman(&PublicKey::from(peer));
        if !dh.was_contributory() {
            return Err(Error);
        }
        let ss = self.pq.decapsulate(packet[32..32 + PQ_CT].into())?;
        let mc_ct: [u8; mc::CRYPTO_CIPHERTEXTBYTES] = packet[32 + PQ_CT..RSA_CT_OFFSET]
            .try_into()
            .map_err(|_| Error)?;
        let mc_ss = mc::decapsulate_boxed(&mc_ct.into(), &self.mc);
        let mut buf = Zeroizing::new([0; RSA_CT]);
        let r = self.rsa.decrypt(
            &rsa::OAEP_SHA256_MGF1SHA256,
            &packet[RSA_CT_OFFSET..],
            &mut buf[..],
            None,
        )?;
        if r.len() != 32 {
            return Err(Error);
        }
        Ok(merge(
            &self.id,
            packet,
            dh.as_bytes(),
            ss.as_ref(),
            r,
            mc_ss.as_ref(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn vectors() {
        let key = [7; 32];
        let nonce = [9; 12];
        let msg = b"soup of the day";
        let mut buf = *msg;
        stream(&key, &nonce, &mut buf).unwrap();
        let sealed = seal(&key, &nonce, b"menu", msg).unwrap();
        assert_eq!(
            hex::encode(hash(msg)),
            "4837be0bda7547fa30757e6fc2f0258dec3c661873a7e9a9caca1a79208b190a"
        );
        assert_eq!(
            hex::encode(mac(&key, msg)),
            "86aaa2c0211c2979ca64f7f67d9600e88ddd24a16c18cae307d8b9ede37441a8"
        );
        assert_eq!(hex::encode(buf), "b810d1b494778af82a368ff166eae7");
        assert_eq!(hex::encode(&sealed), "b31782250c0b338fb3cb36379620cdfdff280e87be7e2ca456830f6a332b31c360ee4e8795ff7e3fc6b9c577d90612ca6f5b3f4a874331178283085daacb48");
        assert_eq!(
            hex::encode(merge(
                &[1; 32], b"packet", &[2; 32], &[3; 32], &[4; 32], &[5; 32]
            )),
            "c481a4d606fe58d873537cc7a482e34dd28a1e3c0e37f1386dc0c2b40166fdc8"
        );
        stream(&key, &nonce, &mut buf).unwrap();
        assert_eq!(&buf, msg);
        assert_eq!(open(&key, &nonce, b"menu", &sealed).unwrap(), msg);
        for i in 0..sealed.len() {
            let mut bad = sealed.clone();
            bad[i] ^= 1;
            assert!(open(&key, &nonce, b"menu", &bad).is_err());
        }
        assert!(open(&key, &nonce, b"soup", &sealed).is_err());
        assert!(open(&key, &[0; 12], b"menu", &sealed).is_err());
        assert!(open(&key, &nonce, b"", &[]).is_err());
    }
    #[test]
    fn exchange() {
        let (sk, mut pk) = keypair().unwrap();
        let rsa = rsa::PublicEncryptingKey::from_der(&pk[RSA_PK_OFFSET..]).unwrap();
        assert_eq!(rsa.key_size_bits(), 3072);
        let (mut ct, k) = encapsulate(&pk).unwrap();
        assert_eq!(sk.decapsulate(&ct).unwrap(), k);
        ct[32 + PQ_CT] ^= 1;
        assert_ne!(sk.decapsulate(&ct).unwrap(), k);
        ct[32 + PQ_CT] ^= 1;
        ct[32] ^= 1;
        assert_ne!(sk.decapsulate(&ct).unwrap(), k);
        assert!(sk.decapsulate(&ct[1..]).is_err());
        pk[..32].fill(0);
        assert!(encapsulate(&pk).is_err());
        assert!(encapsulate(&[]).is_err());
    }
}
