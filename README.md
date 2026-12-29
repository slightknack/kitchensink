# kitchensink

_This project is a joke, I have not read the code. I did write this README.md in full, though. Minus the code example, and the markdown table._

When I was younger, I thought, man, wouldn't it be crazy if we took all the cryptography, and rolled it up into one big bundle, so that attacking a system required breaking all schemes, instead of just a single cryptosystem?

Introducing _kitchensink_. It defines keypairs, key exchange, a hash function, and general encryption/decryption (but not signing). Here's an example of how to use it:

```rust
use kitchensink::{encapsulate, hash, keypair, mac, open, seal, stream, Error, Secret};

let (recipient, public): (Secret, _) = keypair()?;
let (packet, sender_key) = encapsulate(&public)?;
let receiver_key = recipient.decapsulate(&packet)?;

let msg = b"soup";
let aad = b"menu";
let mut buf = *msg;
stream(&sender_key, &[0; 12], &mut buf)?;
stream(&receiver_key, &[0; 12], &mut buf)?;
assert_eq!(&buf, msg);

let sealed = seal(&sender_key, &[1; 12], aad, msg)?;
let plain = open(&receiver_key, &[1; 12], aad, &sealed)?;
assert_eq!(hash(msg), hash(&plain));
assert_eq!(mac(&sender_key, msg), mac(&receiver_key, &plain));
Ok(())
```

Here's how each operation is constructed:

| Function | Construction | Total output (bytes) |
| --- | --- | --- |
| `hash` | $`H(m)=\text{SHA-256}(m)\oplus\text{SHA3-256}(m)\oplus\text{BLAKE3}(m)\oplus\mathrm{Trunc}_{256}(\text{Whirlpool}(m))`$ | $32$ |
| `keypair` | $`P=P_{\text{X25519}}\parallel P_{\text{ML-KEM-768}}\parallel P_{\text{Classic McEliece 348864}}\parallel\mathrm{DER}(P_{\text{RSA-3072}})`$ | $262{,}758$ public; private handle not serialized |
| `encapsulate` | $`Q=P_{\text{X25519}}^{\mathrm{eph}}\parallel c_{\text{ML-KEM}}\parallel c_{\text{McEliece}}\parallel c_{\text{RSA-OAEP-SHA256}}`$<br>$`K=\text{BLAKE3-KDF}(F(H(P),Q,s_{\text{X25519}},s_{\text{ML-KEM}},s_{\text{RSA}},s_{\text{McEliece}}))`$ | $1{,}632$ (packet + shared key) |
| `decapsulate` | Recover $`s_{\text{X25519}}`$ by DH, $`s_{\text{ML-KEM}},s_{\text{McEliece}}`$ by decapsulation, and $`s_{\text{RSA}}`$ by OAEP decryption; apply the same $`\text{BLAKE3-KDF}`$ formula as `encapsulate`. | $32$ |
| `stream` | $`S_k(n,m)=m\oplus Z_{\text{AES-256-CTR}}\oplus Z_{\text{ChaCha20}}\oplus Z_{\text{HC-256}}`$ | $L$ |
| `mac` | $`x=F(m)`$; $`T_k(x)=\text{HMAC-SHA-256}_{k_h}(x\parallel\text{AES-256-CMAC}_{k_c}(x))\oplus\text{BLAKE3}_{k_b}(x)`$ | $32$ |
| `seal` | $`B=\text{Ascon-AEAD128.Seal}_{k_a}(n\parallel 0^{32},a,S_{k_s}(n,m))`$; return $`B\parallel T_k(F(n,a,B))`$ | $L+48$ |
| `open` | Verify $`t=T_k(F(n,a,B))`$; if $`y=\text{Ascon-AEAD128.Open}_{k_a}(n\parallel 0^{32},a,B)`$ succeeds, return $`S_{k_s}(n,y)`$ | $L$ |

> $`\oplus`$ is XOR, $`\parallel`$ is concatenation, and $`F`$ prefixes each field with its 8-byte big-endian length before concatenating. $`Z`$ denotes a keystream, $`n`$ the nonce, $`a`$ associated data, and $`L`$ the plaintext length in bytes.

I think this idea has merit, just not as a joke library vibecoded in 15 minutes. Here's everything I typed as prompts:

---

Hi! I want to make a joke project called kitchensink. It's a cryptography library that is, well, a kitchen sink. We define:

- A hash function
- A key exchange function
- A stream cipher

The api should be like trivial, a handful of public functions and types.

The fun part is that for each we'll import like a bunch of rustcrypto, and then use a bunch. So the hash function will hash with sha256, sha3, blake3, etc, and then "merge" the hashes together (xor chaining)

Similar for key exchange: do RSA, ed25519, pure post-quantum, etc, and then merge

Similar for stream cipher: AES, ChaCha, etc.

Also have mac and aead.

Keep everything in a single file in lib.rs. Please one-shot-it. Establish test vectors.

Please expand the keys to 128 bits of AES equivalent security; e.g. don't do rsa with 32 byte keys

Can you add one or two more ingredients to each? Based on the most orthogonal approaches to those existing as possible

does the lib.rs not need to be in src

copy single representative minimal example exercising entire api surface area

and a markdown table
github flavored markdown
use math latex symbols
just for each function (e.g. hash) and what it is made of, and how they're combined
no how they combine, only size column
I want latex for how they combine like xor circle etc
and sizes should be totals

do we do signing?

copy all text I sent in full to my clipboard

Thanks!

---

That's all, have a nice day.
