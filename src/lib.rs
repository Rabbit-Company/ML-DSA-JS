use ml_dsa::{
    B32, EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, MlDsa44, MlDsa65, MlDsa87,
    MlDsaParams, Signature, VerifyingKey,
};
use wasm_bindgen::prelude::*;
use zeroize::{Zeroize, Zeroizing};

pub const SECRET_KEY_LENGTH: usize = 32;
pub const RANDOMNESS_LENGTH: usize = 32;
pub const MAX_CONTEXT_LENGTH: usize = 255;

/// The three ML-DSA parameter sets of FIPS 204.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

impl Level {
    pub fn from_number(level: u32) -> Result<Self, String> {
        match level {
            44 => Ok(Self::MlDsa44),
            65 => Ok(Self::MlDsa65),
            87 => Ok(Self::MlDsa87),
            _ => Err("level must be 44, 65 or 87".to_string()),
        }
    }

    pub fn public_key_length(self) -> usize {
        match self {
            Self::MlDsa44 => 1312,
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
        }
    }

    pub fn signature_length(self) -> usize {
        match self {
            Self::MlDsa44 => 2420,
            Self::MlDsa65 => 3309,
            Self::MlDsa87 => 4627,
        }
    }
}

fn seed(secret: &[u8]) -> Result<Zeroizing<B32>, String> {
    B32::try_from(secret)
        .map(Zeroizing::new)
        .map_err(|_| format!("secret key must be {SECRET_KEY_LENGTH} bytes"))
}

fn check_context(context: &[u8]) -> Result<(), String> {
    if context.len() > MAX_CONTEXT_LENGTH {
        return Err(format!(
            "context must be at most {MAX_CONTEXT_LENGTH} bytes"
        ));
    }
    Ok(())
}

fn public_key_of<P: MlDsaParams>(secret: &[u8]) -> Result<Vec<u8>, String> {
    let key = ExpandedSigningKey::<P>::from_seed(&*seed(secret)?);
    Ok(key.verifying_key().encode().to_vec())
}

fn sign_with<P: MlDsaParams>(
    secret: &[u8],
    message: &[u8],
    context: &[u8],
    randomness: &[u8],
) -> Result<Vec<u8>, String> {
    check_context(context)?;
    let randomness = Zeroizing::new(
        B32::try_from(randomness)
            .map_err(|_| format!("randomness must be {RANDOMNESS_LENGTH} bytes"))?,
    );
    let key = ExpandedSigningKey::<P>::from_seed(&*seed(secret)?);
    Ok(sign_expanded(&key, message, context, &randomness))
}

/// FIPS 204 Algorithm 2 (ML-DSA.Sign): M' = 0 || len(ctx) || ctx || M, signed with the given randomness.
fn sign_expanded<P: MlDsaParams>(
    key: &ExpandedSigningKey<P>,
    message: &[u8],
    context: &[u8],
    randomness: &B32,
) -> Vec<u8> {
    let prefix = [0, context.len() as u8];
    key.sign_internal(&[&prefix, context, message], randomness)
        .encode()
        .to_vec()
}

fn verify_with<P: MlDsaParams>(
    public: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> bool {
    let Ok(public) = EncodedVerifyingKey::<P>::try_from(public) else {
        return false;
    };
    let Ok(signature) = EncodedSignature::<P>::try_from(signature) else {
        return false;
    };
    let Some(signature) = Signature::<P>::decode(&signature) else {
        return false;
    };

    VerifyingKey::<P>::decode(&public).verify_with_context(message, context, &signature)
}

pub fn public_key(level: Level, secret: &[u8]) -> Result<Vec<u8>, String> {
    match level {
        Level::MlDsa44 => public_key_of::<MlDsa44>(secret),
        Level::MlDsa65 => public_key_of::<MlDsa65>(secret),
        Level::MlDsa87 => public_key_of::<MlDsa87>(secret),
    }
}

pub fn sign(
    level: Level,
    secret: &[u8],
    message: &[u8],
    context: &[u8],
    randomness: &[u8],
) -> Result<Vec<u8>, String> {
    match level {
        Level::MlDsa44 => sign_with::<MlDsa44>(secret, message, context, randomness),
        Level::MlDsa65 => sign_with::<MlDsa65>(secret, message, context, randomness),
        Level::MlDsa87 => sign_with::<MlDsa87>(secret, message, context, randomness),
    }
}

pub fn verify(
    level: Level,
    public: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> bool {
    if public.len() != level.public_key_length()
        || signature.len() != level.signature_length()
        || context.len() > MAX_CONTEXT_LENGTH
    {
        return false;
    }
    match level {
        Level::MlDsa44 => verify_with::<MlDsa44>(public, message, context, signature),
        Level::MlDsa65 => verify_with::<MlDsa65>(public, message, context, signature),
        Level::MlDsa87 => verify_with::<MlDsa87>(public, message, context, signature),
    }
}

fn wiped<T>(result: Result<T, String>, secrets: &mut [&mut Vec<u8>]) -> Result<T, JsValue> {
    for secret in secrets.iter_mut() {
        secret.zeroize();
    }
    result.map_err(|error| JsValue::from_str(&error))
}

#[wasm_bindgen]
pub fn mldsa_public_key(level: u32, mut secret: Vec<u8>) -> Result<Vec<u8>, JsValue> {
    let result = Level::from_number(level).and_then(|level| public_key(level, &secret));
    wiped(result, &mut [&mut secret])
}

#[wasm_bindgen]
pub fn mldsa_sign(
    level: u32,
    mut secret: Vec<u8>,
    message: Vec<u8>,
    context: Vec<u8>,
    mut randomness: Vec<u8>,
) -> Result<Vec<u8>, JsValue> {
    let result = Level::from_number(level)
        .and_then(|level| sign(level, &secret, &message, &context, &randomness));
    wiped(result, &mut [&mut secret, &mut randomness])
}

#[wasm_bindgen]
pub fn mldsa_verify(
    level: u32,
    public: Vec<u8>,
    message: Vec<u8>,
    context: Vec<u8>,
    signature: Vec<u8>,
) -> bool {
    Level::from_number(level)
        .is_ok_and(|level| verify(level, &public, &message, &context, &signature))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_dsa::ExpandedSigningKeyBytes;
    use serde::Deserialize;

    #[derive(Deserialize)]
    struct Vectors {
        #[serde(rename = "keyGen")]
        key_gen: Vec<KeyGen>,
        #[serde(rename = "sigGen")]
        sig_gen: Vec<SigGen>,
        #[serde(rename = "sigVer")]
        sig_ver: Vec<SigVer>,
    }

    #[derive(Deserialize)]
    struct KeyGen {
        level: u32,
        seed: String,
        pk: String,
    }

    #[derive(Deserialize)]
    struct SigGen {
        level: u32,
        #[serde(rename = "tcId")]
        id: u32,
        rnd: String,
        sk: String,
        pk: String,
        message: String,
        context: String,
        signature: String,
    }

    #[derive(Deserialize)]
    struct SigVer {
        level: u32,
        #[serde(rename = "tcId")]
        id: u32,
        pk: String,
        message: String,
        context: String,
        signature: String,
        valid: bool,
    }

    fn vectors() -> Vectors {
        serde_json::from_str(include_str!("../tests/test-vectors.json")).unwrap()
    }

    fn bytes(value: &str) -> Vec<u8> {
        hex::decode(value).unwrap()
    }

    fn level(number: u32) -> Level {
        Level::from_number(number).unwrap()
    }

    #[allow(deprecated)] // NIST gives expanded keys, Passky only uses seeds.
    fn sign_with_expanded<P: MlDsaParams>(
        sk: &[u8],
        message: &[u8],
        context: &[u8],
        rnd: &[u8],
    ) -> Vec<u8> {
        let key = ExpandedSigningKey::<P>::from_expanded(
            &ExpandedSigningKeyBytes::<P>::try_from(sk).unwrap(),
        );
        sign_expanded(&key, message, context, &B32::try_from(rnd).unwrap())
    }

    #[test]
    fn matches_the_nist_key_generation_vectors() {
        for vector in vectors().key_gen {
            assert_eq!(
                public_key(level(vector.level), &bytes(&vector.seed)).unwrap(),
                bytes(&vector.pk)
            );
        }
    }

    #[test]
    fn matches_the_nist_signing_vectors() {
        for vector in vectors().sig_gen {
            let (sk, message, context, rnd) = (
                bytes(&vector.sk),
                bytes(&vector.message),
                bytes(&vector.context),
                bytes(&vector.rnd),
            );
            let signature = match vector.level {
                44 => sign_with_expanded::<MlDsa44>(&sk, &message, &context, &rnd),
                65 => sign_with_expanded::<MlDsa65>(&sk, &message, &context, &rnd),
                _ => sign_with_expanded::<MlDsa87>(&sk, &message, &context, &rnd),
            };
            assert_eq!(
                signature,
                bytes(&vector.signature),
                "test case {}",
                vector.id
            );
            assert!(verify(
                level(vector.level),
                &bytes(&vector.pk),
                &message,
                &context,
                &signature
            ));
        }
    }

    #[test]
    fn matches_the_nist_verification_vectors() {
        for vector in vectors().sig_ver {
            let valid = verify(
                level(vector.level),
                &bytes(&vector.pk),
                &bytes(&vector.message),
                &bytes(&vector.context),
                &bytes(&vector.signature),
            );
            assert_eq!(valid, vector.valid, "test case {}", vector.id);
        }
    }

    #[test]
    fn signs_and_verifies_at_every_level() {
        for level in [Level::MlDsa44, Level::MlDsa65, Level::MlDsa87] {
            let secret = [7; SECRET_KEY_LENGTH];
            let public = public_key(level, &secret).unwrap();
            let signature = sign(
                level,
                &secret,
                b"4d7f2a9c1e8b",
                b"passky",
                &[1; RANDOMNESS_LENGTH],
            )
            .unwrap();

            assert_eq!(public.len(), level.public_key_length());
            assert_eq!(signature.len(), level.signature_length());
            assert!(verify(
                level,
                &public,
                b"4d7f2a9c1e8b",
                b"passky",
                &signature
            ));
            assert!(!verify(
                level,
                &public,
                b"4d7f2a9c1e8c",
                b"passky",
                &signature
            ));
            assert!(!verify(
                level,
                &public,
                b"4d7f2a9c1e8b",
                b"passkz",
                &signature
            ));
            assert!(!verify(level, &public, b"4d7f2a9c1e8b", b"", &signature));
            assert_ne!(
                signature,
                sign(
                    level,
                    &secret,
                    b"4d7f2a9c1e8b",
                    b"passky",
                    &[2; RANDOMNESS_LENGTH]
                )
                .unwrap()
            );
        }
    }

    #[test]
    fn refuses_a_signature_from_another_level_or_key() {
        let secret = [7; SECRET_KEY_LENGTH];
        let signature = sign(
            Level::MlDsa65,
            &secret,
            b"4d7f2a9c1e8b",
            b"",
            &[1; RANDOMNESS_LENGTH],
        )
        .unwrap();

        assert!(!verify(
            Level::MlDsa44,
            &public_key(Level::MlDsa44, &secret).unwrap(),
            b"4d7f2a9c1e8b",
            b"",
            &signature
        ));
        assert!(!verify(
            Level::MlDsa65,
            &public_key(Level::MlDsa65, &[8; SECRET_KEY_LENGTH]).unwrap(),
            b"4d7f2a9c1e8b",
            b"",
            &signature
        ));
    }

    #[test]
    fn refuses_wrong_lengths_and_levels() {
        let public = public_key(Level::MlDsa65, &[7; SECRET_KEY_LENGTH]).unwrap();
        let signature = sign(
            Level::MlDsa65,
            &[7; SECRET_KEY_LENGTH],
            b"",
            b"",
            &[1; RANDOMNESS_LENGTH],
        )
        .unwrap();

        assert_eq!(
            Level::from_number(66),
            Err("level must be 44, 65 or 87".to_string())
        );
        assert_eq!(
            public_key(Level::MlDsa65, &[0; 31]),
            Err("secret key must be 32 bytes".to_string())
        );
        assert_eq!(
            sign(Level::MlDsa65, &[0; 32], b"", b"", &[0; 31]),
            Err("randomness must be 32 bytes".to_string())
        );
        assert_eq!(
            sign(Level::MlDsa65, &[0; 32], b"", &[0; 256], &[0; 32]),
            Err("context must be at most 255 bytes".to_string())
        );
        assert!(sign(Level::MlDsa65, &[0; 32], b"", &[0; 255], &[0; 32]).is_ok());
        assert!(!verify(Level::MlDsa65, &public[1..], b"", b"", &signature));
        assert!(!verify(Level::MlDsa65, &public, b"", b"", &signature[1..]));
        assert!(!verify(Level::MlDsa65, &public, b"", &[0; 256], &signature));
    }
}
