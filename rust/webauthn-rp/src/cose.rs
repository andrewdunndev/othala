//! COSE keys and algorithms (R5; L3 5.8.5, 6.5.1); ES256 with webauthn-02, the other algorithms with webauthn-08.
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::elliptic_curve::sec1::FromSec1Point;
use p256::{AffinePoint, Sec1Point};

use crate::cbor::Value;
use crate::error::{Error, ErrorKind};

//= https://www.rfc-editor.org/rfc/rfc9052#section-7
//= type=exception
//= reason=a credential carries one COSE_Key, never a COSE Key Set, so no set is read
//# A COSE Key Set MUST have at least one element in the array.
//= https://www.rfc-editor.org/rfc/rfc9052#section-7
//= type=exception
//= reason=a credential carries one COSE_Key, never a COSE Key Set, so no set is read
//# Each element in a COSE Key Set MUST be processed independently.
//= https://www.rfc-editor.org/rfc/rfc9052#section-7.1
//= type=exception
//= reason=which key types and algorithms are trusted is the caller policy over the credential algorithms it offers, outside this reader, which refuses every pair but the one built
//# The key type MUST be included as part of the trust-decision process.
//= https://www.rfc-editor.org/rfc/rfc9053#section-2.1
//= type=exception
//= reason=this crate verifies signatures and never creates one
//# * If the "key_ops" field is present, it MUST include "sign" when creating an ECDSA signature.
//= https://www.rfc-editor.org/rfc/rfc9053#section-2.2
//= type=exception
//= reason=EdDSA and OKP keys are unbuilt until webauthn-08; no key of them parses
//# * The "kty" field MUST be present, and it MUST be "OKP" (Octet Key Pair).
//= https://www.rfc-editor.org/rfc/rfc9053#section-2.2
//= type=exception
//= reason=EdDSA and OKP keys are unbuilt until webauthn-08; no key of them parses
//# * The "crv" field MUST be present, and it MUST be a curve defined for this signature algorithm.
//= https://www.rfc-editor.org/rfc/rfc9053#section-2.2
//= type=exception
//= reason=EdDSA and OKP keys are unbuilt until webauthn-08; no key of them parses
//# * If the "alg" field is present, it MUST match "EdDSA".
//= https://www.rfc-editor.org/rfc/rfc9053#section-2.2
//= type=exception
//= reason=EdDSA and OKP keys are unbuilt until webauthn-08; no key of them parses, and this crate never signs
//# * If the "key_ops" field is present, it MUST include "sign" when creating an EdDSA signature.
//= https://www.rfc-editor.org/rfc/rfc9053#section-2.2
//= type=exception
//= reason=EdDSA and OKP keys are unbuilt until webauthn-08; no key of them parses
//# * If the "key_ops" field is present, it MUST include "verify" when verifying an EdDSA signature.
//= https://www.rfc-editor.org/rfc/rfc9053#section-7.1.1
//= type=exception
//= reason=this crate reads public keys only; a private key is never parsed and a "d" label is ignored as an unknown one
//# For private keys, it is REQUIRED that "crv" and "d" be present in the structure.
//= https://www.rfc-editor.org/rfc/rfc9053#section-7.2
//= type=exception
//= reason=EdDSA and OKP keys are unbuilt until webauthn-08; no key of them parses
//# For public keys, it is REQUIRED that "crv" and "x" be present in the structure.
//= https://www.rfc-editor.org/rfc/rfc9053#section-7.2
//= type=exception
//= reason=EdDSA and OKP keys are unbuilt until webauthn-08; no key of them parses; and private keys are never parsed
//# For private keys, it is REQUIRED that "crv" and "d" be present in the structure.

/// A COSE algorithm; only `Es256` is verified so far.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CoseAlgorithm {
    /// -7, ECDSA P-256 with SHA-256.
    Es256,
    /// Unbuilt: no key of it parses until webauthn-08.
    ///
    /// -35, ECDSA P-384 with SHA-384.
    Es384,
    /// Unbuilt: no key of it parses until webauthn-08.
    ///
    /// -8, Ed25519.
    EdDsa,
    /// Unbuilt: no key of it parses until webauthn-08.
    ///
    /// -257, RSASSA-PKCS1-v1_5 with SHA-256.
    Rs256,
}

/// A credential public key, checked against its algorithm's curve or modulus bounds when parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum CoseKey {
    /// EC2 P-256, uncompressed coordinates.
    Es256 { x: [u8; 32], y: [u8; 32] },
    /// EC2 P-384, uncompressed coordinates.
    Es384 { x: [u8; 48], y: [u8; 48] },
    /// OKP Ed25519 point.
    EdDsa([u8; 32]),
    /// RSA modulus and exponent, big-endian.
    Rs256 {
        n: alloc::vec::Vec<u8>,
        e: alloc::vec::Vec<u8>,
    },
}

impl CoseKey {
    /// Reads a COSE_Key map: `kty` and `alg` first (RFC 9052 7.1), a pair not built is `Algorithm`, and only then `key_ops` (which, when present, must include `verify`, RFC 9053 2.1) and the labels `kty` defines (RFC 9053 7.1); unknown labels are ignored, a defined label of the wrong type is `Malformed`.
    pub(crate) fn parse(value: &Value<'_>) -> Result<Self, Error> {
        let Value::Map(entries) = value else {
            return Err(malformed());
        };
        //= https://www.rfc-editor.org/rfc/rfc9052#section-7.1
        //# This parameter MUST be present in a key object.
        let kty = integer(member(entries, &Value::Unsigned(1)).ok_or_else(malformed)?)?;
        // `alg` is optional in COSE_Key, but a WebAuthn credential key always names it (L3 5.8.5, R5)
        let alg = integer(member(entries, &Value::Unsigned(3)).ok_or_else(malformed)?)?;
        //= https://www.rfc-editor.org/rfc/rfc9052#section-7.1
        //# Implementations MUST verify that the key type is appropriate for the algorithm being processed.
        //= https://www.rfc-editor.org/rfc/rfc9052#section-7.1
        //# If this parameter is present in the key structure, the application MUST verify that this algorithm matches the algorithm for which the key is being used.
        //= https://www.rfc-editor.org/rfc/rfc9052#section-7.1
        //# If the algorithms do not match, then this key object MUST NOT be used to perform the cryptographic operation.
        //= https://www.rfc-editor.org/rfc/rfc9053#section-2.1
        //# * The "kty" field MUST be present, and it MUST be "EC2".
        //= https://www.rfc-editor.org/rfc/rfc9053#section-2.1
        //# * If the "alg" field is present, it MUST match the ECDSA signature algorithm being used.
        if (kty, alg) != (2, -7) {
            return Err(Error::new(ErrorKind::Algorithm));
        }
        //= https://www.rfc-editor.org/rfc/rfc9053#section-2.1
        //# * If the "key_ops" field is present, it MUST include "verify" when verifying an ECDSA signature.
        if let Some(ops) = member(entries, &Value::Unsigned(4)) {
            let Value::Array(ops) = ops else {
                return Err(malformed());
            };
            // key operation 2 is `verify`, by number or by name (RFC 9052 table 5)
            if !ops
                .iter()
                .any(|op| matches!(op, Value::Unsigned(2) | Value::Text("verify")))
            {
                return Err(malformed());
            }
        }
        let crv = member(entries, &Value::Negative(0))
            .map(integer)
            .transpose()?;
        let x = member(entries, &Value::Negative(1))
            .map(bytes)
            .transpose()?;
        let y = member(entries, &Value::Negative(2))
            .map(bytes)
            .transpose()?;
        //= https://www.rfc-editor.org/rfc/rfc9053#section-7.1
        //# Applications MUST check that the curve and the key type are consistent and reject a key if they are not.
        //= https://www.rfc-editor.org/rfc/rfc9053#section-7.1.1
        //# For public keys, it is REQUIRED that "crv", "x", and "y" be present in the structure.
        let (Some(1), Some(x), Some(y)) = (crv, x, y) else {
            return Err(malformed());
        };
        //= https://www.rfc-editor.org/rfc/rfc9053#section-7.1.1
        //# Leading-zero octets MUST be preserved.
        let x: [u8; 32] = x.try_into().map_err(|_| malformed())?;
        let y: [u8; 32] = y.try_into().map_err(|_| malformed())?;
        let point = Sec1Point::from_affine_coordinates(&x.into(), &y.into(), false);
        if AffinePoint::from_sec1_point(&point).into_option().is_some() {
            Ok(Self::Es256 { x, y })
        } else {
            Err(malformed())
        }
    }
}

impl CoseKey {
    /// The algorithm this key signs under.
    pub(crate) const fn algorithm(&self) -> CoseAlgorithm {
        match self {
            Self::Es256 { .. } => CoseAlgorithm::Es256,
            Self::Es384 { .. } => CoseAlgorithm::Es384,
            Self::EdDsa(_) => CoseAlgorithm::EdDsa,
            Self::Rs256 { .. } => CoseAlgorithm::Rs256,
        }
    }

    /// Verifies `signature` over `message`: ES256 as strict DER, high S accepted; anything else is `Signature`.
    pub(crate) fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), Error> {
        let bad = Error::new(ErrorKind::Signature);
        match self {
            Self::Es256 { x, y } => {
                let key =
                    VerifyingKey::from_sec1_bytes(&[&[4][..], x, y].concat()).map_err(|_| bad)?;
                let signature = Signature::from_der(signature).map_err(|_| bad)?;
                key.verify(message, &signature).map_err(|_| bad)
            }
            _ => Err(Error::new(ErrorKind::Algorithm)),
        }
    }
}

const fn malformed() -> Error {
    Error::new(ErrorKind::Malformed)
}

fn member<'e, 'a>(
    entries: &'e [(Value<'a>, Value<'a>)],
    label: &Value<'a>,
) -> Option<&'e Value<'a>> {
    entries.iter().find(|(l, _)| l == label).map(|(_, v)| v)
}

fn integer(value: &Value<'_>) -> Result<i128, Error> {
    match value {
        Value::Unsigned(n) => Ok(i128::from(*n)),
        Value::Negative(n) => Ok(-1 - i128::from(*n)),
        _ => Err(malformed()),
    }
}

fn bytes<'a>(value: &Value<'a>) -> Result<&'a [u8], Error> {
    match value {
        Value::Bytes(b) => Ok(b),
        _ => Err(malformed()),
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use p256::elliptic_curve::sec1::ToSec1Point;

    use super::{CoseAlgorithm, CoseKey};
    use crate::cbor::Value;
    use crate::error::{Error, ErrorKind};

    fn bad_key<T>(_: T) -> Error {
        Error::new(ErrorKind::Malformed)
    }

    fn point() -> Result<([u8; 32], [u8; 32]), Error> {
        let bad = Error::new(ErrorKind::Malformed);
        let secret = p256::SecretKey::from_slice(&[1; 32]).map_err(|_| bad)?;
        let sec1 = secret.public_key().to_sec1_point(false);
        let (Some(x), Some(y)) = (sec1.x(), sec1.y()) else {
            return Err(bad);
        };
        Ok((
            x.as_slice().try_into().map_err(|_| bad)?,
            y.as_slice().try_into().map_err(|_| bad)?,
        ))
    }

    fn key<'a>(x: &'a [u8], y: &'a [u8], alg: u64) -> Vec<(Value<'a>, Value<'a>)> {
        vec![
            (Value::Unsigned(1), Value::Unsigned(2)),
            (Value::Unsigned(3), Value::Negative(alg)),
            (Value::Negative(0), Value::Unsigned(1)),
            (Value::Negative(1), Value::Bytes(x)),
            (Value::Negative(2), Value::Bytes(y)),
        ]
    }

    fn kind(entries: Vec<(Value<'_>, Value<'_>)>) -> Option<ErrorKind> {
        CoseKey::parse(&Value::Map(entries)).err().map(|e| e.kind())
    }

    #[test]
    fn es256_reads_and_refuses() -> Result<(), Error> {
        let (x, y) = point()?;
        let mut entries = key(&x, &y, 6);
        entries.push((Value::Unsigned(99), Value::Null));
        assert_eq!(
            CoseKey::parse(&Value::Map(entries.clone())),
            Ok(CoseKey::Es256 { x, y })
        );
        assert_eq!(
            CoseKey::parse(&Value::Null),
            Err(Error::new(ErrorKind::Malformed))
        );
        let malformed = Some(ErrorKind::Malformed);
        for drop in 0..5 {
            let mut fewer = entries.clone();
            fewer.remove(drop);
            assert_eq!(kind(fewer), malformed, "member {drop} is required");
        }
        for (at, wrong) in [
            (0, Value::Text("2")),
            (2, Value::Unsigned(2)),
            (3, Value::Text("x")),
            (4, Value::Bytes(&[0; 31])),
        ] {
            let mut entries = entries.clone();
            entries.splice(
                at..=at,
                [(entries.get(at).map_or(Value::Null, |e| e.0.clone()), wrong)],
            );
            assert_eq!(kind(entries), malformed);
        }
        let off_curve = y.map(|b| b ^ 1);
        assert_eq!(kind(key(&x, &off_curve, 6)), malformed);
        assert_eq!(kind(key(&x, &y, 34)), Some(ErrorKind::Algorithm));
        Ok(())
    }

    #[test]
    fn labels_are_read_per_kty() {
        let modulus = [0xab; 256];
        let rsa = |alg: u64| {
            vec![
                (Value::Unsigned(1), Value::Unsigned(3)),
                (Value::Unsigned(3), Value::Negative(alg)),
                (Value::Negative(0), Value::Bytes(&modulus)),
                (Value::Negative(1), Value::Bytes(&[1, 0, 1])),
            ]
        };
        assert_eq!(kind(rsa(256)), Some(ErrorKind::Algorithm), "RS256");
        assert_eq!(kind(rsa(6)), Some(ErrorKind::Algorithm), "ES256 on RSA");
        let okp = vec![
            (Value::Unsigned(1), Value::Unsigned(1)),
            (Value::Unsigned(3), Value::Negative(7)),
            (Value::Negative(0), Value::Unsigned(6)),
            (Value::Negative(1), Value::Bytes(&[7; 32])),
        ];
        assert_eq!(kind(okp), Some(ErrorKind::Algorithm), "EdDSA");
        let es384 = vec![
            (Value::Unsigned(1), Value::Unsigned(2)),
            (Value::Unsigned(3), Value::Negative(34)),
            (Value::Negative(0), Value::Text("P-384")),
        ];
        assert_eq!(kind(es384), Some(ErrorKind::Algorithm), "ES384");
    }

    #[test]
    fn es256_signatures_are_strict_der_and_the_algorithm_is_reported() -> Result<(), Error> {
        use p256::ecdsa::signature::Signer;
        use p256::ecdsa::{Signature, SigningKey};
        let secret = SigningKey::from_slice(&[1; 32]).map_err(bad_key)?;
        let (x, y) = point()?;
        let key = CoseKey::Es256 { x, y };
        assert_eq!(key.algorithm(), CoseAlgorithm::Es256);
        let signature: Signature = secret.sign(b"message");
        let der = signature.to_der();
        assert_eq!(key.verify(b"message", der.as_bytes()), Ok(()));
        let refused = |m: &[u8], s: &[u8]| key.verify(m, s).err().map(|e| e.kind());
        assert_eq!(
            refused(b"messagf", der.as_bytes()),
            Some(ErrorKind::Signature)
        );
        assert_eq!(
            refused(b"message", &signature.to_bytes()),
            Some(ErrorKind::Signature),
            "raw, not DER"
        );
        assert_eq!(
            refused(
                b"message",
                der.as_bytes()
                    .get(..der.as_bytes().len() - 1)
                    .unwrap_or(&[])
            ),
            Some(ErrorKind::Signature)
        );
        assert_eq!(refused(b"message", &[]), Some(ErrorKind::Signature));
        let (r, s) = signature.split_scalars();
        let high = Signature::from_scalars(
            r,
            p256::NonZeroScalar::new(-*s)
                .into_option()
                .ok_or_else(|| bad_key(()))?,
        )
        .map_err(bad_key)?;
        assert_eq!(
            key.verify(b"message", high.to_der().as_bytes()),
            Ok(()),
            "high S is accepted"
        );
        let other = CoseKey::Es256 {
            x: [1; 32],
            y: [1; 32],
        };
        assert_eq!(
            other
                .verify(b"message", der.as_bytes())
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::Signature)
        );
        let algorithms = [
            (
                CoseKey::Es384 {
                    x: [0; 48],
                    y: [0; 48],
                },
                CoseAlgorithm::Es384,
            ),
            (CoseKey::EdDsa([0; 32]), CoseAlgorithm::EdDsa),
            (
                CoseKey::Rs256 {
                    n: vec![],
                    e: vec![],
                },
                CoseAlgorithm::Rs256,
            ),
        ];
        for (key, algorithm) in algorithms {
            assert_eq!(key.algorithm(), algorithm);
            assert_eq!(
                key.verify(b"m", der.as_bytes()).err().map(|e| e.kind()),
                Some(ErrorKind::Algorithm)
            );
        }
        Ok(())
    }
}
