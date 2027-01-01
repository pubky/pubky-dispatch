//! Approval boxes, split indexes and inbox channel names (Dispatch wire 3.10.1).

use crypto_secretbox::XSalsa20Poly1305;
use crypto_secretbox::aead::{Aead, KeyInit};
use pubky_dispatch_core::enc;
use pubky_dispatch_core::records::APPROVAL_CLAIM_TYPE;
use serde::{Deserialize, Serialize};
use url::Url;

use super::{Error, Inbox, MAX_BYTES, PART};

const NONCE: usize = XSalsa20Poly1305::NONCE_SIZE;
#[cfg(not(target_arch = "wasm32"))]
const OVERHEAD: usize = NONCE + XSalsa20Poly1305::TAG_SIZE;
const SPLIT_SIZES: std::ops::RangeInclusive<usize> = PART + 1..=MAX_BYTES;

/// The index names the complete box, including its nonce and tag.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Index {
    #[serde(deserialize_with = "Index::read_size")]
    size: usize,
    digest: [u8; 32],
}

impl Index {
    fn read_size<'de, D: serde::Deserializer<'de>>(d: D) -> Result<usize, D::Error> {
        let size = usize::deserialize(d)?;
        if !SPLIT_SIZES.contains(&size) {
            return Err(serde::de::Error::custom("invalid approval box size"));
        }
        Ok(size)
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(super) fn new(body: &[u8]) -> Result<Self, Error> {
        if !SPLIT_SIZES.contains(&body.len()) {
            return Err(Error::InvalidClaim);
        }
        Ok(Self {
            size: body.len(),
            digest: enc::hash(body),
        })
    }

    pub(super) fn size(&self) -> usize {
        self.size
    }

    pub(super) fn count(&self) -> usize {
        self.size.div_ceil(PART)
    }

    pub(super) fn matches(&self, body: &[u8]) -> bool {
        self.size == body.len() && self.digest == enc::hash(body)
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(super) fn encode(&self) -> Vec<u8> {
        // The size bound limits the box to 1 MiB and the count to 512.
        let mut bytes = Vec::with_capacity(42);
        bytes.extend_from_slice(b"PKA1");
        bytes.extend_from_slice(&(self.size as u32).to_be_bytes());
        bytes.extend_from_slice(&(self.count() as u16).to_be_bytes());
        bytes.extend_from_slice(&self.digest);
        bytes
    }

    pub(super) fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let [b'P', b'K', b'A', b'1', a, b, c, d, hi, lo, digest @ ..] = bytes else {
            return Err(Error::InvalidMessage);
        };
        let size = u32::from_be_bytes([*a, *b, *c, *d]) as usize;
        let count = usize::from(u16::from_be_bytes([*hi, *lo]));
        if !SPLIT_SIZES.contains(&size) || count != size.div_ceil(PART) {
            return Err(Error::InvalidMessage);
        }
        Ok(Self {
            size,
            digest: digest.try_into().map_err(|_| Error::InvalidMessage)?,
        })
    }

    pub(super) fn piece(&self, inbox: &Inbox, i: usize) -> Result<Url, Error> {
        if i >= self.count() {
            return Err(Error::InvalidMessage);
        }
        let mut hash = inbox.channel_hash(b".part|");
        hash.update(&self.digest);
        hash.update(&(i as u16).to_be_bytes());
        inbox.channel_url(hash.finalize())
    }
}

impl Inbox {
    fn channel_hash(&self, suffix: &[u8]) -> blake3::Hasher {
        let mut hash = blake3::Hasher::new();
        hash.update(APPROVAL_CLAIM_TYPE.as_bytes());
        hash.update(suffix);
        hash.update(self.secret.as_ref());
        hash
    }

    fn channel_url(&self, hash: blake3::Hash) -> Result<Url, Error> {
        let mut url = self.relay.clone();
        url.path_segments_mut()
            .map_err(|_| Error::InvalidInbox)?
            .pop_if_empty()
            .push(&enc::b64(hash.as_bytes()));
        Ok(url)
    }

    pub(super) fn channel(&self) -> Result<Url, Error> {
        self.channel_url(self.channel_hash(b"|").finalize())
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(super) fn encrypt(&self, plain: &[u8]) -> Result<Vec<u8>, Error> {
        if plain.len() > MAX_BYTES - OVERHEAD {
            return Err(Error::InvalidClaim);
        }
        let nonce = enc::random_bytes::<NONCE>().map_err(|_| Error::Unavailable)?;
        let cipher = XSalsa20Poly1305::new((&*self.secret).into());
        let sealed = cipher
            .encrypt((&nonce).into(), plain)
            .map_err(|_| Error::InvalidClaim)?;
        Ok([nonce.as_slice(), &sealed].concat())
    }

    pub(super) fn decrypt(&self, body: &[u8]) -> Result<Vec<u8>, Error> {
        let (nonce, sealed) = body
            .split_first_chunk::<NONCE>()
            .ok_or(Error::InvalidMessage)?;
        if sealed.len() < XSalsa20Poly1305::TAG_SIZE || body.len() > MAX_BYTES {
            return Err(Error::InvalidMessage);
        }
        XSalsa20Poly1305::new((&*self.secret).into())
            .decrypt(nonce.into(), sealed)
            .map_err(|_| Error::InvalidMessage)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inbox() -> Inbox {
        Inbox {
            relay: Url::parse("https://relay.example/auth/inbox/").unwrap(),
            secret: zeroize::Zeroizing::new([7; 32]),
        }
    }

    #[test]
    fn test_approval_index_wire_and_restore() {
        let body = [3; 2049];
        let index = Index::new(&body).unwrap();
        let mut wire = [
            b"PKA1\x00\x00\x08\x01\x00\x02".as_slice(),
            &enc::hash(&body),
        ]
        .concat();
        assert_eq!(index.encode(), wire);
        assert!(Index::decode(&wire).unwrap() == index);
        assert!(index.matches(&body));
        assert!(!index.matches(&[4; 2049]));
        wire[7] = 2; // Same digest and piece count but a different declared size.
        assert!(!Index::decode(&wire).unwrap().matches(&body));
        assert!(Index::new(&body[..2048]).is_err());
        let mut saved = serde_json::to_value(&index).unwrap();
        assert!(serde_json::from_value::<Index>(saved.clone()).unwrap() == index);
        for size in [2048, 1_048_577] {
            saved["size"] = size.into();
            assert!(serde_json::from_value::<Index>(saved.clone()).is_err());
        }
    }

    #[test]
    fn test_approval_index_rejects_invalid_frames() {
        let mut wire = Index::new(&[1; 2049]).unwrap().encode();
        assert!(Index::decode(&wire[..41]).is_err());
        for offset in [0, 7, 9] {
            wire[offset] ^= 1;
            assert!(Index::decode(&wire).is_err());
            wire[offset] ^= 1;
        }
        for (size, count) in [(2048_u32, 1_u16), (1_048_577, 513)] {
            wire[4..8].copy_from_slice(&size.to_be_bytes());
            wire[8..10].copy_from_slice(&count.to_be_bytes());
            assert!(Index::decode(&wire).is_err());
        }
        wire[4..10].copy_from_slice(&[0, 16, 0, 0, 2, 0]);
        let largest = Index::decode(&wire).unwrap();
        assert_eq!((largest.size(), largest.count()), (1_048_576, 512));
    }

    #[test]
    fn test_approval_channel_names() {
        let mut inbox = inbox();
        let body = [3; 2049];
        let index = Index::new(&body).unwrap();
        let root = [b"pubky-dispatch.v1.approval|".as_slice(), &[7; 32]].concat();
        let piece = [
            b"pubky-dispatch.v1.approval.part|".as_slice(),
            &[7; 32],
            &enc::hash(&body),
            &[0, 1],
        ]
        .concat();
        let channel = |input: &[u8]| {
            format!(
                "https://relay.example/auth/inbox/{}",
                enc::b64(&enc::hash(input))
            )
        };
        assert_eq!(inbox.channel().unwrap().as_str(), channel(&root));
        inbox.relay.set_path("/auth/inbox");
        assert_eq!(index.piece(&inbox, 1).unwrap().as_str(), channel(&piece));
        assert!(index.piece(&inbox, 2).is_err());
    }

    #[test]
    fn test_approval_box_framing() {
        let inbox = inbox();
        let plain = [3; 2008];
        let mut body = inbox.encrypt(&plain).unwrap();
        assert_eq!(body.len(), 2048);
        let (nonce, sealed) = body.split_at(24);
        let cipher = XSalsa20Poly1305::new((&[7; 32]).into());
        assert_eq!(cipher.decrypt(nonce.into(), sealed).unwrap(), plain);
        assert_eq!(inbox.decrypt(&body).unwrap(), plain);
        assert!(inbox.decrypt(&body[..39]).is_err());
        body[24] ^= 1;
        assert!(inbox.decrypt(&body).is_err());
    }
}
