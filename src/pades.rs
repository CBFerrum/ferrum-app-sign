//! The workspace's digital seal on a sealed PDF: a CAdES detached signature (`ETSI.CAdES.detached`, PAdES baseline) made
//! with the workspace's key as a last incremental revision, with the PDF's DocMDP "no changes allowed" certification (P = 1),
//! an optional RFC 3161 time stamp of the signature (PAdES B-T), and the audit trail embedded as `audit-trail.json`. The
//! signature covers every byte of the file but its own `/Contents`, so any later change, an added revision included,
//! shows. Checking recomputes all of it from the file alone. The CMS structures are written with `der`.

use crate::seal_key::{Hash, SealKey};
use chrono::{DateTime, Utc};
use lopdf::{Dictionary, IncrementalDocument, Object, Stream, StringFormat};
use p256::pkcs8::DecodePublicKey;
use sha2::{Digest, Sha256};
use x509_cert::Certificate;
use x509_cert::attr::Attribute;
use x509_cert::der::asn1::{ObjectIdentifier, OctetString, SetOfVec};
use x509_cert::der::{Any, Decode, Encode, Sequence};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::AlgorithmIdentifierOwned;

/// Bytes reserved for the CMS in `/Contents` (a certificate chain and a time-stamp token fit well within).
const PLACEHOLDER: usize = 24576;
/// The width the ByteRange numbers are written with until the real ones are known.
const WIDE: i64 = 1_000_000_000;

// ───────────────────────────── the CMS ─────────────────────────────

#[derive(Sequence)]
struct ContentInfo {
    kind: ObjectIdentifier,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT")]
    content: SignedData,
}

#[derive(Sequence)]
struct SignedData {
    version: u8,
    digest_algorithms: SetOfVec<AlgorithmIdentifierOwned>,
    encapsulated: Encapsulated,
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT", constructed = "true", optional = "true")]
    certificates: Option<SetOfVec<Certificate>>,
    signer_infos: SetOfVec<SignerInfo>,
}

#[derive(Sequence)]
struct Encapsulated {
    kind: ObjectIdentifier,
}

#[derive(Sequence)]
struct SignerInfo {
    version: u8,
    issuer_and_serial: IssuerAndSerial,
    digest_algorithm: AlgorithmIdentifierOwned,
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT", constructed = "true")]
    signed_attributes: SetOfVec<Attribute>,
    signature_algorithm: AlgorithmIdentifierOwned,
    signature: OctetString,
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", constructed = "true", optional = "true")]
    unsigned_attributes: Option<SetOfVec<Attribute>>,
}

/// A SET of one signer: there is never more, so nothing is ever ordered.
impl x509_cert::der::ValueOrd for SignerInfo {
    fn value_cmp(&self, _other: &Self) -> x509_cert::der::Result<std::cmp::Ordering> {
        Ok(std::cmp::Ordering::Equal)
    }
}

#[derive(Sequence)]
struct IssuerAndSerial {
    issuer: Name,
    serial: SerialNumber,
}

/// `ESSCertIDv2` with the default hash (SHA-256) left out, and `SigningCertificateV2` around it (RFC 5035).
#[derive(Sequence)]
struct EssCertId {
    hash: OctetString,
}

#[derive(Sequence)]
struct SigningCertificateV2 {
    certs: Vec<EssCertId>,
}

fn oid(s: &str) -> ObjectIdentifier {
    ObjectIdentifier::new_unwrap(s)
}

fn attribute(kind: &str, value: Any) -> std::result::Result<Attribute, String> {
    let mut values = SetOfVec::new();
    values.insert(value).map_err(|e| e.to_string())?;
    Ok(Attribute { oid: oid(kind), values })
}

// ───────────────────────────── the PDF side ─────────────────────────────

/// Where a signature goes in a new last revision.
pub struct Place<'a> {
    /// The workspace's certification (DocMDP: nothing may change after it), with the audit trail embedded. None: an
    /// approval signature, which later signers' revisions may follow.
    pub certify: Option<&'a [u8]>,
    /// The visible box: the page (from 1), the box in points from the top left of the page as displayed, and the lines it
    /// shows. None: invisible, on page 1.
    pub widget: Option<(u32, [f64; 4], Vec<String>)>,
    /// Bytes reserved for the CMS.
    pub room: usize,
    /// The signature dictionary's `/Name`.
    pub name: &'a str,
}

/// The bytes a signature covers in `pdf`: everything but `/Contents`, as `(end of the first range, start of the second)`,
/// read from its last ByteRange, which must start the file and end it.
pub fn ranges(pdf: &[u8]) -> std::result::Result<(usize, usize), &'static str> {
    let invalid = "the signature's ByteRange is not valid";
    let key = find_last(pdf, b"/ByteRange").ok_or(invalid)?;
    let open = key + pdf[key..].iter().position(|b| *b == b'[').ok_or(invalid)?;
    let close = open + pdf[open..].iter().position(|b| *b == b']').ok_or(invalid)?;
    let nums: Vec<usize> = std::str::from_utf8(&pdf[open + 1..close]).map_err(|_| invalid)?.split_whitespace().filter_map(|n| n.parse().ok()).collect();
    let [a, b, c, d] = nums[..] else { return Err(invalid) };
    if a != 0 || b + 2 > c || c.checked_add(d) != Some(pdf.len()) {
        return Err("the signature does not cover the whole file: something was added or changed after it");
    }
    Ok((b, c))
}

/// Makes the place of a signature in `pdf` as a last incremental revision and writes its ByteRange: the bytes the
/// signature covers are fixed from here. A PDF already certified is refused: nothing may be added after a DocMDP signature.
pub fn place(pdf: &[u8], at: &Place, time: DateTime<Utc>) -> std::result::Result<Vec<u8>, String> {
    let fail = |e: lopdf::Error| format!("the signature could not be added ({e})");
    let prev = crate::pdf::load(pdf)?;
    let root = prev.trailer.get(b"Root").and_then(Object::as_reference).map_err(fail)?;
    if prev.catalog().map_err(fail)?.has(b"Perms") {
        return Err("the PDF is already certified: nothing may be added after it".into());
    }
    let page = *prev.get_pages().get(&at.widget.as_ref().map_or(1, |w| w.0)).ok_or("the signature's page does not exist")?;
    let rect = match &at.widget {
        Some((_, b, _)) => crate::pdf::user_rect(&prev, page, *b)?,
        None => [0.0; 4],
    };
    let mut inc = IncrementalDocument::create_from(pdf.to_vec(), prev);
    inc.opt_clone_object_to_new_document(root).map_err(fail)?;
    inc.opt_clone_object_to_new_document(page).map_err(fail)?;
    let doc = &mut inc.new_document;

    // The signature dictionary, its contents and ByteRange written wide: patched to their true values below.
    let mut sig = Dictionary::new();
    sig.set("Type", Object::Name(b"Sig".to_vec()));
    sig.set("Filter", Object::Name(b"Adobe.PPKLite".to_vec()));
    sig.set("SubFilter", Object::Name(b"ETSI.CAdES.detached".to_vec()));
    sig.set("ByteRange", vec![Object::Integer(0), Object::Integer(WIDE), Object::Integer(WIDE), Object::Integer(WIDE)]);
    sig.set("Contents", Object::String(vec![0u8; at.room], StringFormat::Hexadecimal));
    sig.set("M", Object::string_literal(format!("D:{}Z", time.format("%Y%m%d%H%M%S"))));
    sig.set("Name", Object::string_literal(crate::pdf::encode(at.name)));
    if at.certify.is_some() {
        let mut reference = Dictionary::new();
        reference.set("Type", Object::Name(b"SigRef".to_vec()));
        reference.set("TransformMethod", Object::Name(b"DocMDP".to_vec()));
        let mut params = Dictionary::new();
        params.set("Type", Object::Name(b"TransformParams".to_vec()));
        params.set("P", 1i64);
        params.set("V", Object::Name(b"1.2".to_vec()));
        reference.set("TransformParams", params);
        reference.set("Data", Object::Reference(root));
        sig.set("Reference", vec![Object::Dictionary(reference)]);
    }
    let sig_id = doc.add_object(sig);
    let mut form = match doc.get_dictionary(root).map_err(fail)?.get(b"AcroForm") {
        Ok(Object::Dictionary(d)) => d.clone(),
        _ => Dictionary::new(),
    };
    let count = form.get(b"Fields").and_then(Object::as_array).map_or(0, Vec::len);
    let mut widget = Dictionary::new();
    for (k, v) in [("Type", "Annot"), ("Subtype", "Widget"), ("FT", "Sig")] {
        widget.set(k, Object::Name(v.as_bytes().to_vec()));
    }
    widget.set("T", Object::string_literal(if at.certify.is_some() { "Seal".to_string() } else { format!("Signature {}", count + 1) }));
    widget.set("Rect", rect.iter().map(|v| Object::Real(*v as f32)).collect::<Vec<_>>());
    widget.set("F", 132i64);
    widget.set("P", Object::Reference(page));
    widget.set("V", Object::Reference(sig_id));
    if let Some((_, _, lines)) = &at.widget {
        let look = doc.add_object(crate::pdf::appearance(rect[2] - rect[0], rect[3] - rect[1], lines));
        let mut ap = Dictionary::new();
        ap.set("N", Object::Reference(look));
        widget.set("AP", ap);
    }
    let widget_id = doc.add_object(widget);
    // The page lists the widget as an annotation.
    let annots = doc.get_dictionary_mut(page).map_err(fail)?;
    match annots.get_mut(b"Annots") {
        Ok(Object::Array(a)) => a.push(Object::Reference(widget_id)),
        _ => annots.set("Annots", vec![Object::Reference(widget_id)]),
    }
    match form.get_mut(b"Fields") {
        Ok(Object::Array(a)) => a.push(Object::Reference(widget_id)),
        _ => form.set("Fields", vec![Object::Reference(widget_id)]),
    }
    form.set("SigFlags", 3i64);
    // The audit trail as an embedded file, with the certification.
    let spec = match at.certify {
        Some(trail) => {
            let mut file = Dictionary::new();
            file.set("Type", Object::Name(b"EmbeddedFile".to_vec()));
            file.set("Subtype", Object::Name(b"application#2Fjson".to_vec()));
            let stream = doc.add_object(Stream::new(file, trail.to_vec()));
            let mut ef = Dictionary::new();
            ef.set("F", Object::Reference(stream));
            let mut spec = Dictionary::new();
            spec.set("Type", Object::Name(b"Filespec".to_vec()));
            spec.set("F", Object::string_literal("audit-trail.json"));
            spec.set("UF", Object::string_literal("audit-trail.json"));
            spec.set("AFRelationship", Object::Name(b"Supplement".to_vec()));
            spec.set("EF", ef);
            Some(doc.add_object(spec))
        }
        None => None,
    };
    let catalog = doc.get_dictionary_mut(root).map_err(fail)?;
    catalog.set("AcroForm", form);
    if let Some(spec_id) = spec {
        let mut perms = Dictionary::new();
        perms.set("DocMDP", Object::Reference(sig_id));
        catalog.set("Perms", perms);
        let mut names = Dictionary::new();
        names.set("Names", vec![Object::string_literal("audit-trail.json"), Object::Reference(spec_id)]);
        let mut tree = Dictionary::new();
        tree.set("EmbeddedFiles", names);
        if !catalog.has(b"Names") {
            catalog.set("Names", tree);
        }
        catalog.set("AF", vec![Object::Reference(spec_id)]);
    }

    let mut bytes = Vec::new();
    inc.save_to(&mut bytes).map_err(|e| format!("the signed PDF could not be written ({e})"))?;

    // Where the placeholders are written: the zeros of `/Contents <…>`, and the ByteRange's brackets.
    let zeros = format!("<{}>", "0".repeat(at.room * 2));
    let start = find_last(&bytes, zeros.as_bytes()).ok_or("the signature's place cannot be found")?;
    let end = start + zeros.len();
    let br_key = find_last(&bytes[..start], b"/ByteRange").ok_or("the ByteRange cannot be found")?;
    let open = br_key + bytes[br_key..].iter().position(|b| *b == b'[').ok_or("the ByteRange cannot be found")?;
    let close = open + bytes[open..].iter().position(|b| *b == b']').ok_or("the ByteRange cannot be found")?;
    let ranges = format!("0 {start} {end} {}", bytes.len() - end);
    if ranges.len() > close - open - 1 {
        return Err("the ByteRange does not fit its place".into());
    }
    let mut written = ranges.into_bytes();
    written.resize(close - open - 1, b' ');
    bytes[open + 1..close].copy_from_slice(&written);
    Ok(bytes)
}

/// The signed attributes of a signature over `placed` (made by [`place`]) by the holder of `own`: content type, the digest
/// of every byte but the contents, and the signing certificate (PAdES baseline: no signing time).
pub fn attributes(placed: &[u8], hash: Hash, own: &Certificate) -> std::result::Result<SetOfVec<Attribute>, String> {
    let (b, c) = ranges(placed).map_err(str::to_string)?;
    let covered = hash.digest(&[&placed[..b], &placed[c..]]);
    let cert_hash = Sha256::digest(own.to_der().map_err(|e| e.to_string())?);
    let signing_certificate = SigningCertificateV2 { certs: vec![EssCertId { hash: OctetString::new(cert_hash.to_vec()).map_err(|e| e.to_string())? }] };
    let any = |v: &dyn EncodeAny| v.any();
    let mut attributes = SetOfVec::new();
    for a in [
        attribute("1.2.840.113549.1.9.3", any(&oid("1.2.840.113549.1.7.1")))?,
        attribute("1.2.840.113549.1.9.4", any(&OctetString::new(covered).map_err(|e| e.to_string())?))?,
        attribute("1.2.840.113549.1.9.16.2.47", any(&signing_certificate))?,
    ] {
        attributes.insert(a).map_err(|e| e.to_string())?;
    }
    Ok(attributes)
}

/// What is signed: the attributes as a SET (tag 0x31), not as the [0] they travel in.
pub fn signed_bytes(attributes: &SetOfVec<Attribute>) -> std::result::Result<Vec<u8>, String> {
    attributes.to_der().map_err(|e| e.to_string())
}

/// A signature over a placed PDF, ready to be written into it.
pub struct Signed {
    pub hash: Hash,
    pub attributes: SetOfVec<Attribute>,
    pub signature: Vec<u8>,
    /// The signature algorithm's OID (ECDSA with SHA-256 or SHA-384, or RSA PKCS#1 v1.5 with SHA-256).
    pub algorithm: ObjectIdentifier,
    /// The signer's certificate first.
    pub chain: Vec<Certificate>,
}

/// `placed` with the CMS of `signed` (and the time-stamp token, DER `ContentInfo`, when there is one) in its contents:
/// nothing else changes.
pub fn assemble(mut placed: Vec<u8>, signed: &Signed, token: Option<&[u8]>) -> std::result::Result<Vec<u8>, String> {
    let (b, c) = ranges(&placed).map_err(str::to_string)?;
    let own = signed.chain.first().ok_or("the signature has no certificate")?;
    let unsigned = match token {
        Some(t) => {
            let mut set = SetOfVec::new();
            set.insert(attribute("1.2.840.113549.1.9.16.2.14", Any::from_der(t).map_err(|e| format!("the time-stamp token: {e}"))?)?)
                .map_err(|e| e.to_string())?;
            Some(set)
        }
        None => None,
    };
    let mut digests = SetOfVec::new();
    digests.insert(AlgorithmIdentifierOwned { oid: signed.hash.oid(), parameters: None }).map_err(|e| e.to_string())?;
    let mut certs = SetOfVec::new();
    for cert in &signed.chain {
        certs.insert(cert.clone()).map_err(|e| e.to_string())?;
    }
    // RSA's algorithm identifier carries a NULL parameter; ECDSA's none.
    let parameters = (signed.algorithm == oid(RSA_SHA256)).then(|| Any::from_der(&[0x05, 0x00]).expect("NULL"));
    let mut infos = SetOfVec::new();
    infos
        .insert(SignerInfo {
            version: 1,
            issuer_and_serial: IssuerAndSerial { issuer: own.tbs_certificate.issuer.clone(), serial: own.tbs_certificate.serial_number.clone() },
            digest_algorithm: AlgorithmIdentifierOwned { oid: signed.hash.oid(), parameters: None },
            signed_attributes: signed.attributes.clone(),
            signature_algorithm: AlgorithmIdentifierOwned { oid: signed.algorithm, parameters },
            signature: OctetString::new(signed.signature.clone()).map_err(|e| e.to_string())?,
            unsigned_attributes: unsigned,
        })
        .map_err(|e| e.to_string())?;
    let cms = ContentInfo {
        kind: oid("1.2.840.113549.1.7.2"),
        content: SignedData {
            version: 1,
            digest_algorithms: digests,
            encapsulated: Encapsulated { kind: oid("1.2.840.113549.1.7.1") },
            certificates: Some(certs),
            signer_infos: infos,
        },
    }
    .to_der()
    .map_err(|e| e.to_string())?;
    let hexed = hex::encode(&cms);
    // The contents are `<hex…>` between the two ranges.
    if hexed.len() > c - b - 2 {
        return Err(format!("the signature ({} bytes) does not fit its place ({} bytes)", cms.len(), (c - b - 2) / 2));
    }
    placed[b + 1..b + 1 + hexed.len()].copy_from_slice(hexed.as_bytes());
    Ok(placed)
}

/// `placed` with a CMS a service made (one that returns CMS over the document's digest) written into its contents, once it
/// is checked to be over these bytes and to verify.
pub fn put(mut placed: Vec<u8>, cms: &[u8]) -> std::result::Result<Vec<u8>, String> {
    let (b, c) = ranges(&placed).map_err(str::to_string)?;
    let cms = trim_der(cms).ok_or("the service's signature is not DER")?;
    let checked = check_cms(cms, &placed[..b], &placed[c..]);
    if !checked.valid {
        return Err(format!("the service's signature does not check: {}", checked.problem.unwrap_or_default()));
    }
    let hexed = hex::encode(cms);
    if hexed.len() > c - b - 2 {
        return Err(format!("the signature ({} bytes) does not fit its place ({} bytes)", cms.len(), (c - b - 2) / 2));
    }
    placed[b + 1..b + 1 + hexed.len()].copy_from_slice(hexed.as_bytes());
    Ok(placed)
}

/// A PDF with the workspace seal's place made and signed, waiting only for its time stamp.
pub struct Begun {
    bytes: Vec<u8>,
    signed: Signed,
}

impl Begun {
    /// The signature value: what a time-stamping authority is asked to stamp (its SHA-256, `tsa::imprint_of`).
    pub fn signature(&self) -> &[u8] {
        &self.signed.signature
    }

    /// The finished PDF: the CMS, with the time-stamp token when there is one, patched into its place.
    pub fn finish(self, token: Option<&[u8]>) -> std::result::Result<Vec<u8>, String> {
        assemble(self.bytes, &self.signed, token)
    }
}

/// The workspace seal: its place in `pdf` (a last incremental revision: an invisible signature field on page 1, the
/// certification, the embedded audit trail), signed with `seal` at `time`.
pub fn begin(pdf: &[u8], seal: &SealKey, trail: &[u8], time: DateTime<Utc>) -> std::result::Result<Begun, String> {
    let bytes = place(pdf, &Place { certify: Some(trail), widget: None, room: PLACEHOLDER, name: "Ferrum Sign workspace seal" }, time)?;
    let hash = seal.key.hash();
    let attributes = attributes(&bytes, hash, seal.certificate())?;
    let signature = seal.key.sign(&signed_bytes(&attributes)?);
    Ok(Begun { bytes, signed: Signed { hash, attributes, signature, algorithm: seal.key.algorithm(), chain: seal.chain.clone() } })
}

/// The OID of RSA PKCS#1 v1.5 with SHA-256.
pub const RSA_SHA256: &str = "1.2.840.113549.1.1.11";

/// Whether `signature` is `cert`'s, under algorithm `algorithm`, over `message`: ECDSA on P-256 or P-384 (DER or the raw
/// `r ‖ s` a remote signing service may return) with the hash its OID names, or RSA PKCS#1 v1.5 with SHA-256 (verified
/// only: Sign never signs with RSA).
pub fn verifies(cert: &Certificate, algorithm: &str, message: &[u8], signature: &[u8]) -> bool {
    use p256::ecdsa::signature::hazmat::PrehashVerifier;
    let Ok(spki) = cert.tbs_certificate.subject_public_key_info.to_der() else { return false };
    let digest = match algorithm {
        "1.2.840.10045.4.3.3" => Hash::S384.digest(&[message]),
        "1.2.840.10045.4.3.2" | RSA_SHA256 => Hash::S256.digest(&[message]),
        _ => return false,
    };
    if algorithm == RSA_SHA256 {
        return <rsa::RsaPublicKey as rsa::pkcs8::DecodePublicKey>::from_public_key_der(&spki)
            .is_ok_and(|k| k.verify(rsa::Pkcs1v15Sign::new::<Sha256>(), &digest, signature).is_ok());
    }
    if let Ok(k) = p256::ecdsa::VerifyingKey::from_public_key_der(&spki) {
        let sig = p256::ecdsa::Signature::from_der(signature).or_else(|_| p256::ecdsa::Signature::from_slice(signature));
        return sig.is_ok_and(|s| k.verify_prehash(&digest, &s).is_ok());
    }
    if let Ok(k) = p384::ecdsa::VerifyingKey::from_public_key_der(&spki) {
        let sig = p384::ecdsa::Signature::from_der(signature).or_else(|_| p384::ecdsa::Signature::from_slice(signature));
        return sig.is_ok_and(|s| k.verify_prehash(&digest, &s).is_ok());
    }
    false
}

/// A value as the `Any` an attribute holds.
trait EncodeAny {
    fn any(&self) -> Any;
}

impl<T: Encode> EncodeAny for T {
    fn any(&self) -> Any {
        Any::from_der(&self.to_der().expect("a value encodes")).expect("an encoded value is an Any")
    }
}

fn find_last(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).rposition(|w| w == needle)
}

// ───────────────────────────── checking ─────────────────────────────

/// What checking a file's seal found.
#[derive(Debug, Clone, PartialEq)]
pub struct Checked {
    /// The signature verifies against the certificate in it, over every byte of the file but its own contents.
    pub valid: bool,
    /// Why not, when it is not.
    pub problem: Option<String>,
    pub subject: Option<String>,
    pub certificate_sha256: Option<String>,
    /// The time the authority's stamp states (seconds since 1970), when the signature carries one.
    pub timestamp: Option<i64>,
}

fn bad(problem: &str) -> Checked {
    Checked { valid: false, problem: Some(problem.into()), subject: None, certificate_sha256: None, timestamp: None }
}

/// The last signature of `pdf`, checked from the file alone: its ByteRange covers the whole file but the contents, the
/// digest in the CMS is that of those bytes, and the signature verifies under the certificate the CMS carries. `None` when
/// the file has no such signature.
pub fn check(pdf: &[u8]) -> Option<Checked> {
    find_last(pdf, b"/ByteRange")?;
    let (b, c) = match ranges(pdf) {
        Ok(r) => r,
        Err(m) => return Some(bad(m)),
    };
    // The contents between the two ranges: `<hex…>` padded with zeros.
    let Some(hex_part) = pdf.get(b + 1..c - 1).and_then(|h| std::str::from_utf8(h).ok()) else {
        return Some(bad("the signature's contents cannot be read"));
    };
    let Ok(der) = hex::decode(hex_part) else { return Some(bad("the signature's contents cannot be read")) };
    let Some(cms) = trim_der(&der) else { return Some(bad("the signature's contents cannot be read")) };
    Some(check_cms(cms, &pdf[..b], &pdf[c..]))
}

/// Every signature of `pdf`, oldest first, each checked over the revision it closes (the file up to the end of its
/// ByteRange).
pub fn each(pdf: &[u8]) -> Vec<Checked> {
    let mut ends: Vec<usize> = Vec::new();
    let mut at = 0;
    while let Some(i) = pdf[at..].windows(10).position(|w| w == b"/ByteRange").map(|i| at + i) {
        at = i + 10;
        let Some(open) = pdf[at..].iter().position(|b| *b == b'[').map(|p| at + p) else { break };
        let Some(close) = pdf[open..].iter().position(|b| *b == b']').map(|p| open + p) else { break };
        let nums: Vec<usize> = std::str::from_utf8(&pdf[open + 1..close]).unwrap_or_default().split_whitespace().filter_map(|n| n.parse().ok()).collect();
        if let [0, _, c, d] = nums[..] {
            if let Some(end) = c.checked_add(d).filter(|e| *e <= pdf.len() && !ends.contains(e)) {
                ends.push(end);
            }
        }
    }
    ends.sort_unstable();
    ends.into_iter().filter_map(|end| check(&pdf[..end])).collect()
}

/// The leading DER element of `bytes` (the rest being padding).
fn trim_der(bytes: &[u8]) -> Option<&[u8]> {
    let first = *bytes.get(1)?;
    let total = if first < 0x80 {
        2 + first as usize
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 {
            return None;
        }
        (2 + n).checked_add(bytes.get(2..2 + n)?.iter().fold(0usize, |a, x| (a << 8) | *x as usize))?
    };
    bytes.get(..total)
}

fn check_cms(cms: &[u8], before: &[u8], after: &[u8]) -> Checked {
    let Ok(info) = ContentInfo::from_der(cms) else { return bad("the signature is not a CMS signature") };
    let sd = info.content;
    let (Some(certs), Some(signer)) = (sd.certificates.as_ref(), sd.signer_infos.iter().next()) else { return bad("the signature holds no certificate") };
    let hash = if signer.digest_algorithm.oid == Hash::S384.oid() { Hash::S384 } else { Hash::S256 };
    let attribute = |kind: &str| signer.signed_attributes.iter().find(|a| a.oid == oid(kind)).and_then(|a| a.values.iter().next().cloned());
    let digest = attribute("1.2.840.113549.1.9.4").and_then(|v| v.decode_as::<OctetString>().ok());
    if digest.as_ref().map(|d| d.as_bytes().to_vec()) != Some(hash.digest(&[before, after])) {
        return bad("the file's bytes no longer match the signature's digest");
    }
    let Some(cert) = certs
        .iter()
        .find(|c| c.tbs_certificate.serial_number == signer.issuer_and_serial.serial && c.tbs_certificate.issuer == signer.issuer_and_serial.issuer)
    else {
        return bad("the signer's certificate is not in the signature");
    };
    let Ok(signed) = signer.signed_attributes.to_der() else { return bad("the signed attributes cannot be read") };
    let algorithm = signer.signature_algorithm.oid.to_string();
    if !matches!(algorithm.as_str(), "1.2.840.10045.4.3.2" | "1.2.840.10045.4.3.3" | RSA_SHA256) {
        return bad("the signature's algorithm is not one Sign checks");
    }
    if !verifies(cert, &algorithm, &signed, signer.signature.as_bytes()) {
        return bad("the signature does not verify under the certificate in it");
    }
    let timestamp = signer
        .unsigned_attributes
        .as_ref()
        .and_then(|u| u.iter().find(|a| a.oid == oid("1.2.840.113549.1.9.16.2.14")))
        .and_then(|a| a.values.iter().next())
        .and_then(|v| v.to_der().ok())
        .and_then(|t| crate::tsa::time_of(&t).ok());
    Checked {
        valid: true,
        problem: None,
        subject: Some(cert.tbs_certificate.subject.to_string()),
        certificate_sha256: cert.to_der().ok().map(|d| hex::encode(Sha256::digest(d))),
        timestamp,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::seal_key::Key;

    fn seal() -> SealKey {
        let key = Key::P256(p256::ecdsa::SigningKey::random(&mut p256::elliptic_curve::rand_core::OsRng));
        let cert = crate::seal_key::self_signed(&key, "Acme").unwrap();
        SealKey { key, chain: vec![cert] }
    }

    fn sealed_pdf() -> Vec<u8> {
        // A page PDF through the engine's own sealing: stamped with nothing, a certificate page added.
        let original = crate::pdf::tests::sample(&[(612.0, 792.0, 0)]);
        crate::pdf::seal(&original, &[], "T", &|_, _| vec![crate::pdf::Para::new("Certificate", 12.0)]).expect("a sealed pdf").bytes
    }

    #[test]
    fn the_seal_verifies_and_covers_everything_but_its_contents() {
        let seal = seal();
        let pdf = sealed_pdf();
        let begun = begin(&pdf, &seal, b"{\"events\":[]}", Utc::now()).expect("a place for the seal");
        let out = begun.finish(None).expect("signed");
        let checked = check(&out).expect("a signature");
        assert!(checked.valid, "{:?}", checked.problem);
        assert!(checked.subject.unwrap().contains("Sign seal"));
        // The ByteRange covers the whole file but the contents: two ranges and the gap are the file.
        let key = find_last(&out, b"/ByteRange").unwrap();
        let text = String::from_utf8_lossy(&out[key..key + 80]).to_string();
        assert!(text.contains("[0 "), "{text}");
        assert!(out.windows(10).any(|w| w == b"/DocMDP\n  ".as_slice()) || String::from_utf8_lossy(&out).contains("DocMDP"), "the file is certified");
        assert!(String::from_utf8_lossy(&out).contains("audit-trail.json"), "the audit trail is embedded");
    }

    /// Review M2: the signed attributes are PAdES baseline's: content type, digest, signing certificate, and no signing time.
    #[test]
    fn the_signed_attributes_carry_no_signing_time() {
        let out = begin(&sealed_pdf(), &seal(), b"{}", Utc::now()).unwrap().finish(None).unwrap();
        // The contents are the gap between the ByteRange's two ranges, `<hex…>`.
        let key = find_last(&out, b"/ByteRange").unwrap();
        let open = key + out[key..].iter().position(|b| *b == b'[').unwrap();
        let close = open + out[open..].iter().position(|b| *b == b']').unwrap();
        let nums: Vec<usize> = std::str::from_utf8(&out[open + 1..close]).unwrap().split_whitespace().map(|n| n.parse().unwrap()).collect();
        let der = hex::decode(&out[nums[1] + 1..nums[2] - 1]).unwrap();
        let info = ContentInfo::from_der(trim_der(&der).unwrap()).unwrap();
        let oids: Vec<String> = info.content.signer_infos.iter().next().unwrap().signed_attributes.iter().map(|a| a.oid.to_string()).collect();
        assert_eq!(oids.len(), 3, "{oids:?}");
        assert!(!oids.iter().any(|o| o == "1.2.840.113549.1.9.5"), "no signing time: {oids:?}");
    }

    /// One signer's approval revision of `pdf`, signed by `who`.
    fn approved(pdf: &[u8], who: &SealKey, name: &str) -> Vec<u8> {
        let at = Place {
            certify: None,
            widget: Some((1, [72.0, 72.0, 200.0, 50.0], vec![format!("Signed digitally by {name}"), "today".into()])),
            room: 16384,
            name,
        };
        let placed = place(pdf, &at, Utc::now()).unwrap();
        let attributes = attributes(&placed, Hash::S256, who.certificate()).unwrap();
        let signature = who.key.sign(&signed_bytes(&attributes).unwrap());
        assemble(placed, &Signed { hash: Hash::S256, attributes, signature, algorithm: who.key.algorithm(), chain: who.chain.clone() }, None).unwrap()
    }

    /// S11-G6: two signers' revisions, each signed with its own certificate: each verifies, the second keeps the first's bytes
    /// as they were, and the workspace's certification can still close the file.
    #[test]
    fn two_signer_revisions_both_verify() {
        let (a, b) = (seal(), seal());
        let first = approved(&sealed_pdf(), &a, "Ana");
        let one = check(&first).unwrap();
        assert!(one.valid, "{:?}", one.problem);
        let second = approved(&first, &b, "Ben");
        let two = check(&second).unwrap();
        assert!(two.valid, "{:?}", two.problem);
        assert_ne!(one.certificate_sha256, two.certificate_sha256, "the last signature is the second signer's");
        assert!(second.starts_with(&first), "an incremental revision: the first signer's bytes are kept as they were");
        assert!(String::from_utf8_lossy(&second).contains("/AP"), "the signature box has its look");
        let closed = begin(&second, &a, b"{}", Utc::now()).unwrap().finish(None).unwrap();
        assert!(check(&closed).unwrap().valid);
    }

    /// S11-G6: a service's signature is taken only over these attributes, by the signer's certificate, under the algorithm
    /// named; a CMS a service made over other bytes is not written in.
    #[test]
    fn a_provider_signature_over_other_attributes_is_refused() {
        let a = seal();
        let at = |name: &'static str| Place { certify: None, widget: None, room: 16384, name };
        let placed = place(&sealed_pdf(), &at("Ana"), Utc::now()).unwrap();
        let mine = attributes(&placed, Hash::S256, a.certificate()).unwrap();
        let message = signed_bytes(&mine).unwrap();
        let good = a.key.sign(&message);
        let ecdsa = "1.2.840.10045.4.3.2";
        assert!(verifies(a.certificate(), ecdsa, &message, &good));
        let raw = p256::ecdsa::Signature::from_der(&good).unwrap().to_bytes().to_vec();
        assert!(verifies(a.certificate(), ecdsa, &message, &raw), "r and s as a service may send them");
        let other = place(&sealed_pdf(), &at("Someone else"), Utc::now()).unwrap();
        let theirs = attributes(&other, Hash::S256, a.certificate()).unwrap();
        let over_theirs = a.key.sign(&signed_bytes(&theirs).unwrap());
        assert!(!verifies(a.certificate(), ecdsa, &message, &over_theirs), "over another revision's attributes");
        assert!(!verifies(seal().certificate(), ecdsa, &message, &good), "under another certificate");
        assert!(!verifies(a.certificate(), "1.2.840.10045.4.3.3", &message, &good), "under another algorithm");
        assert!(!verifies(a.certificate(), "1.2.3.4", &message, &good));
        // A CMS over the other revision's bytes, offered for this one.
        let signed_other = assemble(
            other,
            &Signed { hash: Hash::S256, attributes: theirs, signature: over_theirs, algorithm: a.key.algorithm(), chain: a.chain.clone() },
            None,
        )
        .unwrap();
        let (b, c) = ranges(&signed_other).unwrap();
        let cms = hex::decode(&signed_other[b + 1..c - 1]).unwrap();
        assert!(put(placed.clone(), &cms).unwrap_err().contains("does not check"));
        let right = assemble(
            placed.clone(),
            &Signed { hash: Hash::S256, attributes: mine, signature: good, algorithm: a.key.algorithm(), chain: a.chain.clone() },
            None,
        )
        .unwrap();
        let (b, c) = ranges(&right).unwrap();
        let cms = hex::decode(&right[b + 1..c - 1]).unwrap();
        assert!(check(&put(placed, &cms).unwrap()).unwrap().valid, "its own CMS goes in");
    }

    #[test]
    fn one_changed_byte_breaks_the_seal() {
        let seal = seal();
        let out = begin(&sealed_pdf(), &seal, b"{}", Utc::now()).unwrap().finish(None).unwrap();
        // A byte of the file's own pages and one just before the signature's place (the place itself, past the CMS, is padding
        // the ByteRange leaves out).
        let place = find_last(&out, b"/ByteRange").unwrap();
        for at in [20usize, place - 40] {
            let mut changed = out.clone();
            changed[at] ^= 0x01;
            assert!(!check(&changed).unwrap().valid, "a change at {at}");
        }
    }

    #[test]
    fn an_added_revision_breaks_the_certification() {
        let seal = seal();
        let mut out = begin(&sealed_pdf(), &seal, b"{}", Utc::now()).unwrap().finish(None).unwrap();
        out.extend_from_slice(b"\n%added later\n");
        let checked = check(&out).unwrap();
        assert!(!checked.valid && checked.problem.unwrap().contains("added or changed after"));
    }

    #[test]
    fn a_certified_pdf_is_refused_as_a_source() {
        let seal = seal();
        let out = begin(&sealed_pdf(), &seal, b"{}", Utc::now()).unwrap().finish(None).unwrap();
        assert!(begin(&out, &seal, b"{}", Utc::now()).err().unwrap().contains("already certified"));
    }
}
