//! PDF work for signing: checking an upload is a PDF that can be signed and measuring its pages,
//! stamping signers' entries onto the original pages, and appending the audit certificate as an
//! incremental update. The certificate prints the SHA-256 of everything before it — a byte-exact
//! prefix of the sealed file — so anyone holding the file can check the signed pages
//! (`head -c <bytes> sealed.pdf | sha256sum`) without trusting this server.
//!
//! Field positions are in points (1/72 inch) from the top-left corner of the page as displayed,
//! whatever its page box origin or `/Rotate`; every value is drawn inside its field's box.

use lopdf::xref::XrefType;
use lopdf::{Dictionary, Document, IncrementalDocument, LoadOptions, Object, ObjectId, Stream};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Largest PDF accepted (the platform's upload limit).
pub const MAX_BYTES: usize = 25 * 1024 * 1024;
pub const MAX_PAGES: usize = 1000;
/// Largest size one object or xref stream may inflate to while a PDF loads (decompression bombs).
const MAX_INFLATE: usize = 128 * 1024 * 1024;
/// Smallest font size a value is shrunk to before it no longer fits its box.
pub const MIN_FONT: f64 = 4.0;
const MAX_FONT: f64 = 12.0;
/// Helvetica's cap height, for centring text vertically in a box.
const CAP_HEIGHT: f64 = 0.718;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PageSize {
    pub width: f64,
    pub height: f64,
}

/// What a person is told about a file that is not a PDF: a generated page document is HTML where the server has no
/// PDF service, and Sign signs PDFs only.
pub const NOT_A_PDF: &str = "the file is not a PDF. A page made on a server without a PDF service (FERRUM_PDF_URL) is HTML, which Sign cannot sign: set that service up, or upload a PDF";

/// Opens a PDF that can be signed: `%PDF-` magic, a successful parse, no encryption.
pub fn load(bytes: &[u8]) -> Result<Document, String> {
    if bytes.len() > MAX_BYTES {
        return Err(format!("the PDF is larger than {} MB", MAX_BYTES >> 20));
    }
    if !bytes.starts_with(b"%PDF-") {
        return Err(NOT_A_PDF.into());
    }
    let options = LoadOptions { max_decompressed_size: Some(MAX_INFLATE), ..Default::default() };
    let doc = Document::load_mem_with_options(bytes, options).map_err(|e| format!("the PDF cannot be read ({e})"))?;
    if doc.is_encrypted() || doc.was_encrypted() {
        return Err("password-protected PDFs cannot be signed; remove the protection first".into());
    }
    Ok(doc)
}

/// Checks that `bytes` is a PDF that can be signed and returns the size of each page as displayed.
pub fn inspect(bytes: &[u8]) -> Result<Vec<PageSize>, String> {
    let doc = load(bytes)?;
    let pages = doc.get_pages();
    if pages.is_empty() {
        return Err("the PDF has no pages".into());
    }
    if pages.len() > MAX_PAGES {
        return Err(format!("the PDF has more than {MAX_PAGES} pages"));
    }
    pages.iter().map(|(n, id)| geometry(&doc, *id).map(|g| g.size()).map_err(|e| format!("page {n}: {e}"))).collect()
}

// ───────────────────────────── page geometry ─────────────────────────────

/// A page's visible box in user space and its display rotation (0, 90, 180 or 270, clockwise).
#[derive(Debug, Clone, Copy)]
struct Geometry {
    llx: f64,
    lly: f64,
    urx: f64,
    ury: f64,
    rotate: i64,
}

impl Geometry {
    fn size(&self) -> PageSize {
        let (w, h) = (round2(self.urx - self.llx), round2(self.ury - self.lly));
        if self.rotate % 180 == 90 { PageSize { width: h, height: w } } else { PageSize { width: w, height: h } }
    }

    /// `cm` operands mapping display space (origin at the bottom-left of the page as shown, y up)
    /// to user space.
    fn ctm(&self) -> [f64; 6] {
        let Geometry { llx, lly, urx, ury, rotate } = *self;
        match rotate {
            90 => [0.0, 1.0, -1.0, 0.0, urx, lly],
            180 => [-1.0, 0.0, 0.0, -1.0, urx, ury],
            270 => [0.0, -1.0, 1.0, 0.0, llx, ury],
            _ => [1.0, 0.0, 0.0, 1.0, llx, lly],
        }
    }
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

/// A page attribute, inherited from the page tree when the page does not set it.
fn inherited<'a>(doc: &'a Document, page: ObjectId, key: &[u8]) -> Option<&'a Object> {
    let mut node = doc.get_dictionary(page).ok()?;
    for _ in 0..64 {
        if let Ok(v) = node.get(key) {
            return Some(v);
        }
        node = doc.get_dictionary(node.get(b"Parent").ok()?.as_reference().ok()?).ok()?;
    }
    None
}

fn deref<'a>(doc: &'a Document, o: &'a Object) -> &'a Object {
    match o {
        Object::Reference(id) => doc.get_object(*id).unwrap_or(o),
        _ => o,
    }
}

fn number(doc: &Document, o: &Object) -> Option<f64> {
    match deref(doc, o) {
        Object::Integer(i) => Some(*i as f64),
        Object::Real(r) => Some(f64::from(*r)),
        _ => None,
    }
}

fn rect(doc: &Document, o: &Object) -> Option<[f64; 4]> {
    let a = deref(doc, o).as_array().ok()?;
    if a.len() != 4 {
        return None;
    }
    let v: Vec<f64> = a.iter().map(|x| number(doc, x)).collect::<Option<_>>()?;
    Some([v[0].min(v[2]), v[1].min(v[3]), v[0].max(v[2]), v[1].max(v[3])])
}

fn geometry(doc: &Document, page: ObjectId) -> Result<Geometry, String> {
    let media = inherited(doc, page, b"MediaBox").and_then(|o| rect(doc, o)).unwrap_or([0.0, 0.0, 612.0, 792.0]);
    // The visible area is the crop box clipped to the media box.
    let b = match inherited(doc, page, b"CropBox").and_then(|o| rect(doc, o)) {
        Some(c) => [c[0].max(media[0]), c[1].max(media[1]), c[2].min(media[2]), c[3].min(media[3])],
        None => media,
    };
    if !(b.iter().all(|v| v.is_finite()) && b[2] - b[0] >= 1.0 && b[3] - b[1] >= 1.0) {
        return Err("the page has an empty page box".into());
    }
    let rotate = inherited(doc, page, b"Rotate").and_then(|o| deref(doc, o).as_i64().ok()).map(|r| r.rem_euclid(360)).filter(|r| r % 90 == 0).unwrap_or(0);
    Ok(Geometry { llx: b[0], lly: b[1], urx: b[2], ury: b[3], rotate })
}

// ───────────────────────────── text in a standard font ─────────────────────────────

/// Helvetica advance widths (1/1000 em) for WinAnsiEncoding codes 32..=255, from Adobe's AFM
/// (the oblique face shares them). Undefined codes are never produced by [`encode`].
#[rustfmt::skip]
const HELVETICA: [u16; 224] = [
    278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278,
    556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556,
    1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778,
    667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556,
    333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556,
    556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584, 350,
    556, 350, 222, 556, 333, 1000, 556, 556, 333, 1000, 667, 333, 1000, 350, 611, 350,
    350, 222, 222, 333, 333, 350, 556, 1000, 333, 1000, 500, 333, 944, 350, 500, 667,
    278, 333, 556, 556, 556, 556, 260, 556, 333, 737, 370, 556, 584, 333, 737, 333,
    400, 584, 333, 333, 333, 556, 537, 278, 333, 333, 365, 556, 834, 834, 834, 611,
    667, 667, 667, 667, 667, 667, 1000, 722, 667, 667, 667, 667, 278, 278, 278, 278,
    722, 722, 778, 778, 778, 778, 778, 584, 778, 722, 722, 722, 722, 667, 667, 611,
    556, 556, 556, 556, 556, 556, 889, 500, 556, 556, 556, 556, 278, 278, 278, 278,
    556, 556, 556, 556, 556, 556, 556, 584, 611, 556, 556, 556, 556, 500, 556, 500,
];

/// Base letters of U+0100..=U+017F (Latin Extended-A), so Polish, Czech, Turkish, Hungarian...
/// names keep their letters when the standard fonts lack the accent.
const LATIN_EXT_A: &[u8; 128] =
    b"AaAaAaCcCcCcCcDdDdEeEeEeEeEeGgGgGgGgHhHhIiIiIiIiIiIiJjKkkLlLlLlLlLlNnNnNnnNnOoOoOoOoRrRrRrSsSsSsSsTtTtTtUuUuUuUuUuUuWwYyYZzZzZzs";

/// The WinAnsiEncoding byte that shows `c` in a standard font: Latin-1 and the Windows-1252
/// extras as themselves, Latin Extended-A letters as their base letter, anything else as `?`.
pub fn win_ansi(c: char) -> u8 {
    let cp = c as u32;
    match cp {
        0x20..=0x7E | 0xA0..=0xFF => cp as u8,
        _ => match c {
            '\t' => b' ',
            '€' => 128,
            '‚' => 130,
            'ƒ' => 131,
            '„' => 132,
            '…' => 133,
            '†' => 134,
            '‡' => 135,
            'ˆ' => 136,
            '‰' => 137,
            'Š' => 138,
            '‹' => 139,
            'Œ' => 140,
            'Ž' => 142,
            '‘' => 145,
            '’' => 146,
            '“' => 147,
            '”' => 148,
            '•' => 149,
            '–' => 150,
            '—' => 151,
            '˜' => 152,
            '™' => 153,
            'š' => 154,
            '›' => 155,
            'œ' => 156,
            'ž' => 158,
            'Ÿ' => 159,
            'Ș' => b'S',
            'ș' => b's',
            'Ț' => b'T',
            'ț' => b't',
            _ if (0x100..=0x17F).contains(&cp) => LATIN_EXT_A[(cp - 0x100) as usize],
            _ => b'?',
        },
    }
}

/// Whether the standard fonts show every character of `text` (WinAnsi; Latin Extended-A as base letters). Text they cannot
/// show (Devanagari, Arabic, …) is drawn by the signer's browser and stamped as an image (SGN-14).
pub fn shows(text: &str) -> bool {
    text.chars().filter(|c| !c.is_control()).all(|c| c == '?' || win_ansi(c) != b'?')
}

/// Text as WinAnsi bytes for a standard font (control characters dropped).
pub fn encode(text: &str) -> Vec<u8> {
    text.chars().filter(|c| !c.is_control() || *c == '\t').map(win_ansi).collect()
}

fn units(bytes: &[u8]) -> f64 {
    bytes.iter().map(|b| f64::from(HELVETICA.get(usize::from(*b).wrapping_sub(32)).copied().unwrap_or(556))).sum::<f64>() / 1000.0
}

/// Width of `text` in Helvetica at `size` points.
#[cfg(test)]
pub fn text_width(text: &str, size: f64) -> f64 {
    units(&encode(text)) * size
}

fn padding(w: f64) -> f64 {
    (w * 0.05).min(2.0)
}

/// The font size `text` is drawn at in a `w` × `h` box: up to 12 pt (or 75% of the box height),
/// shrunk to fit the width; `None` when it would need less than [`MIN_FONT`].
pub fn fit_text(text: &str, w: f64, h: f64) -> Option<f64> {
    let by_height = (h * 0.75).min(MAX_FONT);
    let u = units(&encode(text));
    let size = if u > 0.0 { by_height.min((w - 2.0 * padding(w)) / u) } else { by_height };
    (size >= MIN_FONT).then_some(size)
}

/// The size a Text mark of `text` takes in a `w` × `h` box (what [`stamp_page`] draws it at).
pub fn text_size(text: &str, w: f64, h: f64) -> f64 {
    fit_text(text, w, h).unwrap_or(MIN_FONT)
}

/// A number for a content stream: at most three decimals, no exponent.
fn num(v: f64) -> String {
    let s = format!("{:.3}", (v * 1000.0).round() / 1000.0);
    let s = s.trim_end_matches('0').trim_end_matches('.');
    if s == "-0" || s.is_empty() { "0".into() } else { s.to_string() }
}

fn font_dict(base: &str) -> Dictionary {
    let mut d = Dictionary::new();
    d.set("Type", Object::Name(b"Font".to_vec()));
    d.set("Subtype", Object::Name(b"Type1".to_vec()));
    d.set("BaseFont", Object::Name(base.as_bytes().to_vec()));
    d.set("Encoding", Object::Name(b"WinAnsiEncoding".to_vec()));
    d
}

fn compressed(dict: Dictionary, content: Vec<u8>) -> Stream {
    let mut s = Stream::new(dict, content);
    // Compression is an optimisation: an uncompressed stream is just as valid.
    let _ = s.compress();
    s
}

// ───────────────────────────── stamping ─────────────────────────────

/// A decoded image: 8-bit RGB samples and, when it has transparency, 8-bit alpha samples.
#[derive(Debug, Clone)]
pub struct Image {
    pub width: u32,
    pub height: u32,
    pub rgb: Vec<u8>,
    pub alpha: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub enum Mark {
    /// A drawn signature or initials, fitted inside the box keeping its proportions.
    Image(Image),
    /// A typed signature or initials (oblique, ink blue).
    Typed(String),
    /// Plain text: a name, a date, a text field.
    Text(String),
    /// A ticked checkbox.
    Check,
    /// A value set by the PDF service: a one-page PDF placed in the box (a value the standard fonts cannot show).
    Page(Vec<u8>),
}

/// One value to draw: `page` counts from 1; the box is in points from the top-left corner of
/// the page as displayed.
#[derive(Debug, Clone)]
pub struct Stamp {
    pub page: u32,
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
    pub mark: Mark,
}

/// One paragraph of the certificate.
#[derive(Debug, Clone)]
pub struct Para {
    pub text: String,
    pub size: f64,
    pub indent: f64,
    pub space_before: f64,
    pub muted: bool,
}

impl Para {
    pub fn new(text: impl Into<String>, size: f64) -> Para {
        Para { text: text.into(), size, indent: 0.0, space_before: 0.0, muted: false }
    }
    pub fn indent(mut self, v: f64) -> Para {
        self.indent = v;
        self
    }
    pub fn before(mut self, v: f64) -> Para {
        self.space_before = v;
        self
    }
    pub fn muted(mut self) -> Para {
        self.muted = true;
        self
    }
}

/// The sealed PDF: the signed document (the original pages with every value stamped) followed
/// by the certificate pages as an incremental update.
#[derive(Debug, Clone)]
pub struct Sealed {
    pub bytes: Vec<u8>,
    /// Length of the signed document, a prefix of `bytes`.
    pub signed_len: usize,
    /// SHA-256 (hex) of that prefix, as printed on the certificate.
    pub signed_sha256: String,
    pub pages: usize,
}

/// The original pages with every value stamped, written so a certificate can follow as an incremental update.
#[derive(Debug, Clone)]
pub struct Stamped {
    pub bytes: Vec<u8>,
    /// SHA-256 (hex) of `bytes`.
    pub sha256: String,
    /// The first page's size: what a certificate after it is set in.
    first: PageSize,
}

/// Stamps `stamps` onto `original`.
pub fn stamp(original: &[u8], stamps: &[Stamp]) -> Result<Stamped, String> {
    let mut doc = load(original)?;
    let pages = doc.get_pages();
    let mut by_page: BTreeMap<u32, Vec<&Stamp>> = BTreeMap::new();
    for s in stamps {
        if !pages.contains_key(&s.page) {
            return Err(format!("page {} does not exist", s.page));
        }
        by_page.entry(s.page).or_default().push(s);
    }
    let fonts = (doc.add_object(font_dict("Helvetica")), doc.add_object(font_dict("Helvetica-Oblique")));
    for (n, list) in &by_page {
        stamp_page(&mut doc, pages[n], list, fonts).map_err(|e| format!("page {n}: {e}"))?;
    }
    let first = geometry(&doc, *pages.get(&1).ok_or("the PDF has no pages")?)?.size();
    // Written with a classic cross-reference table, so the certificate can follow as an
    // incremental update whatever the original used.
    doc.reference_table.cross_reference_type = XrefType::CrossReferenceTable;
    let mut signed = Vec::new();
    doc.save_to(&mut signed).map_err(|e| format!("the signed PDF could not be written ({e})"))?;
    let sha256 = hex::encode(Sha256::digest(&signed));
    Ok(Stamped { bytes: signed, sha256, first })
}

/// Stamps `stamps` onto `original`, then appends the certificate that `certificate` writes when
/// given the signed document's length and SHA-256; `footer` is printed on each certificate page.
pub fn seal(original: &[u8], stamps: &[Stamp], footer: &str, certificate: &dyn Fn(usize, &str) -> Vec<Para>) -> Result<Sealed, String> {
    let Stamped { bytes: signed, sha256: signed_sha256, first } = stamp(original, stamps)?;
    let signed_len = signed.len();
    let paras = certificate(signed_len, &signed_sha256);
    // The certificate uses the first page's size unless that is too small to read.
    let size = if first.width >= 300.0 && first.height >= 300.0 { first } else { PageSize { width: 595.28, height: 841.89 } };
    let bytes = append_certificate(signed, &paras, size, footer)?;
    let check = load(&bytes).map_err(|e| format!("the sealed PDF does not read back: {e}"))?;
    Ok(Sealed { pages: check.get_pages().len(), bytes, signed_len, signed_sha256 })
}

/// The page's resources as an owned dictionary (its own or inherited), with `Font` and `XObject`
/// owned too, so adding entries never changes objects other pages share.
fn own_resources(doc: &Document, page: ObjectId) -> Dictionary {
    let dict_of = |o: &Object| match deref(doc, o) {
        Object::Dictionary(d) => Some(d.clone()),
        _ => None,
    };
    let mut res = inherited(doc, page, b"Resources").and_then(dict_of).unwrap_or_default();
    for key in ["Font", "XObject"] {
        let sub = res.get(key.as_bytes()).ok().and_then(dict_of).unwrap_or_default();
        res.set(key, sub);
    }
    res
}

/// A resource name not used yet: `{base}{n}`.
fn fresh_name(dict: &Dictionary, base: &str) -> String {
    (0u32..).map(|i| format!("{base}{i}")).find(|n| !dict.has(n.as_bytes())).unwrap_or_else(|| base.to_string())
}

/// A one-page PDF (a value the PDF service printed) as a Form XObject of `doc`: its page's content, and every object its
/// resources reach copied in with new ids. Answers the form and the page's media box (the form's `BBox`).
fn place_page(doc: &mut Document, bytes: &[u8]) -> Result<(ObjectId, [f64; 4]), String> {
    let src = Document::load_mem(bytes).map_err(|e| format!("a printed value cannot be read ({e})"))?;
    let pages = src.get_pages();
    if pages.len() != 1 {
        return Err("a printed value is not one page".into());
    }
    let page = *pages.values().next().ok_or("a printed value is not one page")?;
    let media = inherited(&src, page, b"MediaBox").and_then(|o| rect(&src, o)).ok_or("a printed value has no page box")?;
    if !(media[2] - media[0] >= 1.0 && media[3] - media[1] >= 1.0) {
        return Err("a printed value has an empty page box".into());
    }
    let resources = match inherited(&src, page, b"Resources").map(|o| deref(&src, o)) {
        Some(Object::Dictionary(d)) => d.clone(),
        _ => Dictionary::new(),
    };
    let mut map = BTreeMap::new();
    let resources = import(&Object::Dictionary(resources), &src, doc, &mut map);
    let mut dict = Dictionary::new();
    dict.set("Type", Object::Name(b"XObject".to_vec()));
    dict.set("Subtype", Object::Name(b"Form".to_vec()));
    dict.set("BBox", media.iter().map(|v| Object::Real(*v as f32)).collect::<Vec<_>>());
    dict.set("Resources", resources);
    Ok((doc.add_object(compressed(dict, src.get_page_content(page))), media))
}

/// `obj` of `src` copied into `doc`: each object it refers to copied once with a new id (`map`, filled before descending,
/// so cycles end), dictionaries, arrays and streams walked; a `Parent` key is dropped.
fn import(obj: &Object, src: &Document, doc: &mut Document, map: &mut BTreeMap<ObjectId, ObjectId>) -> Object {
    let dict = |d: &Dictionary, doc: &mut Document, map: &mut BTreeMap<ObjectId, ObjectId>| {
        let mut out = Dictionary::new();
        for (k, v) in d.iter() {
            if k.as_slice() != b"Parent" {
                out.set(k.clone(), import(v, src, doc, map));
            }
        }
        out
    };
    match obj {
        Object::Reference(id) => {
            if let Some(n) = map.get(id) {
                return Object::Reference(*n);
            }
            let n = doc.new_object_id();
            map.insert(*id, n);
            let target = src.get_object(*id).cloned().unwrap_or(Object::Null);
            let copied = import(&target, src, doc, map);
            doc.objects.insert(n, copied);
            Object::Reference(n)
        }
        Object::Dictionary(d) => Object::Dictionary(dict(d, doc, map)),
        Object::Array(a) => Object::Array(a.iter().map(|o| import(o, src, doc, map)).collect()),
        Object::Stream(s) => {
            let mut copy = s.clone();
            copy.dict = dict(&s.dict, doc, map);
            Object::Stream(copy)
        }
        other => other.clone(),
    }
}

fn image_xobject(doc: &mut Document, img: &Image) -> ObjectId {
    let base = |space: &str| {
        let mut d = Dictionary::new();
        d.set("Type", Object::Name(b"XObject".to_vec()));
        d.set("Subtype", Object::Name(b"Image".to_vec()));
        d.set("Width", i64::from(img.width));
        d.set("Height", i64::from(img.height));
        d.set("ColorSpace", Object::Name(space.as_bytes().to_vec()));
        d.set("BitsPerComponent", 8i64);
        d
    };
    let mut dict = base("DeviceRGB");
    if let Some(alpha) = &img.alpha {
        let mask = doc.add_object(compressed(base("DeviceGray"), alpha.clone()));
        dict.set("SMask", mask);
    }
    doc.add_object(compressed(dict, img.rgb.clone()))
}

fn stamp_page(doc: &mut Document, page: ObjectId, stamps: &[&Stamp], fonts: (ObjectId, ObjectId)) -> Result<(), String> {
    let g = geometry(doc, page)?;
    let size = g.size();
    let mut res = own_resources(doc, page);
    let font_name = fresh_name(res.get(b"Font").and_then(Object::as_dict).map_err(|e| e.to_string())?, "FerrumSignF");
    let oblique_name = format!("{font_name}O");
    let mut images: Vec<(String, ObjectId)> = Vec::new();
    let c = g.ctm();
    // `Q` first: it balances the `q` put before the page's own content, so the stamps start
    // from the page's initial graphics state whatever that content left behind.
    let mut out = format!("Q\nq\n{} {} {} {} {} {} cm\n", num(c[0]), num(c[1]), num(c[2]), num(c[3]), num(c[4]), num(c[5]));
    for s in stamps {
        if !(s.width > 0.0 && s.height > 0.0 && s.x >= 0.0 && s.y >= 0.0) {
            return Err("a field box is empty or negative".into());
        }
        // Display space has its origin at the bottom-left: flip the top-left based box.
        let (x, y, w, h) = (s.x, size.height - s.y - s.height, s.width, s.height);
        out.push_str(&format!("q\n{} {} {} {} re W n\n", num(x), num(y), num(w), num(h)));
        match &s.mark {
            Mark::Image(img) => {
                if img.width == 0 || img.height == 0 {
                    return Err("an empty image".into());
                }
                let (iw, ih) = (f64::from(img.width), f64::from(img.height));
                let scale = (w / iw).min(h / ih);
                let (dw, dh) = (iw * scale, ih * scale);
                let name = format!("FerrumSignIm{}", images.len());
                let xobjects = res.get(b"XObject").and_then(Object::as_dict).map_err(|e| e.to_string())?;
                let name = if xobjects.has(name.as_bytes()) { fresh_name(xobjects, &format!("{name}_")) } else { name };
                images.push((name.clone(), image_xobject(doc, img)));
                out.push_str(&format!("{} 0 0 {} {} {} cm /{name} Do\n", num(dw), num(dh), num(x + (w - dw) / 2.0), num(y + (h - dh) / 2.0)));
            }
            Mark::Typed(text) | Mark::Text(text) => {
                let typed = matches!(s.mark, Mark::Typed(_));
                let (bh, color) = if typed { (h * 1.1, "0.08 0.2 0.55 rg") } else { (h, "0 g") };
                let size = fit_text(text, w, bh).unwrap_or(MIN_FONT);
                let baseline = y + (h - size * CAP_HEIGHT) / 2.0;
                let font = if typed { &oblique_name } else { &font_name };
                out.push_str(&format!(
                    "BT\n/{font} {} Tf {color}\n{} {} Td <{}> Tj\nET\n",
                    num(size),
                    num(x + padding(w)),
                    num(baseline),
                    hex::encode(encode(text))
                ));
            }
            Mark::Page(bytes) => {
                let (form, [a, b, c, d]) = place_page(doc, bytes)?;
                let (sx, sy) = (w / (c - a), h / (d - b));
                let xobjects = res.get(b"XObject").and_then(Object::as_dict).map_err(|e| e.to_string())?;
                let taken: Vec<&String> = images.iter().map(|(n, _)| n).collect();
                let name = (0u32..).map(|i| format!("Fv{i}")).find(|n| !xobjects.has(n.as_bytes()) && !taken.contains(&n)).unwrap_or_default();
                images.push((name.clone(), form));
                out.push_str(&format!("q {} 0 0 {} {} {} cm /{name} Do Q\n", num(sx), num(sy), num(x - a * sx), num(y - b * sy)));
            }
            Mark::Check => {
                let side = w.min(h);
                let (ox, oy) = (x + (w - side) / 2.0, y + (h - side) / 2.0);
                let p = |fx: f64, fy: f64| format!("{} {}", num(ox + fx * side), num(oy + fy * side));
                out.push_str(&format!("0 G {} w 1 J 1 j\n{} m {} l {} l S\n", num((side * 0.12).max(0.6)), p(0.18, 0.52), p(0.42, 0.24), p(0.84, 0.80)));
            }
        }
        out.push_str("Q\n");
    }
    out.push_str("Q\n");

    if let Ok(Object::Dictionary(fd)) = res.get_mut(b"Font") {
        fd.set(font_name.as_str(), fonts.0);
        fd.set(oblique_name.as_str(), fonts.1);
    }
    if let Ok(Object::Dictionary(xd)) = res.get_mut(b"XObject") {
        for (name, id) in &images {
            xd.set(name.as_str(), *id);
        }
    }
    let existing = doc.get_page_contents(page);
    let open = doc.add_object(Stream::new(Dictionary::new(), b"q\n".to_vec()));
    let stamp = doc.add_object(compressed(Dictionary::new(), out.into_bytes()));
    let mut contents = vec![Object::Reference(open)];
    contents.extend(existing.into_iter().map(Object::Reference));
    contents.push(Object::Reference(stamp));
    let page_dict = doc.get_dictionary_mut(page).map_err(|e| e.to_string())?;
    page_dict.set("Resources", res);
    page_dict.set("Contents", Object::Array(contents));
    Ok(())
}

// ───────────────────────────── the certificate ─────────────────────────────

/// One laid-out line: x, baseline, size, muted, WinAnsi text.
type Line = (f64, f64, f64, bool, Vec<u8>);

/// Splits `text` into lines no wider than `max` at `size`, breaking between words and inside
/// words longer than a line (hashes, user agents).
fn wrap(text: &[u8], size: f64, max: f64) -> Vec<Vec<u8>> {
    let fits = |b: &[u8]| units(b) * size <= max;
    let mut lines = Vec::new();
    let mut cur: Vec<u8> = Vec::new();
    for word in text.split(|b| *b == b' ').filter(|w| !w.is_empty()) {
        let mut candidate = cur.clone();
        if !candidate.is_empty() {
            candidate.push(b' ');
        }
        candidate.extend_from_slice(word);
        if fits(&candidate) {
            cur = candidate;
            continue;
        }
        if !cur.is_empty() {
            lines.push(std::mem::take(&mut cur));
        }
        let mut rest = word;
        while !fits(rest) {
            let mut n = rest.len();
            while n > 1 && !fits(&rest[..n]) {
                n -= 1;
            }
            lines.push(rest[..n].to_vec());
            rest = &rest[n..];
        }
        cur = rest.to_vec();
    }
    if !cur.is_empty() || lines.is_empty() {
        lines.push(cur);
    }
    lines
}

fn layout(paras: &[Para], size: PageSize) -> Vec<Vec<Line>> {
    let margin = 50.0;
    let bottom = margin + 24.0;
    let mut pages: Vec<Vec<Line>> = vec![Vec::new()];
    let mut y = size.height - margin;
    for p in paras {
        let leading = p.size * 1.35;
        let max = size.width - 2.0 * margin - p.indent;
        for (i, line) in wrap(&encode(&p.text), p.size, max).into_iter().enumerate() {
            let gap = if i == 0 { p.space_before } else { 0.0 };
            if y - gap - leading < bottom && pages.last().is_some_and(|pg| !pg.is_empty()) {
                pages.push(Vec::new());
                y = size.height - margin;
            } else {
                y -= gap;
            }
            y -= leading;
            if let Some(pg) = pages.last_mut() {
                pg.push((margin + p.indent, y + p.size * 0.25, p.size, p.muted, line));
            }
        }
    }
    pages
}

fn append_certificate(signed: Vec<u8>, paras: &[Para], size: PageSize, footer: &str) -> Result<Vec<u8>, String> {
    let fail = |e: lopdf::Error| format!("the certificate could not be added ({e})");
    let prev = Document::load_mem(&signed).map_err(fail)?;
    let root = prev.catalog().and_then(|c| c.get(b"Pages")).and_then(Object::as_reference).map_err(fail)?;
    let existing_pages = prev.get_pages().len();
    let kids_ref = prev.get_dictionary(root).and_then(|d| d.get(b"Kids")).and_then(Object::as_reference).ok();
    let mut inc = IncrementalDocument::create_from(signed, prev);
    inc.opt_clone_object_to_new_document(root).map_err(fail)?;
    if let Some(k) = kids_ref {
        inc.opt_clone_object_to_new_document(k).map_err(fail)?;
    }
    let font = inc.new_document.add_object(font_dict("Helvetica"));
    let laid = layout(paras, size);
    let total = laid.len();
    let mut kids = Vec::with_capacity(total);
    for (i, lines) in laid.into_iter().enumerate() {
        let mut content = String::new();
        let foot = encode(&format!("{footer} · certificate page {} of {total}", i + 1));
        for (x, y, sz, muted, text) in lines.iter().map(|l| (l.0, l.1, l.2, l.3, &l.4)).chain(std::iter::once((50.0, 40.0, 7.5, true, &foot))) {
            content.push_str(&format!("BT /F1 {} Tf {} g {} {} Td <{}> Tj ET\n", num(sz), if muted { "0.4" } else { "0" }, num(x), num(y), hex::encode(text)));
        }
        let contents = inc.new_document.add_object(compressed(Dictionary::new(), content.into_bytes()));
        let mut fonts = Dictionary::new();
        fonts.set("F1", font);
        let mut resources = Dictionary::new();
        resources.set("Font", fonts);
        let mut page = Dictionary::new();
        page.set("Type", Object::Name(b"Page".to_vec()));
        page.set("Parent", root);
        page.set("MediaBox", vec![Object::Integer(0), Object::Integer(0), Object::Real(size.width as f32), Object::Real(size.height as f32)]);
        page.set("Resources", resources);
        page.set("Contents", contents);
        kids.push(Object::Reference(inc.new_document.add_object(page)));
    }
    let added = kids.len();
    let kids_array = match kids_ref {
        Some(k) => inc.new_document.get_object_mut(k).and_then(Object::as_array_mut).map_err(fail)?,
        None => inc.new_document.get_dictionary_mut(root).and_then(|d| d.get_mut(b"Kids")).and_then(Object::as_array_mut).map_err(fail)?,
    };
    kids_array.extend(kids);
    inc.new_document.get_dictionary_mut(root).map_err(fail)?.set("Count", (existing_pages + added) as i64);
    let mut out = Vec::new();
    inc.save_to(&mut out).map_err(|e| format!("the sealed PDF could not be written ({e})"))?;
    Ok(out)
}

/// A box in points from the top left of `page` as displayed, as a rectangle in the page's own space (an annotation's
/// `/Rect`).
pub fn user_rect(doc: &Document, page: ObjectId, b: [f64; 4]) -> Result<[f64; 4], String> {
    if !(b[2] > 0.0 && b[3] > 0.0 && b[0] >= 0.0 && b[1] >= 0.0) {
        return Err("a field box is empty or negative".into());
    }
    let g = geometry(doc, page)?;
    let (x, y) = (b[0], g.size().height - b[1] - b[3]);
    let c = g.ctm();
    let at = |dx: f64, dy: f64| (c[0] * dx + c[2] * dy + c[4], c[1] * dx + c[3] * dy + c[5]);
    let (p, q) = (at(x, y), at(x + b[2], y + b[3]));
    Ok([p.0.min(q.0), p.1.min(q.1), p.0.max(q.0), p.1.max(q.1)])
}

/// The look of a digital signature's box, `w` × `h`: its lines in ink blue, each as large as fits.
pub fn appearance(w: f64, h: f64, lines: &[String]) -> Stream {
    let rows = lines.len().max(1) as f64;
    let mut content = String::new();
    for (i, line) in lines.iter().enumerate() {
        let size = fit_text(line, w, h / rows).unwrap_or(MIN_FONT);
        let y = h - (i as f64 + 1.0) * h / rows + (h / rows - size * CAP_HEIGHT) / 2.0;
        content.push_str(&format!("BT /F1 {} Tf 0.08 0.2 0.55 rg {} {} Td <{}> Tj ET\n", num(size), num(padding(w)), num(y), hex::encode(encode(line))));
    }
    let mut fonts = Dictionary::new();
    fonts.set("F1", font_dict("Helvetica"));
    let mut resources = Dictionary::new();
    resources.set("Font", fonts);
    let mut dict = Dictionary::new();
    dict.set("Type", Object::Name(b"XObject".to_vec()));
    dict.set("Subtype", Object::Name(b"Form".to_vec()));
    dict.set("BBox", vec![Object::Integer(0), Object::Integer(0), Object::Real(w as f32), Object::Real(h as f32)]);
    dict.set("Resources", resources);
    compressed(dict, content.into_bytes())
}

/// A PDF of certificate pages alone (A4), for a document whose own pages carry digital signatures and must not change.
pub fn certificate_only(paras: &[Para], footer: &str) -> Result<Vec<u8>, String> {
    let mut doc = Document::with_version("1.7");
    let mut pages = Dictionary::new();
    pages.set("Type", Object::Name(b"Pages".to_vec()));
    pages.set("Kids", Vec::<Object>::new());
    pages.set("Count", 0i64);
    let pages_id = doc.add_object(pages);
    let mut catalog = Dictionary::new();
    catalog.set("Type", Object::Name(b"Catalog".to_vec()));
    catalog.set("Pages", pages_id);
    let catalog_id = doc.add_object(catalog);
    doc.trailer.set("Root", catalog_id);
    doc.reference_table.cross_reference_type = XrefType::CrossReferenceTable;
    let mut empty = Vec::new();
    doc.save_to(&mut empty).map_err(|e| format!("the certificate could not be written ({e})"))?;
    append_certificate(empty, paras, PageSize { width: 595.28, height: 841.89 }, footer)
}

// ───────────────────────────── a signature page ─────────────────────────────

/// Where the `n`th signer's signature box (from 0) sits on a signature page of width `width`: two columns, rows
/// 110 points apart from 150 points down, each box 200 by 50, in points from the top left.
pub fn signature_box(n: usize, width: f64) -> (f64, f64) {
    let x = if n.is_multiple_of(2) { 72.0 } else { (width / 2.0).max(300.0) };
    (x, 150.0 + (n / 2) as f64 * 110.0)
}

/// Signers one signature page holds.
pub const SIGNATURE_PAGE_HOLDS: usize = 12;

/// `original` with a page added at its end, the size of its last page, a box for each of `labels` (who signs there)
/// where [`signature_box`] places it. Added as an incremental update: the original's bytes stay its prefix.
pub fn with_signature_page(original: Vec<u8>, labels: &[String], size: PageSize) -> Result<Vec<u8>, String> {
    if labels.len() > SIGNATURE_PAGE_HOLDS {
        return Err(format!("a signature page holds {SIGNATURE_PAGE_HOLDS} signers"));
    }
    let fail = |e: lopdf::Error| format!("the signature page could not be added ({e})");
    let prev = load(&original)?;
    let root = prev.catalog().and_then(|c| c.get(b"Pages")).and_then(Object::as_reference).map_err(fail)?;
    let existing_pages = prev.get_pages().len();
    let kids_ref = prev.get_dictionary(root).and_then(|d| d.get(b"Kids")).and_then(Object::as_reference).ok();
    let mut inc = IncrementalDocument::create_from(original, prev);
    inc.opt_clone_object_to_new_document(root).map_err(fail)?;
    if let Some(k) = kids_ref {
        inc.opt_clone_object_to_new_document(k).map_err(fail)?;
    }
    let font = inc.new_document.add_object(font_dict("Helvetica"));
    let mut content = String::new();
    for (n, label) in labels.iter().enumerate() {
        let (x, top) = signature_box(n, size.width);
        let text: String = label.chars().take(60).collect();
        content.push_str(&format!("BT /F1 9 Tf 0 g {} {} Td <{}> Tj ET\n", num(x), num(size.height - top + 4.0), hex::encode(encode(&text))));
        content.push_str(&format!("0.5 w {} {} m {} {} l S\n", num(x), num(size.height - top - 50.0), num(x + 200.0), num(size.height - top - 50.0)));
    }
    let contents = inc.new_document.add_object(compressed(Dictionary::new(), content.into_bytes()));
    let mut fonts = Dictionary::new();
    fonts.set("F1", font);
    let mut resources = Dictionary::new();
    resources.set("Font", fonts);
    let mut page = Dictionary::new();
    page.set("Type", Object::Name(b"Page".to_vec()));
    page.set("Parent", root);
    page.set("MediaBox", vec![Object::Integer(0), Object::Integer(0), Object::Real(size.width as f32), Object::Real(size.height as f32)]);
    page.set("Resources", resources);
    page.set("Contents", contents);
    let added = Object::Reference(inc.new_document.add_object(page));
    let kids_array = match kids_ref {
        Some(k) => inc.new_document.get_object_mut(k).and_then(Object::as_array_mut).map_err(fail)?,
        None => inc.new_document.get_dictionary_mut(root).and_then(|d| d.get_mut(b"Kids")).and_then(Object::as_array_mut).map_err(fail)?,
    };
    kids_array.push(added);
    inc.new_document.get_dictionary_mut(root).map_err(fail)?.set("Count", (existing_pages + 1) as i64);
    let mut out = Vec::new();
    inc.save_to(&mut out).map_err(|e| format!("the signature page could not be written ({e})"))?;
    Ok(out)
}

#[cfg(test)]
pub(crate) mod tests {
    #[test]
    fn text_outside_winansi_is_known() {
        for latin in ["Zoë Ørsted", "Łukasz Żółw", "what?", "Ștefan", "€ 5"] {
            assert!(super::shows(latin), "{latin}");
        }
        for other in ["राम शर्मा", "محمد", "李雷", "Zoë 李"] {
            assert!(!super::shows(other), "{other}");
        }
    }

    use super::*;

    /// A PDF with the given `(width, height, rotate)` pages: the first page's resources and media
    /// box are inherited from the page tree, its content leaves a scaled CTM behind (unbalanced
    /// `q`), and the file uses a cross-reference stream.
    pub(crate) fn sample(pages: &[(f64, f64, i64)]) -> Vec<u8> {
        let mut doc = Document::with_version("1.7");
        let pages_id = doc.new_object_id();
        let font = doc.add_object(font_dict("Helvetica"));
        let mut fonts = Dictionary::new();
        fonts.set("F1", font);
        let mut res = Dictionary::new();
        res.set("Font", fonts);
        let res_id = doc.add_object(res);
        let mut kids = vec![];
        for (i, (w, h, rot)) in pages.iter().enumerate() {
            let body = format!("q 2 0 0 2 0 0 cm BT /F1 12 Tf 36 36 Td (Page {}) Tj ET", i + 1);
            let content = doc.add_object(Stream::new(Dictionary::new(), body.into_bytes()));
            let mut page = Dictionary::new();
            page.set("Type", Object::Name(b"Page".to_vec()));
            page.set("Parent", pages_id);
            page.set("Contents", content);
            if i > 0 {
                page.set("MediaBox", vec![Object::Integer(0), Object::Integer(0), Object::Real(*w as f32), Object::Real(*h as f32)]);
                page.set("Resources", res_id);
            }
            if *rot != 0 {
                page.set("Rotate", *rot);
            }
            kids.push(Object::Reference(doc.add_object(page)));
        }
        let (w0, h0, _) = pages[0];
        let mut tree = Dictionary::new();
        tree.set("Type", Object::Name(b"Pages".to_vec()));
        tree.set("Count", pages.len() as i64);
        tree.set("Kids", kids);
        tree.set("Resources", res_id);
        tree.set("MediaBox", vec![Object::Integer(0), Object::Integer(0), Object::Real(w0 as f32), Object::Real(h0 as f32)]);
        doc.objects.insert(pages_id, Object::Dictionary(tree));
        let mut catalog = Dictionary::new();
        catalog.set("Type", Object::Name(b"Catalog".to_vec()));
        catalog.set("Pages", pages_id);
        let catalog_id = doc.add_object(catalog);
        doc.trailer.set("Root", catalog_id);
        doc.reference_table.cross_reference_type = XrefType::CrossReferenceStream;
        let mut out = Vec::new();
        doc.save_to(&mut out).unwrap();
        out
    }

    fn page_text(doc: &Document, page: u32) -> String {
        let id = doc.get_pages()[&page];
        String::from_utf8_lossy(&doc.get_page_content(id)).to_string()
    }

    /// sign-font: a one-page PDF (a value the PDF service printed) is placed in its box as a form, scaled to it, with the
    /// objects its resources reach copied in (its font resolves in the stamped file).
    #[test]
    fn a_placed_page_draws_inside_its_box() {
        let value = sample(&[(100.0, 20.0, 0)]);
        let target = sample(&[(612.0, 792.0, 0)]);
        let out = stamp(&target, &[Stamp { page: 1, x: 72.0, y: 100.0, width: 200.0, height: 40.0, mark: Mark::Page(value) }]).unwrap();
        let doc = Document::load_mem(&out.bytes).unwrap();
        assert!(page_text(&doc, 1).contains("q 2 0 0 2 72 652 cm /Fv0 Do Q"), "{}", page_text(&doc, 1));
        let page = doc.get_pages()[&1];
        let res = doc.get_dictionary(page).unwrap().get(b"Resources").unwrap();
        let res = deref(&doc, res).as_dict().unwrap();
        let form = deref(&doc, res.get(b"XObject").unwrap()).as_dict().unwrap().get(b"Fv0").unwrap().as_reference().unwrap();
        let form = doc.get_object(form).unwrap().as_stream().unwrap();
        assert_eq!(form.dict.get(b"Subtype").unwrap().as_name().unwrap(), b"Form");
        let fonts = deref(&doc, form.dict.get(b"Resources").unwrap()).as_dict().unwrap().get(b"Font").unwrap();
        let f1 = deref(&doc, fonts).as_dict().unwrap().get(b"F1").unwrap();
        assert_eq!(deref(&doc, f1).as_dict().unwrap().get(b"BaseFont").unwrap().as_name().unwrap(), b"Helvetica", "the form's font is in the file");
        assert_eq!(inspect(&out.bytes).unwrap().len(), 1);
        assert!(
            stamp(
                &target,
                &[Stamp { page: 1, x: 72.0, y: 100.0, width: 200.0, height: 40.0, mark: Mark::Page(sample(&[(100.0, 20.0, 0), (100.0, 20.0, 0)])) }]
            )
            .is_err(),
            "one page only"
        );
    }

    #[test]
    fn a_signature_page_is_added_after_the_original() {
        let original = sample(&[(612.0, 792.0, 0), (612.0, 792.0, 0)]);
        let labels = ["Customer: Jane Doe".to_string(), "Company: Ravi".to_string(), "Witness: Ann".to_string()];
        let out = with_signature_page(original.clone(), &labels, PageSize { width: 612.0, height: 792.0 }).unwrap();
        assert!(out.starts_with(&original), "an incremental update: the original is its prefix");
        assert_eq!(inspect(&out).unwrap().len(), 3);
        assert_eq!((signature_box(0, 612.0), signature_box(1, 612.0), signature_box(2, 612.0)), ((72.0, 150.0), (306.0, 150.0), (72.0, 260.0)));
        let many: Vec<String> = (0..13).map(|n| format!("S{n}")).collect();
        assert!(with_signature_page(original, &many, PageSize { width: 612.0, height: 792.0 }).is_err());
    }

    #[test]
    fn inspects_pages_as_displayed() {
        let pdf = sample(&[(612.0, 792.0, 0), (595.0, 842.0, 90), (300.0, 200.0, -90)]);
        let sizes = inspect(&pdf).unwrap();
        assert_eq!(sizes, vec![PageSize { width: 612.0, height: 792.0 }, PageSize { width: 842.0, height: 595.0 }, PageSize { width: 200.0, height: 300.0 }]);
        assert!(inspect(b"%PDF-1.7\nnot really").is_err());
        assert!(inspect(b"PK\x03\x04 a zip file").unwrap_err().contains("not a PDF"));
        let mut cut = pdf.clone();
        cut.truncate(pdf.len() / 3);
        assert!(inspect(&cut).is_err(), "a truncated PDF is refused");
    }

    #[test]
    fn rotation_maps_display_space_to_user_space() {
        let apply = |m: [f64; 6], (x, y): (f64, f64)| (m[0] * x + m[2] * y + m[4], m[1] * x + m[3] * y + m[5]);
        // A portrait box shown rotated 90° clockwise is 792 wide and 612 tall: its displayed
        // bottom-left corner is the box's bottom-right... in user space terms (612, 0) rotated.
        let g = Geometry { llx: 0.0, lly: 0.0, urx: 612.0, ury: 792.0, rotate: 90 };
        assert_eq!(g.size(), PageSize { width: 792.0, height: 612.0 });
        assert_eq!(apply(g.ctm(), (0.0, 0.0)), (612.0, 0.0));
        assert_eq!(apply(g.ctm(), (792.0, 612.0)), (0.0, 792.0));
        let g = Geometry { llx: 10.0, lly: 20.0, urx: 110.0, ury: 220.0, rotate: 180 };
        assert_eq!(apply(g.ctm(), (0.0, 0.0)), (110.0, 220.0));
        let g = Geometry { llx: 0.0, lly: 0.0, urx: 612.0, ury: 792.0, rotate: 270 };
        assert_eq!(apply(g.ctm(), (0.0, 0.0)), (0.0, 792.0));
        assert_eq!(apply(g.ctm(), (792.0, 612.0)), (612.0, 0.0));
        let g = Geometry { llx: 5.0, lly: 7.0, urx: 100.0, ury: 100.0, rotate: 0 };
        assert_eq!(apply(g.ctm(), (1.0, 1.0)), (6.0, 8.0));
    }

    #[test]
    fn text_is_measured_encoded_and_fitted() {
        assert_eq!(text_width("Hi", 10.0), (722.0 + 222.0) / 100.0);
        assert_eq!(encode("Zoë – Łukasz Dvořák €5"), b"Zo\xeb \x96 Lukasz Dvor\xe1k \x805".to_vec());
        assert_eq!(encode("日本"), b"??".to_vec());
        assert_eq!(fit_text("Jane Doe", 200.0, 30.0), Some(12.0));
        let small = fit_text("A rather long company name, Inc.", 80.0, 30.0).unwrap();
        assert!(small < 12.0 && text_width("A rather long company name, Inc.", small) <= 80.0 - 2.0 * padding(80.0) + 1e-9);
        assert_eq!(fit_text(&"W".repeat(200), 50.0, 20.0), None);
        assert_eq!(num(1.0), "1");
        assert_eq!(num(-0.0001), "0");
        assert_eq!(num(12.3456), "12.346");
        let lines = wrap(&encode(&format!("SHA-256 {}", "a".repeat(200))), 8.0, 200.0);
        assert!(lines.len() > 2 && lines.iter().all(|l| units(l) * 8.0 <= 200.0));
    }

    #[test]
    fn seals_stamps_and_certificate_as_an_incremental_update() {
        let original = sample(&[(612.0, 792.0, 0), (595.0, 842.0, 90)]);
        let img = Image { width: 4, height: 2, rgb: vec![10; 24], alpha: Some(vec![255, 0, 255, 0, 255, 0, 255, 0]) };
        let stamps = vec![
            Stamp { page: 1, x: 72.0, y: 600.0, width: 200.0, height: 50.0, mark: Mark::Image(img) },
            Stamp { page: 1, x: 72.0, y: 660.0, width: 200.0, height: 20.0, mark: Mark::Text("Jane Doe".into()) },
            Stamp { page: 2, x: 400.0, y: 500.0, width: 150.0, height: 40.0, mark: Mark::Typed("Ravi Kumar".into()) },
            Stamp { page: 2, x: 20.0, y: 20.0, width: 12.0, height: 12.0, mark: Mark::Check },
        ];
        let long: Vec<Para> = (0..120).map(|i| Para::new(format!("Event {i}: viewed by someone"), 9.0)).collect();
        let sealed = seal(&original, &stamps, "SIGN-2026-00001", &|len, sha| {
            let mut p = vec![Para::new("Certificate of Completion", 18.0), Para::new(format!("Signed document: bytes 0-{len}, SHA-256 {sha}"), 9.0)];
            p.extend(long.clone());
            p
        })
        .unwrap();
        let doc = load(&sealed.bytes).unwrap();
        assert!(sealed.pages >= 4, "two pages and a certificate that needed more than one page");
        assert_eq!(doc.get_pages().len(), sealed.pages);
        assert_eq!(hex::encode(Sha256::digest(&sealed.bytes[..sealed.signed_len])), sealed.signed_sha256, "the signed document is a prefix");
        let signed = load(&sealed.bytes[..sealed.signed_len]).unwrap();
        assert_eq!(signed.get_pages().len(), 2, "the prefix alone is the stamped original");
        let p1 = page_text(&doc, 1);
        assert!(p1.starts_with("q\n") && p1.contains("(Page 1) Tj") && p1.contains("/FerrumSignIm0 Do") && p1.contains("<4a616e6520446f65> Tj"));
        assert!(p1.contains("Q\nq\n1 0 0 1 0 0 cm"), "{p1}");
        let p2 = page_text(&doc, 2);
        assert!(p2.contains("0 1 -1 0 595 0 cm"), "rotated page maps display space: {p2}");
        assert!(p2.contains("/FerrumSignF0O"), "typed signature in the oblique face");
        let cert = page_text(&doc, 3);
        assert!(cert.contains(&hex::encode(b"Certificate of Completion")));
        assert!(page_text(&doc, sealed.pages as u32).contains(&hex::encode(encode(&format!("certificate page {} of {}", sealed.pages - 2, sealed.pages - 2)))));
        // The second page's shared resources were copied, not changed.
        let first_res = own_resources(&doc, doc.get_pages()[&1]);
        assert!(first_res.get(b"Font").unwrap().as_dict().unwrap().has(b"F1"), "original fonts kept");
        assert!(seal(&original, &[Stamp { page: 9, x: 0.0, y: 0.0, width: 1.0, height: 1.0, mark: Mark::Check }], "x", &|_, _| vec![]).is_err());
    }
}
