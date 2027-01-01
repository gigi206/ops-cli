//! What this module has to get right is not "a good signature verifies" — that is the easy half,
//! and a parser that ignored the message entirely would pass it. Each test below names the bypass
//! it closes.

use super::*;

/// A clearsigned `Release`-shaped document and the RSA-4096 key that signed it, produced by GnuPG
/// with SHA-512 so the fixtures are a real implementation's output rather than this module's own
/// encoder read back. The key is exported twice: as a certificate carrying its user ID and as the
/// bare primary key packet, both in the old packet framing (`0x99`), which is what GnuPG's export
/// gives. A keyserver serves the new framing (`0xc6`); [`new_framing`] derives that form from the bare
/// key, so both framings are read.
const CLEARSIGNED: &str = include_str!("clearsigned.txt");
const KEY: &str = include_str!("key.asc");
const KEY_BARE: &str = include_str!("key_bare.asc");
const KEY_OTHER: &str = include_str!("key_other.asc");

/// The fingerprint of the signing key, written out rather than derived, so a bug that changed how
/// fingerprints are computed cannot move the expectation with the code.
const FINGERPRINT: &str = "1FFE0D7662DDC9747DAFECFEB1F5346541A3CC25";

/// The pin a caller would hold. Taken from the key rather than re-parsed from text, because that is
/// how production holds it: a pinned key file is the anchor, and its fingerprint is derived from the
/// very bytes that verify. The literal above is what binds that derivation to a value GnuPG prints.
fn pinned() -> Fingerprint {
    parse_public_key(KEY)
        .expect("the fixture key parses")
        .fingerprint
}

/// `bytes` as an armored public-key block, for a test that has to change a key's packets.
fn armored_key(bytes: &[u8]) -> String {
    format!(
        "{}\n\n{}\n-----END PGP PUBLIC KEY BLOCK-----\n",
        KEY_ARMOR.0,
        crate::config::base64_encode(bytes)
    )
}

/// The one old-framing public-key packet `old` (`0x99`, a two-byte length) in the new framing
/// (`0xc6`), whose length a body of 192 to 8383 bytes spells in two octets — the form a keyserver
/// serves.
fn new_framing(old: &[u8]) -> Vec<u8> {
    assert_eq!(old[0], 0x99, "an old-framing public-key packet");
    let len = usize::from(u16::from_be_bytes([old[1], old[2]]));
    assert_eq!(old.len(), 3 + len, "one packet");
    let over = len - 192;
    let mut out = vec![
        0xc6,
        u8::try_from((over >> 8) + 192).unwrap(),
        u8::try_from(over & 0xff).unwrap(),
    ];
    out.extend_from_slice(&old[3..]);
    out
}

#[test]
fn a_key_reads_to_its_published_fingerprint_in_either_packet_framing() {
    let cert = parse_public_key(KEY).expect("the exported certificate parses");
    let bare = parse_public_key(KEY_BARE).expect("the bare primary key parses");
    // Derived from the packet bytes, so it holds against the value GnuPG prints for the same key.
    assert_eq!(hex(&cert.fingerprint), FINGERPRINT);
    assert_eq!(cert.fingerprint, bare.fingerprint);
    // The two framings — old (`0x99`) and new (`0xc6`) — must not read to different keys, or which
    // form a keyserver happened to serve would decide whether a pin matches.
    let served = new_framing(&dearmor(KEY_BARE, KEY_ARMOR.0).unwrap());
    assert_eq!(served[0], 0xc6);
    let served = parse_public_key(&armored_key(&served)).expect("the new framing parses");
    assert_eq!(served.fingerprint, bare.fingerprint);
    assert_eq!(
        hex(&parse_public_key(KEY_OTHER).unwrap().fingerprint).len(),
        40
    );
    assert_ne!(
        parse_public_key(KEY_OTHER).unwrap().fingerprint,
        cert.fingerprint
    );
}

#[test]
fn a_signature_verifies_and_yields_the_text_that_was_signed() {
    let key = parse_public_key(KEY).unwrap();
    let message = verify_clearsigned(CLEARSIGNED, &key, &pinned()).expect("the fixture verifies");
    // The value handed back is the message, not the armored document: a caller that parsed the
    // whole file would be parsing the signature armor as if it were signed content.
    assert!(message.starts_with("Origin: demo-repo"));
    assert!(!message.contains("BEGIN PGP"));
    assert!(message.contains("main/binary-amd64/Packages"));
}

#[test]
fn a_document_signed_by_another_key_is_refused_before_the_key_is_used() {
    let other = parse_public_key(KEY_OTHER).unwrap();
    let err = verify_clearsigned(CLEARSIGNED, &other, &pinned()).expect_err("must refuse");
    // The refusal names the pin mismatch, which is the check that must fire FIRST: were the
    // signature verified before the fingerprint were compared, a wrong key that happened to verify
    // would be observable. Reaching the verifier at all would produce the other message.
    assert!(err.contains("not the pinned one"), "{err}");
    assert!(!err.contains("verification failed"), "{err}");
    // The control that makes the ordering visible: pin the very key being offered, so the
    // fingerprint gate passes, and the same call now fails on the document instead. Two distinct
    // refusals for two distinct reasons — which is what "the fingerprint is compared first" means,
    // and a single collapsed error would not show. The document carries one signature and it names
    // another issuer, so the refusal comes from choosing the packet rather than from verifying it.
    let past_the_pin = verify_clearsigned(CLEARSIGNED, &other, &other.fingerprint)
        .expect_err("a document this key did not sign must not verify");
    assert!(
        past_the_pin.contains("naming the pinned issuer"),
        "{past_the_pin}"
    );
}

#[test]
fn a_changed_message_is_refused_even_though_the_signature_is_untouched() {
    let key = parse_public_key(KEY).unwrap();
    // One digit of the digest the document attests, then the file that digest is for. This is the
    // whole point of the module: an index swapped under a signature that still parses must not
    // verify.
    for (signed, swapped) in [
        ("0073c862bf90752e", "0073c862bf90752f"),
        ("main/binary-amd64/Packages", "main/binary-i386/Packages"),
    ] {
        let tampered = CLEARSIGNED.replacen(signed, swapped, 1);
        assert_ne!(tampered, CLEARSIGNED, "the fixture must contain {signed}");
        let err = verify_clearsigned(&tampered, &key, &pinned()).expect_err("must refuse");
        assert!(err.contains("verification failed"), "{swapped}: {err}");
    }
}

#[test]
fn a_second_signature_is_refused_rather_than_searched_for_a_good_one() {
    let key = parse_public_key(KEY).unwrap();
    let doc = split_clearsigned(CLEARSIGNED).unwrap();
    // Append the very signature that verifies to itself. A verifier that iterated packets and
    // accepted the first one that held would pass this; so would one that accepted the last. Both
    // are the bypass: an attacker appends a packet beside a real one.
    let mut two = doc.signature.clone();
    two.extend_from_slice(&doc.signature);
    let err = parse_signature(&two, &pinned(), Form::Clearsigned)
        .err()
        .expect("two signature packets from the pinned issuer must be refused");
    assert!(
        err.contains("exactly one signature naming the pinned"),
        "{err}"
    );
    // One packet still reads, so the refusal is about the count and not about the concatenation
    // being unparseable.
    assert!(parse_signature(&doc.signature, &pinned(), Form::Clearsigned).is_ok());
    assert!(verify_clearsigned(CLEARSIGNED, &key, &pinned()).is_ok());
}

/// A document signed by two different issuers is read under the pinned one, whichever comes first.
///
/// An apt repository rotating its signing key publishes exactly this: the old key and the new one
/// over the same `InRelease`, so a client holding either keeps working. Refusing on the packet
/// count would make such a document a hard error rather than a fall back to unpinned, so a pinned
/// repository would stop working the day it rotates. The bypass such a count would stop is the arm
/// above, and it is refused all the same: two packets naming the pinned issuer leave the choice
/// here rather than to the key.
#[test]
fn a_document_signed_by_two_issuers_verifies_under_the_pinned_one() {
    let key = parse_public_key(KEY).unwrap();
    let ours = split_clearsigned(CLEARSIGNED).unwrap().signature;
    // A second packet naming another issuer: the same bytes with the fingerprint subpacket's
    // first data byte flipped, so it parses and names somebody else.
    let mut other = ours.clone();
    let at = other
        .windows(20)
        .position(|w| w == pinned())
        .expect("the fixture names its issuer");
    other[at] ^= 0xff;
    assert_ne!(issuer_of_for_test(&other), Some(pinned()));

    let (message, _) = CLEARSIGNED
        .split_once(SIGNATURE_HEADER)
        .expect("the document is signed");
    let verified = |packets: &[&[u8]]| {
        let armored = crate::config::base64_encode(&packets.concat());
        let end = "-----END PGP SIGNATURE-----";
        let document = format!("{message}{SIGNATURE_HEADER}\n\n{armored}\n{end}\n");
        verify_clearsigned(&document, &key, &pinned())
    };
    let alone = verified(&[&ours]).expect("the fixture's own packet, armored again");
    assert!(alone.starts_with("Origin: demo-repo"));
    assert_eq!(verified(&[&other, &ours]), Ok(alone.clone()), "ours last");
    assert_eq!(verified(&[&ours, &other]), Ok(alone), "ours first");
    // And a document carrying only the other issuer's packet is refused, not searched.
    let err = verified(&[&other]).expect_err("no packet names the pinned issuer");
    assert!(err.contains("found 0 of 1"), "{err}");
}

/// The issuer of the first signature packet in `bytes`, for the test above.
fn issuer_of_for_test(bytes: &[u8]) -> Option<Fingerprint> {
    let packets = packets(bytes).ok()?;
    let (_, body) = packets.iter().find(|(tag, _)| *tag == 2)?;
    issuer_of(body).ok()
}

#[test]
fn the_canonical_form_is_what_is_hashed_and_the_plain_form_is_what_is_returned() {
    let doc = split_clearsigned(CLEARSIGNED).unwrap();
    // A text-document signature hashes CRLF line endings; the message as read has none. What is
    // hashed is made from the message, line for line, so the two cannot describe different texts.
    let signed = Form::Clearsigned.signed(TEXT, &doc.plain);
    assert!(signed.windows(2).any(|w| w == b"\r\n"));
    assert!(!doc.plain.contains('\r'));
    assert_eq!(
        signed.iter().filter(|b| **b == b'\n').count(),
        doc.plain.matches('\n').count()
    );
    // Neither form carries the armor that frames them.
    assert!(!doc.plain.contains("-----"));
}

#[test]
fn dash_escaped_lines_are_unescaped_before_they_are_hashed() {
    // A signer escapes a line that would otherwise read as armor. Both what is hashed and what is
    // returned drop the escape: hashing it would break verification, and returning it would hand the
    // caller a line the signer never wrote.
    let escaped = CLEARSIGNED.replacen("Origin: demo-repo", "- Origin: demo-repo", 1);
    let doc = split_clearsigned(&escaped).unwrap();
    assert!(doc.plain.starts_with("Origin: demo-repo"), "{}", doc.plain);
    assert!(
        Form::Clearsigned
            .signed(TEXT, &doc.plain)
            .starts_with(b"Origin: demo-repo\r\n")
    );
    // And with the escape removed the document is byte-for-byte the one that verifies.
    let key = parse_public_key(KEY).unwrap();
    assert!(verify_clearsigned(&escaped, &key, &pinned()).is_ok());
}

#[test]
fn a_signature_names_the_issuer_whose_key_a_first_pin_must_fetch() {
    // Read from the signature's own hashed area, which is what a first pin has to go on. It is a
    // claim and not a proof, which is why the fetched key is bound back to it before use — the
    // property under test here is only that the claim is read correctly.
    assert_eq!(hex(&issuer_fingerprint(CLEARSIGNED).unwrap()), FINGERPRINT);
}

/// A first pin learns its issuer only from a signature [`verify_clearsigned`] reads. One in a form
/// it does not read names no key to fetch, so the first pin falls back to unpinned before asking a
/// keyserver, rather than fetching a key and then refusing over the form.
#[test]
fn a_signature_in_a_form_not_read_names_no_issuer_to_pin() {
    let doctored = fixture_signed_with_sha384();
    let doc = split_clearsigned(&doctored).unwrap();
    assert_eq!(
        (
            split_clearsigned(CLEARSIGNED).unwrap().signature[6],
            doc.signature[6]
        ),
        (10, 9),
        "the doctored octet is the hash algorithm, SHA-512 read as SHA-384"
    );
    // The packet still names the pinned issuer, so what refuses is the form and not the claim.
    assert_eq!(issuer_of_for_test(&doc.signature), Some(pinned()));
    let err = issuer_fingerprint(&doctored).expect_err("a form not read names no issuer");
    assert!(err.contains("SHA-256 or SHA-512"), "{err}");
}

#[test]
fn malformed_input_is_an_error_and_never_a_panic() {
    let key = parse_public_key(KEY).unwrap();
    // Every prefix of the text: the armor headers, the message, the base64. None may panic. An armor
    // without its last line is refused before its packets are read, so a packet cut short is what
    // [`a_packet_cut_anywhere_is_refused`] hands over.
    for cut in 0..CLEARSIGNED.len() {
        if !CLEARSIGNED.is_char_boundary(cut) {
            continue;
        }
        let _ = verify_clearsigned(&CLEARSIGNED[..cut], &key, &pinned());
        let _ = issuer_fingerprint(&CLEARSIGNED[..cut]);
    }
    for cut in 0..KEY.len() {
        if KEY.is_char_boundary(cut) {
            let _ = parse_public_key(&KEY[..cut]);
        }
    }
    // A truncated document must not verify, whatever else it does.
    assert!(verify_clearsigned(&CLEARSIGNED[..CLEARSIGNED.len() - 40], &key, &pinned()).is_err());
    assert!(parse_public_key("").is_err());
    assert!(parse_public_key(CLEARSIGNED).is_err());
}

/// `body` as one packet in the old framing with a two-byte length, `ctb` its first byte: the framing
/// GnuPG gives the fixtures' signature (`0x89`) and key (`0x99`).
fn packet(ctb: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![ctb];
    out.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// A signature or a key of a kind this module does not read is refused by what it is, before
/// anything is verified under it: another version of either packet, another algorithm, a packet of
/// another kind among the signatures or ahead of the key. Each differs from the fixture by one
/// byte, or by the one packet added.
#[test]
fn a_signature_or_a_key_of_another_kind_is_refused_by_name() {
    // The header of the fixtures' packets, then the body's version, and where its algorithm is.
    const VERSION: usize = 3;
    const SIGNED_WITH: usize = VERSION + 2;
    const KEY_FOR: usize = VERSION + 5;
    let with = |bytes: &[u8], at: usize, read: u8, other: u8| {
        assert_eq!(bytes[at], read, "the fixture's byte {at}");
        let mut bytes = bytes.to_vec();
        bytes[at] = other;
        bytes
    };
    // A user ID packet.
    let foreign = packet(0xb5, b"someone");

    let signature = split_clearsigned(CLEARSIGNED).unwrap().signature;
    for (bytes, said) in [
        (
            with(&signature, VERSION, 4, 6),
            "only a version 4 signature is read",
        ),
        (
            with(&signature, SIGNED_WITH, 1, 22),
            "only an RSA signature is read",
        ),
        (
            [&signature[..], &foreign].concat(),
            "expected signature packets only, found 2 packet(s) of which 1 are signatures",
        ),
    ] {
        let read = parse_signature(&bytes, &pinned(), Form::Clearsigned);
        assert_eq!(read.err().as_deref(), Some(said));
    }

    let key = dearmor(KEY_BARE, KEY_ARMOR.0).unwrap();
    for (bytes, said) in [
        (
            with(&key, VERSION, 4, 6),
            "only a version 4 public key is read",
        ),
        (with(&key, KEY_FOR, 1, 22), "only an RSA public key is read"),
        (
            [&foreign[..], &key].concat(),
            "the key block does not open with a public-key packet",
        ),
    ] {
        let read = parse_public_key(&armored_key(&bytes));
        assert_eq!(read.err().as_deref(), Some(said));
    }
}

/// Each spelling of a packet's length is read, and a block that ends inside one, or inside the body
/// it announces, is refused.
#[test]
fn every_form_of_packet_length_is_read_whole_or_refused() {
    let long = [7u8; 192];
    for (header, body) in [
        (&[0x88, 3][..], &b"abc"[..]),
        (&[0x89, 0, 3], b"abc"),
        (&[0x8a, 0, 0, 0, 3], b"abc"),
        (&[0xc2, 3], b"abc"),
        (&[0xc2, 192, 0], &long),
        (&[0xc2, 255, 0, 0, 0, 3], b"abc"),
    ] {
        let whole = [header, body].concat();
        assert_eq!(packets(&whole).unwrap(), [(2, body)], "{header:x?}");
        for cut in 1..whole.len() {
            let err = packets(&whole[..cut]).expect_err("a block cut short");
            let said = if cut < header.len() {
                "truncated packet header"
            } else {
                "packet runs past the end of the block"
            };
            assert_eq!(err, said, "{header:x?} cut at {cut}");
        }
    }
}

/// A signature or a key whose packet is cut short is an error and never a panic, wherever the cut
/// falls: in the block, which then ends before the length its packet announces, and in the body of a
/// packet that announces what is left of it, which is what reaches the reading of the body.
#[test]
fn a_packet_cut_anywhere_is_refused() {
    let signature = split_clearsigned(CLEARSIGNED).unwrap().signature;
    let key = dearmor(KEY_BARE, KEY_ARMOR.0).unwrap();
    let parse = |bytes: &[u8]| parse_signature(bytes, &pinned(), Form::Clearsigned);
    // The packets written again from their bodies are the fixtures, so what a cut leaves differs
    // from a packet that is read by the cut alone.
    assert_eq!(packet(0x89, &signature[3..]), signature);
    assert_eq!(packet(0x99, &key[3..]), key);
    parse(&signature).expect("the whole signature parses");
    parse_public_key(&armored_key(&key)).expect("the whole key parses");

    for cut in 0..signature.len() {
        assert!(parse(&signature[..cut]).is_err(), "the block cut at {cut}");
    }
    for cut in 0..signature.len() - 3 {
        let body = &signature[3..3 + cut];
        assert!(parse(&packet(0x89, body)).is_err(), "the body cut at {cut}");
    }
    for cut in 0..key.len() {
        assert!(
            parse_public_key(&armored_key(&key[..cut])).is_err(),
            "the key block cut at {cut}"
        );
    }
    for cut in 0..key.len() - 3 {
        let body = &key[3..3 + cut];
        assert!(
            parse_public_key(&armored_key(&packet(0x99, body))).is_err(),
            "the key's body cut at {cut}"
        );
    }
}

/// The issuer is read out of a document no key is pinned for yet, so the area that names it is read
/// as whatever its author wrote: cut anywhere, each spelling of a subpacket's length cut short, and
/// an issuer too short for a fingerprint.
#[test]
fn an_issuer_is_read_from_a_whole_subpacket_or_refused() {
    let signature = split_clearsigned(CLEARSIGNED).unwrap().signature;
    // A version 4 body carrying `hashed` as its whole hashed area, and nothing after it.
    let carrying = |hashed: &[u8]| {
        let mut body = signature[3..7].to_vec();
        body.extend_from_slice(&u16::try_from(hashed.len()).unwrap().to_be_bytes());
        body.extend_from_slice(hashed);
        body
    };
    let len = usize::from(u16::from_be_bytes([signature[7], signature[8]]));
    let hashed = &signature[9..9 + len];
    // The fixture's first subpacket names the issuer: its length, its type, the key's version, and
    // the fingerprint.
    let whole = 1 + 1 + 1 + 20;
    assert_eq!(hashed[..3], [22, 33, 4], "the fixture's first subpacket");
    for cut in 0..=hashed.len() {
        assert_eq!(
            issuer_of(&carrying(&hashed[..cut])).ok(),
            (cut >= whole).then(pinned),
            "the hashed area cut at {cut}"
        );
    }
    // The same issuer after a subpacket whose length takes two bytes, and after one whose length
    // takes five. Read from inside that subpacket's data, `0xff` opens a length no area here holds,
    // so a length read wrong does not find its way back to the issuer.
    for (length, data) in [
        (&[192, 0][..], 192),
        (&[193, 1], 449),
        (&[255, 0, 0, 1, 1], 257),
    ] {
        let area = [length, &vec![0xff; data], hashed].concat();
        assert_eq!(issuer_of(&carrying(&area)), Ok(pinned()), "{length:?}");
    }
    for (area, said) in [
        (&[192][..], "truncated subpacket"),
        (&[255], "truncated subpacket"),
        (&[255, 0, 0, 0], "truncated subpacket"),
        (&[192, 0], "subpacket runs past the hashed area"),
        (&[255, 0, 0, 0, 1], "subpacket runs past the hashed area"),
        (&[3, 33, 4, 0], "issuer fingerprint is truncated"),
        (&[1, 33], "issuer fingerprint is truncated"),
        (
            &[0, 0, 0],
            "the signature does not name its issuer's fingerprint",
        ),
    ] {
        assert_eq!(
            issuer_of(&carrying(area)),
            Err(said.to_string()),
            "{area:?}"
        );
    }
}

#[test]
fn trailing_whitespace_is_stripped_before_hashing_so_a_padded_line_still_verifies() {
    let key = parse_public_key(KEY).unwrap();
    // A canonical text signature is computed over lines with their trailing whitespace removed, so
    // whitespace added in transit — by a proxy, an editor, a transport that pads — must not change
    // the verdict. Padding a line here and still verifying is what proves the stripping happens: a
    // canonicaliser that only dropped `\r` would hash different bytes and refuse a document its
    // signer did sign.
    let padded = CLEARSIGNED.replacen("Suite: stable", "Suite: stable \t ", 1);
    assert_ne!(padded, CLEARSIGNED, "the fixture must contain the line");
    assert!(verify_clearsigned(&padded, &key, &pinned()).is_ok());
    // The message handed back is the line as transmitted; only the hash input is canonicalised.
    // That is correct, and it is also half a contract: the padding is reachable by anyone who can
    // rewrite the document in flight, so what keeps it harmless is that every consumer of the
    // returned message ignores it. The other half is asserted where the only such consumer lives,
    // in `deb::tests::a_release_padded_where_the_signature_does_not_look_attests_the_very_same_digest`,
    // and a second consumer would need its own.
    let doc = split_clearsigned(&padded).unwrap();
    assert!(doc.plain.contains("Suite: stable \t "));
    let signed = Form::Clearsigned.signed(TEXT, &doc.plain);
    assert!(!signed.windows(4).any(|w| w == b"le \t"));
}

/// The signature's armor is found at the start of a line, so a message line that reads like it —
/// dash-escaped by the signer — stays in the message instead of ending it there.
#[test]
fn an_escaped_armor_line_in_the_message_does_not_end_it() {
    let original = split_clearsigned(CLEARSIGNED).unwrap();
    let escaped = CLEARSIGNED.replacen("Origin: demo-repo", "- -----BEGIN PGP SIGNATURE-----", 1);
    let doc = split_clearsigned(&escaped).expect("the escaped line stays in the message");
    assert!(
        doc.plain.starts_with("-----BEGIN PGP SIGNATURE-----\n"),
        "{}",
        doc.plain
    );
    assert_eq!(doc.signature, original.signature);
}

/// A signature packet ends with its signature: a byte after it, inside the packet, is refused.
#[test]
fn a_signature_packet_with_bytes_past_its_signature_is_refused() {
    let doc = split_clearsigned(CLEARSIGNED).unwrap();
    // The fixture's one packet, in the old framing with a two-byte length: grow the body by one byte
    // and the length with it, so the packet still parses and only its tail differs.
    let mut grown = doc.signature.clone();
    assert_eq!(grown[0], 0x89, "the fixture's framing changed");
    let len = u16::from_be_bytes([grown[1], grown[2]]) + 1;
    grown[1..3].copy_from_slice(&len.to_be_bytes());
    grown.push(0);
    let err = parse_signature(&grown, &pinned(), Form::Clearsigned)
        .err()
        .expect("a byte past the signature must be refused");
    assert!(err.contains("past its signature"), "{err}");
    assert!(parse_signature(&doc.signature, &pinned(), Form::Clearsigned).is_ok());
}

/// A public-key packet ends with its exponent: a byte after it, inside the packet, is refused. The
/// packets that follow it in a certificate (its user IDs) are other packets, and still read — the
/// test above reads `KEY`, which carries them.
#[test]
fn a_key_packet_with_bytes_past_its_exponent_is_refused() {
    let bare = dearmor(KEY_BARE, KEY_ARMOR.0).unwrap();
    // The bare key is one packet in the old framing with a two-byte length: grow the body by one
    // byte and the length with it.
    assert_eq!(bare[0], 0x99, "the fixture's framing changed");
    let len = u16::from_be_bytes([bare[1], bare[2]]);
    assert_eq!(
        bare.len(),
        3 + usize::from(len),
        "the fixture holds one packet"
    );
    let mut grown = bare.clone();
    grown[1..3].copy_from_slice(&(len + 1).to_be_bytes());
    grown.push(0);
    let err = parse_public_key(&armored_key(&grown))
        .err()
        .expect("a byte past the exponent must be refused");
    assert!(err.contains("past its RSA exponent"), "{err}");
    assert!(parse_public_key(&armored_key(&bare)).is_ok());
}

/// The issuer is read from the hashed area only: a subpacket that starts inside it and runs past its
/// end is refused, not read on into the bytes that follow.
#[test]
fn an_issuer_subpacket_running_past_the_hashed_area_is_refused() {
    let doc = split_clearsigned(CLEARSIGNED).unwrap();
    let packets = packets(&doc.signature).unwrap();
    let body = packets[0].1;
    assert_eq!(issuer_of(body), Ok(pinned()));
    // The fixture's first hashed subpacket is the issuer fingerprint, 23 bytes from offset 6. A
    // hashed area declared ten bytes long ends inside it.
    let mut short = body.to_vec();
    short[4..6].copy_from_slice(&10u16.to_be_bytes());
    assert!(issuer_of(&short).is_err(), "{:?}", issuer_of(&short));
}

/// A `Release` and the two signatures GnuPG made over it under one key: the detached one of its
/// `Release.gpg`, and the one inside the same text clearsigned.
const RELEASE: &str = include_str!("release.txt");
const RELEASE_SIGNATURE: &str = include_str!("release_signature.asc");
const RELEASE_CLEARSIGNED: &str = include_str!("release_clearsigned.txt");
const RELEASE_KEY: &str = include_str!("release_key.asc");

/// A key its holder has revoked, as GnuPG exports it, and its fingerprint.
const REVOKED_KEY: &str = include_str!("revoked_key.asc");
const REVOKED_FINGERPRINT: &str = "1375FD72955DF73AAC9527815A73C7E74261B581";

/// The fingerprint GnuPG prints for that key.
const RELEASE_FINGERPRINT: &str = "26ACE327BA7E05F4EA034779C5F90367D49ED880";

/// A key whose holder has revoked it is read as such, and no other is: neither one without a
/// revocation, nor one whose certificate carries that of a subkey, nor one with a signature of
/// another version whose second byte happens to be that type.
#[test]
fn a_key_is_read_as_revoked_where_its_certificate_says_so() {
    let key = parse_public_key(REVOKED_KEY).expect("the key parses");
    assert_eq!(hex(&key.fingerprint), REVOKED_FINGERPRINT);
    assert!(key.revoked);
    for (name, armored) in [
        ("the first", KEY),
        ("the bare one", KEY_BARE),
        ("the second", KEY_OTHER),
        ("the third", RELEASE_KEY),
    ] {
        let key = parse_public_key(armored).expect("the key parses");
        assert!(!key.revoked, "{name}");
    }

    let bare = dearmor(KEY_BARE, KEY_ARMOR.0).expect("the armor reads");
    let with = |signature: &[u8]| {
        let mut bytes = bare.clone();
        bytes.extend_from_slice(&packet(0x89, signature));
        parse_public_key(&armored_key(&bytes)).expect("the key parses")
    };
    assert!(with(&[4, 0x20, 1, 10]).revoked);
    assert!(!with(&[4, 0x28, 1, 10]).revoked, "a subkey's revocation");
    assert!(!with(&[4, 0x13, 1, 10]).revoked, "a certification");
    assert!(!with(&[3, 0x20, 1, 10]).revoked, "another version");
    assert!(!with(&[4]).revoked, "a signature cut short");
    let mut named = bare.clone();
    named.extend_from_slice(&packet(0xb5, &[4, 0x20, 1, 10]));
    let named = parse_public_key(&armored_key(&named)).expect("the key parses");
    assert!(!named.revoked, "a user ID that begins like one");
}

/// A detached signature holds over the exact bytes of its document, so a change a clearsigned
/// document would absorb, such as a space at the end of a line, is refused here. It holds under the
/// pinned key alone.
#[test]
fn a_detached_signature_holds_over_the_exact_bytes_of_its_document() {
    let key = parse_public_key(RELEASE_KEY).expect("the key parses");
    let pin = key.fingerprint;
    assert_eq!(hex(&pin), RELEASE_FINGERPRINT);
    let issuer = detached_issuer_fingerprint(RELEASE_SIGNATURE).expect("it names its issuer");
    assert_eq!(hex(&issuer), RELEASE_FINGERPRINT);
    verify_detached(RELEASE, RELEASE_SIGNATURE, &key, &pin).expect("the fixture verifies");

    for changed in [
        RELEASE.replacen("Suite: stable", "Suite: x", 1),
        RELEASE.replacen("Suite: stable\n", "Suite: stable \n", 1),
        RELEASE.replace('\n', "\r\n"),
        RELEASE.trim_end().to_string(),
        format!("{RELEASE}\n"),
        String::new(),
    ] {
        assert_ne!(changed, RELEASE);
        let err = verify_detached(&changed, RELEASE_SIGNATURE, &key, &pin)
            .expect_err("a document the signature does not cover");
        assert_eq!(err, "signature verification failed", "{changed:?}");
    }

    let other = parse_public_key(KEY).expect("the other key parses");
    let err = verify_detached(RELEASE, RELEASE_SIGNATURE, &other, &pin)
        .expect_err("a key that is not the pinned one");
    assert!(err.contains("not the pinned one"), "{err}");
    let err = verify_detached(RELEASE, RELEASE_SIGNATURE, &other, &other.fingerprint)
        .expect_err("a signature that is not by the pinned key");
    assert!(err.contains("naming the pinned issuer"), "{err}");
}

/// A text signature is read in a clearsigned document alone: detached, it is refused by its type, by
/// the verification and by the reading of the issuer alike. A detached signature set inside a
/// clearsigned document is of a type read there and names its issuer, and does not hold: it covers
/// the newline that ends its document, which clearsigned framing leaves out of the message.
#[test]
fn a_signature_of_one_form_does_not_hold_in_the_other() {
    let key = parse_public_key(RELEASE_KEY).expect("the key parses");
    let pin = key.fingerprint;
    let at = RELEASE_CLEARSIGNED
        .find(SIGNATURE_HEADER)
        .expect("the document is signed");
    let (message, inline) = RELEASE_CLEARSIGNED.split_at(at);
    assert!(verify_clearsigned(RELEASE_CLEARSIGNED, &key, &pin).is_ok());
    for err in [
        verify_detached(RELEASE, inline, &key, &pin).expect_err("a text signature, detached"),
        detached_issuer_fingerprint(inline).expect_err("a text signature, detached"),
    ] {
        assert!(err.contains("over a binary document"), "{err}");
    }
    let swapped = format!("{message}{RELEASE_SIGNATURE}");
    assert_eq!(issuer_fingerprint(&swapped), Ok(pin));
    let err = verify_clearsigned(&swapped, &key, &pin).expect_err("a detached signature, inline");
    assert_eq!(err, DOES_NOT_HOLD);
}

/// The same `Release` in a clearsigned document whose signature is over a **binary** document, and
/// the key that made it. GnuPG's `--clearsign` never writes that type; a repository signing its
/// index with other tooling does.
const RELEASE_BINARY: &str = include_str!("release_binary.txt");
const RELEASE_BINARY_KEY: &str = include_str!("release_binary_key.asc");

/// A signature of the same type by that key, over the same lines ended by CRLF.
const RELEASE_BINARY_OVER_CRLF: &str = include_str!("release_binary_over_crlf.asc");

/// The fingerprint GnuPG prints for that key.
const RELEASE_BINARY_FINGERPRINT: &str = "1BD4E6865089D0B5A77BB5CCB3F5C48F72732972";

/// A binary signature inside a clearsigned document holds over the lines as they read, ended by LF:
/// what `apt` checks it against. The type decides which bytes are hashed, so the same key's
/// signature over the CRLF form is refused, rather than tried against one form and then the other.
#[test]
fn a_binary_signature_inline_holds_over_its_lines_ended_by_lf() {
    let key = parse_public_key(RELEASE_BINARY_KEY).expect("the key parses");
    let pin = key.fingerprint;
    assert_eq!(hex(&pin), RELEASE_BINARY_FINGERPRINT);
    assert_eq!(issuer_fingerprint(RELEASE_BINARY), Ok(pin));
    let message = verify_clearsigned(RELEASE_BINARY, &key, &pin).expect("a genuine signature");
    assert_eq!(format!("{message}\n"), RELEASE);

    // Whitespace at the end of a line is no part of what a clearsigned document's signature covers,
    // whichever its type.
    let padded = RELEASE_BINARY.replacen("Suite: stable\n", "Suite: stable \t\n", 1);
    assert_ne!(padded, RELEASE_BINARY);
    verify_clearsigned(&padded, &key, &pin).expect("padding is not signed");

    let at = RELEASE_BINARY
        .find(SIGNATURE_HEADER)
        .expect("the document is signed");
    let over_crlf = format!("{}{RELEASE_BINARY_OVER_CRLF}", &RELEASE_BINARY[..at]);
    assert_eq!(issuer_fingerprint(&over_crlf), Ok(pin));
    for changed in [
        RELEASE_BINARY.replacen("Suite: stable", "Suite: x", 1),
        RELEASE_BINARY.replacen("Suite: stable\n", "Suite: stable\n\n", 1),
        over_crlf,
    ] {
        assert_ne!(changed, RELEASE_BINARY);
        let err = verify_clearsigned(&changed, &key, &pin).expect_err("not what was signed");
        assert_eq!(err, DOES_NOT_HOLD, "{changed}");
    }
}

/// The two types a clearsigned document's signature may carry are the only ones read there: one
/// that certifies a key or stamps a time says nothing about the message.
#[test]
fn a_signature_that_is_not_over_a_document_is_refused_inline() {
    let signature = split_clearsigned(CLEARSIGNED).unwrap().signature;
    // The second octet of the packet's body, past its three-octet header, is the type.
    assert_eq!(signature[..5], [0x89, 0x02, 0x33, 4, 0x01]);
    for other in (0..=u8::MAX).filter(|t| ![0x00, 0x01].contains(t)) {
        let mut doctored = signature.clone();
        doctored[4] = other;
        let err = parse_signature(&doctored, &pinned(), Form::Clearsigned)
            .err()
            .expect("a type that signs no document");
        assert!(err.contains("over a text or a binary document"), "{err}");
    }
}

/// A detached signature whose armor is cut anywhere is an error and never a panic, whether it is
/// verified or asked for its issuer.
#[test]
fn a_truncated_detached_signature_is_refused() {
    let key = parse_public_key(RELEASE_KEY).expect("the key parses");
    let end = RELEASE_SIGNATURE
        .rfind("\n=")
        .expect("the armor ends on its checksum");
    for cut in 0..end - 4 {
        let cut = &RELEASE_SIGNATURE[..cut];
        assert!(verify_detached(RELEASE, cut, &key, &key.fingerprint).is_err());
        assert!(detached_issuer_fingerprint(cut).is_err());
    }
}

/// A throwaway key, and a detached signature of [`SHORT_SIGNED`] by it whose value begins with a
/// zero byte. An OpenPGP integer drops its leading zeros, so the packet carries 255 bytes for a
/// modulus of 256.
const SHORT_KEY: &str = "\
-----BEGIN PGP PUBLIC KEY BLOCK-----

mQENBGVT8QABCACj0SIrWgnAUJi+7H/xCvRwRSd4tKwkZ/zfkrVUKkPUo7efA+Nh
anwyzyERZILA+xSra1hqB1MDP1ZP1JR3gRHCVmFd36asHXLCzEHxDbzZrcIFkoYn
6IwdewSM6fZUJFAbkSqiciZB/bygqm6Pj0oWWkZlyR/y8RUeBnw7sTkmRxKykjwP
xWaT5ATJPfzoqnK1QqtzepmSCv1zxSHEL5tG2hcx0xp/OGyLlmKKwWUmELY5xm5E
WCHYm49q07q8vzu412s6gmazVtcuVqEDXFERNWGNJmUfK8SA5hYmuMJTHFmL1OBn
N6xPYwexwYyUGklxnODtRxCz/BLO+Nl1HTVtABEBAAE=
-----END PGP PUBLIC KEY BLOCK-----";
const SHORT_SIGNATURE: &str = "\
-----BEGIN PGP SIGNATURE-----

iQEoBAABCAAdFiEE+FTChiuMME617mVcO0M53hn4l54FAmVT8WQAAIWvB/izpM+r
PQtwiuhcq4W/WKalgb6j9AvNWULHra28TBP1OTuDJNXqZxo+hm+RrCzmy4dSPXfp
TYj8cWc4+RONKu6AoiWweW9yyzkbXJgTX6BoUtNQtFx/X6lt9WTbsBSJE9qSQb5J
Hb7now4+0Dq8yugjAgnVuFCjKmk0tQIky+IO+0z1WpNcqQIk971AKtGdvnejnu6w
kIc2HeYIAKxDd5n01PKVWhkNYnKOA/sNhmhSLX0+lnCjkleEC4+zJgJ3BOLgdfD5
YyLYrF6GoaSY632kkHoXgQQLZVcl9yCeegn9cHWnOJ0bz4fCf8V1q8rYKzKihPMd
BYHtvpS6dHvbhHA=
-----END PGP SIGNATURE-----";
const SHORT_SIGNED: &str = "Origin: sonde\nSerial: 183\n";

/// A signature is taken whatever its value: about one RSA signature in 256 begins with a zero byte,
/// which the packet leaves out and the verification wants back. Refused, it reads as a tampered
/// index, for as long as the repository publishes that one.
#[test]
fn a_signature_whose_value_begins_with_a_zero_byte_verifies() {
    let key = parse_public_key(SHORT_KEY).expect("the key parses");
    let pin = key.fingerprint;
    verify_detached(SHORT_SIGNED, SHORT_SIGNATURE, &key, &pin).expect("a genuine signature");
    let changed = SHORT_SIGNED.replacen("183", "184", 1);
    verify_detached(&changed, SHORT_SIGNATURE, &key, &pin).expect_err("a changed document");
}
