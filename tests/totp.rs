//! THE CONTRACT OF blackcube/totp — two references, neither built by the crate under test: the vectors of RFC 6238,
//! Appendix B, and codes produced by the PHP class (`Blackcube\Totp\Totp`) for what the RFC does not cover: derived
//! keys, six and ten digits, keys as they are typed, steps before 1970. The first nine are the ones of
//! `@blackcube/totp` (PHP devel of 2026-12-10); the others were taken from the PHP class 3.0.0 on 2026-12-24 for what
//! this crate adds or reads its own way: `sha224`, `sha384`, keys of every length. No mock.

use blackcube_totp::{Algorithm, Totp, TotpError, TotpOptions};

const KEY: &str = "JBSWY3DPEHPK3PXP";
const NOW: i64 = 1_800_000_000;

/// The keys of the RFC, stated in ASCII, a longer one per algorithm — in Base32, as the tests of the PHP encode them.
fn rfc_key(algorithm: Algorithm) -> &'static str {
    match algorithm {
        Algorithm::Sha1 => "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        Algorithm::Sha256 => "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA",
        _ => "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA",
    }
}

const RFC_VECTORS: [(Algorithm, i64, &str); 18] = [
    (Algorithm::Sha1, 59, "94287082"),
    (Algorithm::Sha1, 1111111109, "07081804"),
    (Algorithm::Sha1, 1111111111, "14050471"),
    (Algorithm::Sha1, 1234567890, "89005924"),
    (Algorithm::Sha1, 2000000000, "69279037"),
    (Algorithm::Sha1, 20000000000, "65353130"),
    (Algorithm::Sha256, 59, "46119246"),
    (Algorithm::Sha256, 1111111109, "68084774"),
    (Algorithm::Sha256, 1111111111, "67062674"),
    (Algorithm::Sha256, 1234567890, "91819424"),
    (Algorithm::Sha256, 2000000000, "90698825"),
    (Algorithm::Sha256, 20000000000, "77737706"),
    (Algorithm::Sha512, 59, "90693936"),
    (Algorithm::Sha512, 1111111109, "25091201"),
    (Algorithm::Sha512, 1111111111, "99943326"),
    (Algorithm::Sha512, 1234567890, "93441116"),
    (Algorithm::Sha512, 2000000000, "38618901"),
    (Algorithm::Sha512, 20000000000, "47863826"),
];

/// What the PHP class answered: `(new Totp(0, step, length, algorithm))->setKey(key, 'reference')
/// ->generate(derivationParam, timestamp, 'reference')`.
struct PhpVector {
    label: &'static str,
    step: u32,
    length: u32,
    algorithm: &'static str,
    key: &'static str,
    derivation_param: Option<&'static str>,
    timestamp: i64,
    code: &'static str,
}

const fn php_vector(
    label: &'static str,
    (step, length, algorithm): (u32, u32, &'static str),
    key: &'static str,
    derivation_param: Option<&'static str>,
    timestamp: i64,
    code: &'static str,
) -> PhpVector {
    PhpVector {
        label,
        step,
        length,
        algorithm,
        key,
        derivation_param,
        timestamp,
        code,
    }
}

const PHP_VECTORS: [PhpVector; 19] = [
    php_vector("defaults, no derivation", (30, 6, "sha1"), KEY, None, NOW, "309848"),
    php_vector(
        "defaults, derivation",
        (30, 6, "sha1"),
        KEY,
        Some("param1"),
        NOW,
        "565500",
    ),
    php_vector(
        "derivation of a captcha: half salt and number",
        (300, 6, "sha1"),
        KEY,
        Some("a73b764d4192a32eeddd36b0cdb60074:751905"),
        NOW,
        "656775",
    ),
    php_vector(
        "sha256, eight digits, derivation",
        (60, 8, "sha256"),
        KEY,
        Some("param2"),
        NOW,
        "30647828",
    ),
    php_vector(
        "sha512, ten digits",
        (30, 10, "sha512"),
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        None,
        1234567890,
        "1276671578",
    ),
    php_vector(
        "key typed with spaces, lower case and padding",
        (30, 6, "sha1"),
        "jbsw y3dp ehpk 3pxp=",
        None,
        NOW,
        "309848",
    ),
    php_vector(
        "key whose last bits do not fill a byte",
        (30, 6, "sha1"),
        "JBSWY3DPEHPK3PX",
        None,
        NOW,
        "087435",
    ),
    php_vector("timestamp zero", (30, 6, "sha1"), KEY, None, 0, "282760"),
    php_vector("negative counter", (30, 6, "sha1"), KEY, Some("param1"), -1, "537409"),
    php_vector(
        "sha224, eight digits, derivation",
        (30, 8, "sha224"),
        KEY,
        Some("param1"),
        NOW,
        "11757308",
    ),
    php_vector("sha384, six digits", (30, 6, "sha384"), KEY, None, NOW, "245843"),
    php_vector(
        "sha384, ten digits, derivation",
        (60, 10, "sha384"),
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        Some("user-42"),
        1234567890,
        "0214868240",
    ),
    php_vector(
        "key of one character more than a block",
        (30, 6, "sha1"),
        "JBSWY3DPE",
        None,
        NOW,
        "429910",
    ),
    php_vector("key of three characters", (30, 6, "sha1"), "JBS", None, NOW, "241727"),
    php_vector(
        "key of six characters",
        (30, 6, "sha1"),
        "JBSWY3",
        Some("param1"),
        NOW,
        "522960",
    ),
    php_vector(
        "key of one character: no byte",
        (30, 6, "sha1"),
        "J",
        None,
        NOW,
        "149935",
    ),
    php_vector(
        "key typed with tabs, line ends and padding",
        (30, 6, "sha256"),
        "jbsw\ty3dp\r\nehpk 3pxp====",
        None,
        NOW,
        "861541",
    ),
    php_vector(
        "step before 1970, no derivation",
        (30, 8, "sha512"),
        KEY,
        None,
        -86400,
        "38364480",
    ),
    php_vector(
        "empty derivation parameter",
        (30, 6, "sha1"),
        KEY,
        Some(""),
        NOW,
        "431310",
    ),
];

fn totp(options: TotpOptions) -> Totp {
    Totp::new(options).expect("options in range")
}

/// A `Totp` with the default settings and the reference key under `test`.
fn keyed_totp(options: TotpOptions) -> Totp {
    let mut totp = totp(options);

    totp.set_key(KEY, Some("test")).expect("a key");

    totp
}

fn message<T: std::fmt::Debug>(refused: Result<T, TotpError>) -> String {
    refused.expect_err("a refusal").to_string()
}

#[test]
fn matches_rfc_6238_appendix_b() {
    for (algorithm, timestamp, expected_code) in RFC_VECTORS {
        let mut totp = totp(TotpOptions {
            window: 0,
            step: 30,
            length: 8,
            algorithm,
        });

        totp.set_key(rfc_key(algorithm), Some("rfc")).expect("a key");

        assert_eq!(
            totp.generate(None, Some(timestamp), Some("rfc")).as_deref(),
            Ok(expected_code),
            "{algorithm} at {timestamp}"
        );
        assert_eq!(
            totp.validate(expected_code, None, Some(timestamp), Some("rfc")),
            Ok(true),
            "{algorithm} at {timestamp}"
        );
    }
}

#[test]
fn gives_the_code_of_the_php_class() {
    for vector in &PHP_VECTORS {
        let mut totp = totp(TotpOptions {
            window: 0,
            step: vector.step,
            length: vector.length,
            algorithm: vector.algorithm.parse().expect("an algorithm"),
        });

        totp.set_key(vector.key, Some("reference")).expect("a key");

        assert_eq!(
            totp.generate(vector.derivation_param, Some(vector.timestamp), Some("reference"))
                .as_deref(),
            Ok(vector.code),
            "{}",
            vector.label
        );
        assert_eq!(
            totp.validate(
                vector.code,
                vector.derivation_param,
                Some(vector.timestamp),
                Some("reference")
            ),
            Ok(true),
            "{}",
            vector.label
        );
    }
}

#[test]
fn validates_a_derived_code_with_its_derivation_parameter_only() {
    let totp = keyed_totp(TotpOptions::default());
    let code = totp.generate(Some("param1"), Some(NOW), Some("test")).expect("a code");

    assert_eq!(totp.validate(&code, Some("param1"), Some(NOW), Some("test")), Ok(true));
    assert_eq!(totp.validate(&code, Some("param2"), Some(NOW), Some("test")), Ok(false));
    assert_eq!(totp.validate(&code, None, Some(NOW), Some("test")), Ok(false));
}

#[test]
fn accepts_one_step_before_and_one_step_after_by_default_no_more() {
    let totp = keyed_totp(TotpOptions::default());
    let code = totp.generate(None, Some(NOW), Some("test")).expect("a code");
    let validate = |timestamp: i64| totp.validate(&code, None, Some(timestamp), Some("test"));

    assert_eq!(validate(NOW - 30), Ok(true));
    assert_eq!(validate(NOW + 30), Ok(true));
    assert_eq!(validate(NOW - 60), Ok(false));
    assert_eq!(validate(NOW + 60), Ok(false));
}

#[test]
fn reaches_into_the_past_with_the_window_and_one_step_ahead_no_more() {
    let totp = keyed_totp(TotpOptions {
        window: 3,
        step: 30,
        ..TotpOptions::default()
    });
    let code = totp.generate(None, Some(NOW), Some("test")).expect("a code");
    let validate = |timestamp: i64| totp.validate(&code, None, Some(timestamp), Some("test"));

    assert_eq!(validate(NOW), Ok(true));
    assert_eq!(validate(NOW + 90), Ok(true));
    assert_eq!(validate(NOW + 120), Ok(false));
    assert_eq!(validate(NOW - 30), Ok(true));
    assert_eq!(validate(NOW - 60), Ok(false));
}

#[test]
fn accepts_the_current_step_and_the_next_one_with_a_window_of_zero() {
    let totp = keyed_totp(TotpOptions {
        window: 0,
        step: 30,
        ..TotpOptions::default()
    });
    let code = totp.generate(None, Some(NOW), Some("test")).expect("a code");
    let validate = |timestamp: i64| totp.validate(&code, None, Some(timestamp), Some("test"));

    assert_eq!(validate(NOW), Ok(true));
    assert_eq!(validate(NOW - 30), Ok(true));
    assert_eq!(validate(NOW + 30), Ok(false));
    assert_eq!(validate(NOW - 60), Ok(false));
}

#[test]
fn ends_a_fifteen_minute_code_within_one_step() {
    let totp = keyed_totp(TotpOptions {
        window: 30,
        step: 30,
        ..TotpOptions::default()
    });
    let code = totp.generate(None, Some(NOW), Some("test")).expect("a code");
    let validate = |timestamp: i64| totp.validate(&code, None, Some(timestamp), Some("test"));

    assert_eq!(validate(NOW + 900), Ok(true));
    assert_eq!(validate(NOW + 929), Ok(true));
    assert_eq!(validate(NOW + 930), Ok(false));
}

#[test]
fn keeps_a_five_minute_code_alive_with_the_step_not_with_the_window() {
    let mut totp = totp(TotpOptions {
        window: 1,
        step: 300,
        ..TotpOptions::default()
    });

    totp.set_key(KEY, Some("reset")).expect("a key");

    let code = totp.generate(None, Some(NOW), Some("reset")).expect("a code");
    let validate = |timestamp: i64| totp.validate(&code, None, Some(timestamp), Some("reset"));

    assert_eq!(validate(NOW - 300), Ok(true));
    assert_eq!(validate(NOW + 300), Ok(true));
    assert_eq!(validate(NOW + 900), Ok(false));
}

#[test]
fn validates_at_the_first_step_where_the_window_reaches_before_1970() {
    let totp = keyed_totp(TotpOptions::default());

    assert_eq!(totp.validate("282760", None, Some(0), Some("test")), Ok(true));
}

#[test]
fn refuses_a_token_that_is_not_the_code_whatever_its_length() {
    let totp = keyed_totp(TotpOptions::default());

    for token in ["309849", "30984", "3098480", ""] {
        assert_eq!(
            totp.validate(token, None, Some(NOW), Some("test")),
            Ok(false),
            "{token}"
        );
    }
}

#[test]
fn generates_and_validates_now_when_no_timestamp_is_given() {
    let totp = keyed_totp(TotpOptions::default());
    let since_epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("a clock after 1970");
    let code = totp.generate(None, None, Some("test")).expect("a code");

    assert_eq!(code.len(), 6);
    assert!(code.bytes().all(|digit| digit.is_ascii_digit()));
    assert_eq!(totp.validate(&code, None, None, Some("test")), Ok(true));
    assert_eq!(
        totp.validate(&code, None, Some(since_epoch.as_secs() as i64), Some("test")),
        Ok(true)
    );
}

#[test]
fn generates_a_key_of_160_bits_in_base32_a_new_one_each_time_usable_as_it_is() {
    let mut totp = Totp::default();
    let first_key = totp.generate_key();
    let second_key = totp.generate_key();

    totp.set_key(&first_key, Some("generated")).expect("a key");

    let code = totp.generate(None, Some(NOW), Some("generated")).expect("a code");

    assert_eq!(first_key.len(), 32);
    assert!(
        first_key
            .bytes()
            .all(|symbol| matches!(symbol, b'A'..=b'Z' | b'2'..=b'7'))
    );
    assert_ne!(second_key, first_key);
    assert_eq!(totp.validate(&code, None, Some(NOW), Some("generated")), Ok(true));
}

#[test]
fn gives_its_length_back() {
    let totp = totp(TotpOptions {
        length: 8,
        ..TotpOptions::default()
    });

    assert_eq!(totp.length(None), 8);
    assert_eq!(Totp::default().length(None), 6);
}

#[test]
fn answers_the_common_setting_unless_the_key_identifier_has_its_own() {
    let mut totp = Totp::default();
    let settings = |totp: &Totp, key_identifier: Option<&str>| {
        (
            totp.window(key_identifier),
            totp.step(key_identifier),
            totp.length(key_identifier),
            totp.algorithm(key_identifier),
        )
    };

    totp.set_window(30, Some("captcha"))
        .set_step(60, Some("captcha"))
        .expect("a step")
        .set_length(8, Some("captcha"))
        .expect("a length")
        .set_algorithm(Algorithm::Sha256, Some("captcha"));

    assert_eq!(settings(&totp, Some("captcha")), (30, 60, 8, Algorithm::Sha256));
    assert_eq!(settings(&totp, Some("login")), (1, 30, 6, Algorithm::Sha1));
    assert_eq!(settings(&totp, None), (1, 30, 6, Algorithm::Sha1));
}

#[test]
fn leaves_the_setting_of_a_key_identifier_alone_when_the_common_one_is_set() {
    let mut totp = Totp::default();

    totp.set_window(30, Some("captcha")).set_window(5, None);

    assert_eq!(totp.window(None), 5);
    assert_eq!(totp.window(Some("login")), 5);
    assert_eq!(totp.window(Some("captcha")), 30);
}

#[test]
fn computes_and_validates_a_code_with_the_settings_of_its_key_identifier() {
    let mut totp = Totp::default();
    let mut tuned_reference = totp_of(3, 300, 8, Algorithm::Sha256);
    let mut plain_reference = Totp::default();

    totp.set_key(KEY, Some("plain")).expect("a key");
    totp.set_key(KEY, Some("tuned")).expect("a key");
    totp.set_window(3, Some("tuned"))
        .set_step(300, Some("tuned"))
        .expect("a step")
        .set_length(8, Some("tuned"))
        .expect("a length")
        .set_algorithm(Algorithm::Sha256, Some("tuned"));
    tuned_reference.set_key(KEY, Some("reference")).expect("a key");
    plain_reference.set_key(KEY, Some("reference")).expect("a key");

    let tuned_code = totp.generate(None, Some(NOW), Some("tuned")).expect("a code");
    let plain_code = totp.generate(None, Some(NOW), Some("plain")).expect("a code");

    assert_eq!(
        totp.generate(Some("param1"), Some(NOW), Some("tuned")),
        tuned_reference.generate(Some("param1"), Some(NOW), Some("reference"))
    );
    assert_eq!(
        totp.generate(Some("param1"), Some(NOW), Some("plain")),
        plain_reference.generate(Some("param1"), Some(NOW), Some("reference"))
    );
    assert_eq!(tuned_code.len(), 8);
    assert_eq!(
        totp.validate(&tuned_code, None, Some(NOW + 900), Some("tuned")),
        Ok(true)
    );
    assert_eq!(
        totp.validate(&tuned_code, None, Some(NOW + 1200), Some("tuned")),
        Ok(false)
    );
    assert_eq!(
        totp.validate(&plain_code, None, Some(NOW + 30), Some("plain")),
        Ok(true)
    );
    assert_eq!(
        totp.validate(&plain_code, None, Some(NOW + 60), Some("plain")),
        Ok(false)
    );
}

fn totp_of(window: u32, step: u32, length: u32, algorithm: Algorithm) -> Totp {
    totp(TotpOptions {
        window,
        step,
        length,
        algorithm,
    })
}

#[test]
fn uses_the_common_key_when_no_identifier_is_given() {
    let mut totp = Totp::default();

    totp.set_key(KEY, None)
        .expect("a key")
        .set_key(KEY, Some("named"))
        .expect("a key");

    let code = totp.generate(None, Some(NOW), None).expect("a code");

    assert_eq!(Ok(&code), totp.generate(None, Some(NOW), Some("named")).as_ref());
    assert_eq!(
        totp.generate(Some("param1"), Some(NOW), None),
        totp.generate(Some("param1"), Some(NOW), Some("named"))
    );
    assert_eq!(totp.validate(&code, None, Some(NOW), None), Ok(true));
    assert_eq!(totp.validate(&code, None, Some(NOW + 30), None), Ok(true));
    assert_eq!(totp.validate(&code, None, Some(NOW + 60), None), Ok(false));
}

#[test]
fn never_lends_the_common_key_to_an_identifier_that_has_none() {
    let mut totp = Totp::default();

    totp.set_key(KEY, None).expect("a key");

    assert_eq!(
        totp.generate(None, None, Some("unknown")),
        Err(TotpError::KeyNotFound(Some("unknown".to_owned())))
    );
    assert_eq!(
        message(totp.generate(None, None, Some("unknown"))),
        "Key not found for identifier 'unknown'"
    );
    assert_eq!(
        message(totp.validate("123456", None, None, Some("unknown"))),
        "Key not found for identifier 'unknown'"
    );
}

#[test]
fn refuses_no_identifier_when_no_common_key_is_set_and_a_common_key_that_is_empty_or_not_base32() {
    let mut totp = Totp::default();

    totp.set_key(KEY, Some("named")).expect("a key");

    assert_eq!(message(totp.generate(None, None, None)), "Common key not found");
    assert_eq!(
        message(totp.validate("123456", None, None, None)),
        "Common key not found"
    );
    assert_eq!(message(totp.set_key("", None)), "Common key cannot be empty");
    assert_eq!(
        message(totp.set_key("!!!!", None)),
        "Common key is not a valid Base32 string"
    );
    assert_eq!(message(totp.generate(None, None, None)), "Common key not found");
}

#[test]
fn chains_its_setters() {
    let mut totp = Totp::default();

    totp.set_key(KEY, Some("captcha"))
        .expect("a key")
        .set_window(30, Some("captcha"))
        .set_step(60, Some("captcha"))
        .expect("a step")
        .set_length(8, Some("captcha"))
        .expect("a length")
        .set_algorithm(Algorithm::Sha256, Some("captcha"));

    assert_eq!(totp.window(Some("captcha")), 30);
    assert_eq!(totp.step(Some("captcha")), 60);
    assert_eq!(totp.length(Some("captcha")), 8);
    assert_eq!(totp.algorithm(Some("captcha")), Algorithm::Sha256);
    assert_eq!(totp.generate(None, None, Some("captcha")).expect("a code").len(), 8);
}

#[test]
fn refuses_a_key_that_is_empty_or_not_base32_where_it_is_set() {
    let mut totp = Totp::default();

    assert_eq!(
        message(totp.set_key("", Some("test"))),
        "Key for identifier 'test' cannot be empty"
    );
    assert_eq!(
        message(totp.set_key(" = ", Some("test"))),
        "Key for identifier 'test' cannot be empty"
    );
    assert_eq!(
        message(totp.set_key("!!!!", Some("test"))),
        "Key for identifier 'test' is not a valid Base32 string"
    );
    assert_eq!(
        message(totp.set_key("JBSWY3DP!!!EHPK3PXP", Some("test"))),
        "Key for identifier 'test' is not a valid Base32 string"
    );
    assert_eq!(
        message(totp.set_key("JBSWY3DP1", Some("test"))),
        "Key for identifier 'test' is not a valid Base32 string"
    );
    assert_eq!(
        message(totp.set_key("JBSWY3DP=EHPK3PXP", Some("test"))),
        "Key for identifier 'test' is not a valid Base32 string"
    );
    assert_eq!(
        message(totp.generate(None, None, Some("test"))),
        "Key not found for identifier 'test'"
    );
}

#[test]
fn refuses_the_settings_out_of_range_in_the_constructor_as_in_the_setters() {
    let mut totp = Totp::default();
    let short_step = TotpOptions {
        step: 0,
        ..TotpOptions::default()
    };
    let long_length = TotpOptions {
        length: 11,
        ..TotpOptions::default()
    };

    assert_eq!(
        message(totp.set_step(0, None)),
        "Step must be at least one second, got 0."
    );
    assert_eq!(
        message(totp.set_length(5, None)),
        "Length must be between 6 and 10 digits, got 5."
    );
    assert_eq!(
        message(totp.set_length(11, Some("captcha"))),
        "Length must be between 6 and 10 digits, got 11."
    );
    assert_eq!(
        message(Totp::new(short_step)),
        "Step must be at least one second, got 0."
    );
    assert_eq!(
        message(Totp::new(long_length)),
        "Length must be between 6 and 10 digits, got 11."
    );
    assert_eq!(totp.length(Some("captcha")), 6);
}

#[test]
fn reads_the_name_of_an_algorithm_as_the_php_writes_it() {
    for algorithm in Algorithm::ALL {
        assert_eq!(algorithm.as_str().parse(), Ok(algorithm));
        assert_eq!(algorithm.to_string(), algorithm.as_str());
    }
    assert_eq!(Algorithm::default(), Algorithm::Sha1);
    assert_eq!(
        message("nawak".parse::<Algorithm>()),
        "Unknown hash algorithm \"nawak\"."
    );
    assert_eq!(message("md5".parse::<Algorithm>()), "Unknown hash algorithm \"md5\".");
    assert_eq!(message("SHA1".parse::<Algorithm>()), "Unknown hash algorithm \"SHA1\".");
}

#[test]
fn keeps_its_settings_when_a_setter_refuses_a_value() {
    let mut totp = keyed_totp(TotpOptions {
        length: 8,
        ..TotpOptions::default()
    });

    assert!(totp.set_length(20, None).is_err());
    assert!(totp.set_step(0, None).is_err());
    assert_eq!(totp.length(None), 8);
    assert_eq!(totp.step(None), 30);
    assert_eq!(totp.generate(None, Some(NOW), Some("test")).expect("a code").len(), 8);
}

#[test]
fn is_shared_between_threads_once_built() {
    let totp = std::sync::Arc::new(keyed_totp(TotpOptions::default()));
    let shared = std::sync::Arc::clone(&totp);
    let code = std::thread::spawn(move || shared.generate(None, Some(NOW), Some("test")))
        .join()
        .expect("a thread");

    assert_eq!(code.as_deref(), Ok("309848"));
}
