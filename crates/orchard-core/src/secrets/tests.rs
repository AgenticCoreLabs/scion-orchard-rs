// Every value here is made up. Those with the shape of a real key are put together from parts,
// so that no scanner takes this file for a leak.

use super::*;

fn masked(text: &str) -> String {
    String::from_utf8(scan_and_mask(text.as_bytes()).masked).unwrap()
}

fn rules_of(text: &str) -> Vec<&'static str> {
    scan_and_mask(text.as_bytes()).findings.iter().map(|f| f.rule).collect()
}

const MADE_UP: &str = "Zx9kQ2vLm7TrBn4W";

#[test]
fn masks_aws_and_assignment_but_not_placeholder() {
    let input = b"AWS_KEY=AKIAIOSFODNN7EXAMPLE\npassword = \"changeme\"\napi_key = \"superSecret99!xyz\"\n";
    let res = scan_and_mask(input);
    let out = String::from_utf8(res.masked).unwrap();
    assert!(out.contains("AWS_KEY=**MASKED**"));
    assert!(out.contains("password = \"changeme\""));
    assert!(out.contains("api_key = \"**MASKED**\""));
    assert_eq!(res.findings.len(), 2);
}

#[test]
fn the_password_in_an_address_is_masked_and_the_rest_stays() {
    for front in ["postgres", "mongodb+srv", "redis", "https", "AMQP"] {
        let text = format!("const db = \"{front}://app:{MADE_UP}@db.example.com:5432/shop\";\n");
        assert_eq!(masked(&text), text.replace(MADE_UP, MASK), "{front}");
        assert_eq!(rules_of(&text), ["url-password"]);
    }
    // A port, a variable and a placeholder are no passwords.
    for text in ["http://host:8443?mail=a@b.example\n", "postgres://app:${DB_PASSWORD}@db/x\n", "postgres://user:password@host/x\n", "https://example.com/a@b\n"] {
        assert_eq!(masked(text), text);
    }
}

#[test]
fn a_login_token_is_masked() {
    let jwt = ["eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiJtYWRlLXVwIn0", "Qm9ndXNTaWduYXR1cmU"].join(".");
    assert_eq!(masked(&format!("x = '{jwt}'\n")), "x = '**MASKED**'\n");
    assert_eq!(rules_of(&jwt), ["jwt"]);
    let two_parts = jwt.rsplit_once('.').unwrap().0.to_string();
    assert_eq!(masked(&two_parts), two_parts);
}

#[test]
fn every_kind_of_key_is_found() {
    let long = "a1B2c3D4e5".repeat(6);
    for (rule, text) in [
        ("private-key", format!("-----BEGIN RSA PRIVATE {}-----\n{long}\n-----END RSA PRIVATE {}-----\n", "KEY", "KEY")),
        ("aws-access-key", format!("id {}{}", "AKIA", "Z7QXW2MNB4TRL9PD")),
        ("aws-secret-key", format!("aws_secret_access_key: {}", &long[..40])),
        ("github-token", format!("{}{}", "ghp_", &long[..36])),
        ("slack-token", format!("{}{}", "xoxb-", &long[..20])),
        ("stripe-key", format!("{}{}", "sk_live_", &long[..24])),
        ("google-api-key", format!("{}{}", "AIza", &long[..35])),
        ("ai-api-key", format!("{}{}", "sk-ant-", &long[..40])),
        ("azure-key", format!("AccountKey={}==", &long[..44])),
        ("putty-private-key", format!("Private-Lines: 1\n{long}\n")),
        ("assigned-secret", format!("DB_PASSWORD={MADE_UP}\n")),
        ("bearer-token", format!("Authorization: Bearer {}", &long[..30])),
    ] {
        assert_eq!(rules_of(&text).first(), Some(&rule), "{text}");
        assert!(rules_of(&masked(&text)).is_empty(), "a second look finds nothing new: {rule}");
    }
}

#[test]
fn code_and_names_are_not_masked() {
    for text in [
        "const authors = [...r.facts.authors2].sort();\n",
        "const token = parseToken(input2, x);\n",
        "token: settings.windows.pin2\n",
        "const token = someVar1Name;\n",
        "tokenUrl = \"https://example.com/oauth2/token\"\n",
        "SECRET_FILE=/etc/app/secret-2.pem\n",
        "\"auth-lib\": \"^0.1.5-rc.2\"\n",
        "secretName: my-app-tls-2024\n",
        "password:\nnext_name1: value\n",
        "const TOKEN = /[A-Za-z0-9_]{8,}/g;\n",
        "tokenizer = \"Zx9kQ2vLm7Tr\"\n",
        "author = \"Zx9kQ2vLm7Tr\"\n",
        "password = \"a sentence with 2 words\"\n",
    ] {
        assert_eq!(masked(text), text);
    }
}

#[test]
fn a_text_in_another_form_is_read_too() {
    let text = format!("password = \"{MADE_UP}\" é\r\n");
    let want = text.replace(MADE_UP, MASK);
    for form in [Form::Utf16Le, Form::Utf16Be] {
        let mark: &[u8] = if form == Form::Utf16Le { &[0xFF, 0xFE] } else { &[0xFE, 0xFF] };
        for mark in [mark, &[]] {
            let write = |t: &str| [mark, &utf8_to_utf16(t.as_bytes(), form)].concat();
            assert_eq!(scan_and_mask(&write(&text)).masked, write(&want));
        }
    }
    // One byte that is not UTF-8 hides nothing, and stays.
    let odd = [b"# caf\xE9\n", text.as_bytes()].concat();
    assert_eq!(scan_and_mask(&odd).masked, [b"# caf\xE9\n", want.as_bytes()].concat());
    // A picture is no text.
    let picture = [&[0x89, b'P', 0, 0, 0, 1][..], text.as_bytes()].concat();
    assert_eq!(scan_and_mask(&picture).masked, picture);
}

#[test]
fn a_finding_names_its_line() {
    let res = scan_and_mask(format!("a\nb\npassword = \"{MADE_UP}\"\n\nsecret = \"{MADE_UP}\"\n").as_bytes());
    assert_eq!(res.findings.iter().map(|f| f.line).collect::<Vec<_>>(), [3, 5]);
}

#[test]
fn a_crafted_text_is_not_slow() {
    let began = std::time::Instant::now();
    for part in ["-----BEGIN PRIVATE KEY-----\n", "password=", "token: ", "Bearer aaaaaaaaaaaaaaaaaaaaaaa", "sk-", "a://b:", "eyJaaaaaaaa.", "auth\t \t", "AIza", "x"] {
        scan_and_mask(part.repeat(1_000_000 / part.len()).as_bytes());
    }
    assert!(began.elapsed().as_secs() < 60, "{:?}", began.elapsed());
}
