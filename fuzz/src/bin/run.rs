//! A stable-toolchain fuzz runner: mutates seed inputs (bit flips, byte
//! edits, splices, dictionary tokens) and feeds them to a target until the
//! time budget runs out. No coverage feedback, so it finds less than
//! libFuzzer, but it runs anywhere.
//!
//!   cargo run --release --bin run -- TARGET [SECONDS] [SEED]
//!   cargo run --release --bin run -- seeds DIR     # writes DIR/<target>/*
//!   cargo run --release --bin run -- replay TARGET FILE...
//!
//! TARGET: request, parsers, decode, or all. A failing input is written to
//! artifacts/<target>/crash-<n> and the runner exits 1.

use std::time::{Duration, Instant};

use fs_fuzz::Req;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
}

const DICT: &[&str] = &[
    "<",
    ">",
    "</",
    "/>",
    "&amp;",
    "&#",
    "]]>",
    "<![CDATA[",
    "\"",
    "'",
    "\\",
    "%",
    "%2F",
    "%00",
    "\u{0}",
    "\u{ff}",
    "é",
    "\r\n",
    "\n",
    " ",
    "*",
    "?",
    "/",
    "..",
    "=",
    "&",
    ";",
    ",",
    ":",
    "-1",
    "0",
    "18446744073709551615",
    "9999999999999999999999",
    "1e308",
    "NaN",
    "null",
    "true",
    "{",
    "}",
    "[",
    "]",
    "{\"a\":",
    "SELECT",
    "FROM",
    "WHERE",
    "S3Object",
    "s",
    "CAST(",
    " AS ",
    "INT",
    "FLOAT",
    "TIMESTAMP",
    "LIKE",
    "ESCAPE",
    "BETWEEN",
    "IN (",
    "CASE",
    "WHEN",
    "THEN",
    "END",
    "SUBSTRING(",
    "TRIM(",
    "EXTRACT(",
    "DATE_ADD(",
    "COUNT(*)",
    "SUM(",
    "_1",
    "'2024-01-01T'",
    "bytes=",
    "bytes=0-",
    "bytes=-1",
    "bytes=1-0",
    "bytes=0-1,2-3",
    "x-amz-meta-",
    "x-amz-",
    "aws-chunked",
    "STREAMING-AWS4-HMAC-SHA256-PAYLOAD",
    "UNSIGNED-PAYLOAD",
    "STREAMING-UNSIGNED-PAYLOAD-TRAILER",
    ";chunk-signature=",
    "x-amz-checksum-crc32",
    "<Rule>",
    "<Filter>",
    "<Prefix>",
    "<Tag>",
    "<Key>",
    "<Value>",
    "<And>",
    "<Expiration>",
    "<Days>",
    "<Date>",
    "<Status>Enabled</Status>",
    "<Part>",
    "<PartNumber>",
    "<ETag>",
    "<Object>",
    "<VersionId>",
    "<Quiet>",
    "\"Statement\"",
    "\"Effect\"",
    "\"Allow\"",
    "\"Deny\"",
    "\"Principal\"",
    "\"Action\"",
    "\"Resource\"",
    "\"Condition\"",
    "\"StringLike\"",
    "\"IpAddress\"",
    "arn:aws:s3:::",
    "s3:GetObject",
    "s3:*",
    "versionId",
    "uploadId",
    "partNumber",
    "tagging",
    "acl",
    "policy",
    "lifecycle",
    "cors",
    "versioning",
    "object-lock",
    "retention",
    "legal-hold",
    "select",
    "select-type",
    "uploads",
    "delete",
    "list-type",
    "continuation-token",
    "max-keys",
    "prefix",
    "delimiter",
    "encoding-type",
    "url",
];

fn mutate(rng: &mut Rng, input: &mut Vec<u8>, pool: &[Vec<u8>]) {
    for _ in 0..1 + rng.below(6) {
        let len = input.len();
        match rng.below(9) {
            0 if len > 0 => {
                let i = rng.below(len);
                input[i] ^= 1 << rng.below(8);
            }
            1 if len > 0 => {
                let i = rng.below(len);
                input[i] = rng.next() as u8;
            }
            2 if len > 0 => {
                let i = rng.below(len);
                let n = 1 + rng.below((len - i).min(16));
                input.drain(i..i + n);
            }
            3 => {
                let i = rng.below(len + 1);
                let t = DICT[rng.below(DICT.len())].as_bytes();
                input.splice(i..i, t.iter().copied());
            }
            4 if len > 0 => {
                // Repeat a chunk (lengths, nesting).
                let i = rng.below(len);
                let n = 1 + rng.below((len - i).min(64));
                let chunk = input[i..i + n].to_vec();
                for _ in 0..1 + rng.below(8) {
                    input.splice(i..i, chunk.iter().copied());
                }
            }
            5 if !pool.is_empty() => {
                // Splice another seed's tail.
                let other = &pool[rng.below(pool.len())];
                let i = rng.below(len + 1);
                let j = rng.below(other.len() + 1);
                input.truncate(i);
                input.extend_from_slice(&other[j..]);
            }
            6 if len > 0 => {
                // Replace a number-ish byte run with an interesting number.
                let i = rng.below(len);
                let nums = [
                    "0",
                    "-1",
                    "4294967296",
                    "18446744073709551616",
                    "999999999999",
                ];
                let t = nums[rng.below(nums.len())].as_bytes();
                let n = input[i..]
                    .iter()
                    .take_while(|b| b.is_ascii_digit())
                    .count()
                    .max(1);
                input.splice(i..(i + n).min(len), t.iter().copied());
            }
            7 => {
                let i = rng.below(len + 1);
                input.insert(i, rng.next() as u8);
            }
            _ => {
                if len > 4096 {
                    input.truncate(4096);
                }
            }
        }
    }
    if input.len() > 1 << 16 {
        input.truncate(1 << 16);
    }
}

fn req(method: &str, path: &str, query: &str, headers: &[(&str, &str)], body: &str) -> Vec<u8> {
    let mut r = Req::parse(format!("{method} root\n{path}\n{query}\n\n").as_bytes());
    r.headers = headers
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    r.body = body.as_bytes().to_vec();
    r.to_bytes()
}

fn request_seeds() -> Vec<Vec<u8>> {
    let policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::fzb/*"],"Condition":{"StringLike":{"s3:prefix":["a*"]},"IpAddress":{"aws:SourceIp":"10.0.0.0/8"}}}]}"#;
    let lifecycle = "<LifecycleConfiguration><Rule><ID>r</ID><Filter><And><Prefix>a/</Prefix><Tag><Key>k</Key><Value>v</Value></Tag></And></Filter><Status>Enabled</Status><Expiration><Days>1</Days></Expiration><NoncurrentVersionExpiration><NoncurrentDays>2</NoncurrentDays></NoncurrentVersionExpiration><AbortIncompleteMultipartUpload><DaysAfterInitiation>1</DaysAfterInitiation></AbortIncompleteMultipartUpload></Rule></LifecycleConfiguration>";
    let cors = "<CORSConfiguration><CORSRule><AllowedOrigin>*</AllowedOrigin><AllowedMethod>GET</AllowedMethod><AllowedHeader>*</AllowedHeader><MaxAgeSeconds>30</MaxAgeSeconds><ExposeHeader>ETag</ExposeHeader></CORSRule></CORSConfiguration>";
    let tagging = "<Tagging><TagSet><Tag><Key>k</Key><Value>v</Value></Tag></TagSet></Tagging>";
    let select = "<SelectObjectContentRequest><Expression>SELECT s.name, CAST(s.age AS INT) FROM S3Object s WHERE s.age &gt; '20' AND s.name LIKE 'A%' LIMIT 5</Expression><ExpressionType>SQL</ExpressionType><InputSerialization><CSV><FileHeaderInfo>USE</FileHeaderInfo></CSV></InputSerialization><OutputSerialization><JSON/></OutputSerialization></SelectObjectContentRequest>";
    let select_json = "<SelectObjectContentRequest><Expression>SELECT COUNT(*), SUM(s.n) FROM S3Object[*].items[*] s</Expression><ExpressionType>SQL</ExpressionType><InputSerialization><JSON><Type>DOCUMENT</Type></JSON></InputSerialization><OutputSerialization><CSV/></OutputSerialization></SelectObjectContentRequest>";
    let delete = "<Delete><Quiet>false</Quiet><Object><Key>a</Key></Object><Object><Key>b</Key><VersionId>null</VersionId></Object></Delete>";
    let complete = "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>\"x\"</ETag></Part></CompleteMultipartUpload>";
    let retention = "<Retention><Mode>GOVERNANCE</Mode><RetainUntilDate>2030-01-01T00:00:00Z</RetainUntilDate></Retention>";
    let lock = "<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>1</Days></DefaultRetention></Rule></ObjectLockConfiguration>";
    let versioning = "<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>";
    let acl = "<AccessControlPolicy><Owner><ID>x</ID></Owner><AccessControlList><Grant><Grantee xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" xsi:type=\"Group\"><URI>http://acs.amazonaws.com/groups/global/AllUsers</URI></Grantee><Permission>READ</Permission></Grant></AccessControlList></AccessControlPolicy>";
    let sse = "<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>";
    let chunked = "5;chunk-signature=0000000000000000000000000000000000000000000000000000000000000000\r\nhello\r\n0;chunk-signature=0000000000000000000000000000000000000000000000000000000000000000\r\n\r\n";
    let unsigned_trailer = "5\r\nhello\r\n0\r\nx-amz-checksum-crc32:AAAAAA==\r\n\r\n";
    let form = "--b\r\nContent-Disposition: form-data; name=\"key\"\r\n\r\nup/${filename}\r\n--b\r\nContent-Disposition: form-data; name=\"policy\"\r\n\r\neyJleHBpcmF0aW9uIjoiMjA5OS0wMS0wMVQwMDowMDowMFoiLCJjb25kaXRpb25zIjpbXX0=\r\n--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"f.txt\"\r\nContent-Type: text/plain\r\n\r\nhello\r\n--b--\r\n";
    vec![
        req("PUT", "/fzb", "", &[], ""),
        req("PUT", "/fzb", "versioning", &[], versioning),
        req(
            "PUT",
            "/fzb/a/b.txt",
            "",
            &[
                ("content-type", "text/plain"),
                ("x-amz-meta-x", "y"),
                ("x-amz-tagging", "k=v&k2=v2"),
            ],
            "hello world",
        ),
        req("PUT", "/fzb/p.csv", "", &[], "name,age\nAnn,41\nBob,17\n"),
        req(
            "PUT",
            "/fzb/j.json",
            "",
            &[],
            "{\"items\":[{\"n\":1},{\"n\":2.5}]}",
        ),
        req("GET", "/fzb/a/b.txt", "", &[("range", "bytes=2-5")], ""),
        req(
            "GET",
            "/fzb/a/b.txt",
            "partNumber=1",
            &[
                ("if-none-match", "\"x\""),
                ("if-modified-since", "Sun, 06 Nov 1994 08:49:37 GMT"),
            ],
            "",
        ),
        req("HEAD", "/fzb/a/b.txt", "", &[], ""),
        req(
            "GET",
            "/fzb",
            "list-type=2&prefix=a/&delimiter=/&max-keys=1&encoding-type=url",
            &[],
            "",
        ),
        req(
            "GET",
            "/fzb",
            "versions&key-marker=a&version-id-marker=null",
            &[],
            "",
        ),
        req("GET", "/fzb", "uploads", &[], ""),
        req("PUT", "/fzb", "policy", &[], policy),
        req("PUT", "/fzb", "lifecycle", &[], lifecycle),
        req("PUT", "/fzb", "cors", &[], cors),
        req(
            "OPTIONS",
            "/fzb/a/b.txt",
            "",
            &[
                ("origin", "http://x"),
                ("access-control-request-method", "GET"),
            ],
            "",
        ),
        req("PUT", "/fzb/a/b.txt", "tagging", &[], tagging),
        req("PUT", "/fzb", "encryption", &[], sse),
        req("PUT", "/fzb", "acl", &[], acl),
        req(
            "PUT",
            "/fzb/a/b.txt",
            "acl",
            &[("x-amz-acl", "public-read")],
            "",
        ),
        req("POST", "/fzb/p.csv", "select&select-type=2", &[], select),
        req(
            "POST",
            "/fzb/j.json",
            "select&select-type=2",
            &[],
            select_json,
        ),
        req("POST", "/fzb", "delete", &[], delete),
        req(
            "POST",
            "/fzb/m",
            "uploads",
            &[("x-amz-server-side-encryption", "AES256")],
            "",
        ),
        req("PUT", "/fzb/m", "partNumber=1&uploadId=x", &[], "part"),
        req("POST", "/fzb/m", "uploadId=x", &[], complete),
        req(
            "PUT",
            "/fzb/c",
            "",
            &[
                ("x-amz-copy-source", "/fzb/a/b.txt"),
                ("x-amz-copy-source-range", "bytes=0-3"),
                ("x-amz-metadata-directive", "REPLACE"),
            ],
            "",
        ),
        req(
            "PUT",
            "/fzbl",
            "",
            &[("x-amz-bucket-object-lock-enabled", "true")],
            "",
        ),
        req("PUT", "/fzbl", "object-lock", &[], lock),
        req(
            "PUT",
            "/fzbl/o",
            "retention",
            &[("x-amz-bypass-governance-retention", "true")],
            retention,
        ),
        req(
            "PUT",
            "/fzb/ck",
            "",
            &[
                ("x-amz-content-sha256", "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"),
                ("content-encoding", "aws-chunked"),
                ("x-amz-decoded-content-length", "5"),
            ],
            chunked,
        ),
        req(
            "PUT",
            "/fzb/ut",
            "",
            &[
                ("x-amz-content-sha256", "STREAMING-UNSIGNED-PAYLOAD-TRAILER"),
                ("content-encoding", "aws-chunked"),
                ("x-amz-decoded-content-length", "5"),
                ("x-amz-trailer", "x-amz-checksum-crc32"),
            ],
            unsigned_trailer,
        ),
        req(
            "PUT",
            "/fzb/sc",
            "",
            &[
                ("x-amz-server-side-encryption-customer-algorithm", "AES256"),
                (
                    "x-amz-server-side-encryption-customer-key",
                    "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=",
                ),
                ("x-amz-server-side-encryption-customer-key-md5", "x"),
            ],
            "secret",
        ),
        req(
            "PUT",
            "/fzb/ck2",
            "",
            &[
                (
                    "x-amz-checksum-sha256",
                    "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=",
                ),
                ("content-md5", "1B2M2Y8AsgTpgAmY7PhCfg=="),
            ],
            "",
        ),
        req(
            "POST",
            "/fzb",
            "",
            &[("content-type", "multipart/form-data; boundary=b")],
            form,
        ),
        req("GET", "/", "", &[], ""),
        req("DELETE", "/fzb/a/b.txt", "versionId=null", &[], ""),
        req(
            "POST",
            "/",
            "",
            &[("content-type", "application/x-www-form-urlencoded")],
            "Action=AssumeRole&Version=2011-06-15&DurationSeconds=900",
        ),
        req("GET", "/minio/admin/v3/info", "", &[], ""),
        req(
            "GET",
            "/fzb/a/b.txt",
            "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=fuzzroot/20240101/us-east-1/s3/aws4_request&X-Amz-Date=20240101T000000Z&X-Amz-Expires=60&X-Amz-SignedHeaders=host&X-Amz-Signature=00",
            &[],
            "",
        ),
    ]
}

fn parser_seeds() -> Vec<Vec<u8>> {
    let texts: &[(u8, &str)] = &[
        (
            0,
            r#"{"Version":"2012-10-17","Statement":[{"Sid":"a","Effect":"Allow","Principal":{"AWS":["*"]},"Action":"s3:*","Resource":"arn:aws:s3:::b/*","Condition":{"StringEquals":{"s3:x-amz-acl":"private"},"NumericLessThan":{"s3:max-keys":"10"},"DateGreaterThan":{"aws:CurrentTime":"2020-01-01T00:00:00Z"},"Bool":{"aws:SecureTransport":"true"},"ForAnyValue:StringLike":{"s3:prefix":["a*"]}}}]}"#,
        ),
        (
            1,
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","NotAction":["s3:Get*"],"NotResource":["arn:aws:s3:::x"]}]}"#,
        ),
        (
            2,
            "SELECT s._1, UPPER(s._2) AS u, CASE WHEN s._3 IS NULL THEN 'n' ELSE TRIM(LEADING 'x' FROM s._3) END FROM S3Object s WHERE s._1 BETWEEN 1 AND 9 OR s._2 IN ('a','b') AND NOT s._4 LIKE '%_x' ESCAPE '\\' LIMIT 3",
        ),
        (
            2,
            "SELECT EXTRACT(YEAR FROM TO_TIMESTAMP(s.t)), DATE_ADD(day, 1, UTCNOW()), DATE_DIFF(hour, TO_TIMESTAMP('2020-01-01T'), UTCNOW()), SUBSTRING(s.a FROM 2 FOR 3), COALESCE(NULL, 1), NULLIF(1, 1), CHAR_LENGTH(s.a) || 'x' FROM S3Object[*].a[*] s",
        ),
        (
            3,
            "<SelectObjectContentRequest><Expression>SELECT * FROM S3Object</Expression><ExpressionType>SQL</ExpressionType><InputSerialization><CompressionType>GZIP</CompressionType><CSV><FieldDelimiter>;</FieldDelimiter><QuoteCharacter>'</QuoteCharacter><RecordDelimiter>\n</RecordDelimiter></CSV></InputSerialization><OutputSerialization><CSV><QuoteFields>ALWAYS</QuoteFields></CSV></OutputSerialization><ScanRange><Start>1</Start><End>9</End></ScanRange></SelectObjectContentRequest>",
        ),
        (4, r#"{"a":[1,2.5e3,-0,"xé\n",true,null,{"b":{}}]} {"c":1}"#),
        (
            5,
            "<LifecycleConfiguration><Rule><Filter><Prefix>x</Prefix></Filter><Status>Enabled</Status><Transition><Days>1</Days><StorageClass>T</StorageClass></Transition><Expiration><ExpiredObjectDeleteMarker>true</ExpiredObjectDeleteMarker></Expiration></Rule></LifecycleConfiguration>",
        ),
        (
            6,
            "<CORSConfiguration><CORSRule><ID>i</ID><AllowedOrigin>http://*.x.com</AllowedOrigin><AllowedMethod>PUT</AllowedMethod></CORSRule></CORSConfiguration>",
        ),
        (
            7,
            "<Tagging><TagSet><Tag><Key>a b</Key><Value>c+d</Value></Tag></TagSet></Tagging>",
        ),
        (8, "a=b&c=%20d&e&=f"),
        (
            9,
            "<CompleteMultipartUpload><Part><PartNumber>2</PartNumber><ETag>\"e\"</ETag><ChecksumCRC32>AAAAAA==</ChecksumCRC32></Part></CompleteMultipartUpload>",
        ),
        (10, "<Delete><Object><Key>k&amp;</Key></Object></Delete>"),
        (
            11,
            "<ReplicationConfiguration><Role></Role><Rule><ID>r</ID><Status>Enabled</Status><Priority>1</Priority><DeleteMarkerReplication><Status>Enabled</Status></DeleteMarkerReplication><Filter><And><Prefix>p</Prefix><Tag><Key>k</Key><Value>v</Value></Tag></And></Filter><Destination><Bucket>arn:minio:replication::x:b</Bucket></Destination></Rule></ReplicationConfiguration>",
        ),
        (12, "bytes=0-99"),
        (12, "bytes=-5"),
        (13, "Sun, 06 Nov 1994 08:49:37 GMT"),
        (13, "20240101T000000Z"),
        (13, "2024-01-01T00:00:00.123456789+05:30"),
        (14, "2024-02-29T23:59:59.999Z"),
        (15, "-1.5e-10"),
        (16, r#"{"owner":{"id":"x","display_name":"y"},"grants":[]}"#),
        (
            18,
            r#"{"kind":"repl","bucket":"b","key":"k","vid":"v","op":"Put","arn":"a","mtime":1}"#,
        ),
        (19, "fsjt.abc.def"),
    ];
    let mut out: Vec<Vec<u8>> = texts
        .iter()
        .map(|(w, t)| {
            let mut v = vec![*w];
            v.extend_from_slice(t.as_bytes());
            v
        })
        .collect();
    // An event stream to decode.
    let mut ev = vec![17u8];
    ev.extend_from_slice(&[0, 0, 0, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    out.push(ev);
    out
}

fn decode_seeds() -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    // Real encodings of each kind, made through the public API where possible.
    let h = fs_ec::ShardHeader::decode(&[0u8; fs_ec::HEADER_LEN]);
    if let Ok(h) = h {
        let mut v = vec![4u8];
        v.extend_from_slice(&h.encode());
        out.push(v);
    }
    for which in 0..8u8 {
        out.push(vec![which, 0, 0, 0, 0, 1, 2, 3]);
        let mut v = vec![which];
        v.extend((0..64u8).map(|i| i.wrapping_mul(37)));
        out.push(v);
    }
    out
}

fn seeds(target: &str) -> Vec<Vec<u8>> {
    match target {
        "request" => request_seeds(),
        "parsers" => parser_seeds(),
        _ => decode_seeds(),
    }
}

fn run_one(target: &str, data: &[u8]) {
    match target {
        "request" => fs_fuzz::request(data),
        "parsers" => fs_fuzz::parsers(data),
        _ => fs_fuzz::decode(data),
    }
}

fn fuzz(target: &str, secs: u64, seed: u64) -> bool {
    let pool = seeds(target);
    let mut rng = Rng(seed | 1);
    let deadline = Instant::now() + Duration::from_secs(secs);
    let mut n = 0u64;
    // The seeds themselves first, in order (requests build up state).
    for s in &pool {
        run_one(target, s);
    }
    std::panic::set_hook(Box::new(|_| {}));
    fs_fuzz::install_panic_hook();
    while Instant::now() < deadline {
        let mut input = pool[rng.below(pool.len())].clone();
        mutate(&mut rng, &mut input, &pool);
        let r = std::panic::catch_unwind(|| run_one(target, &input));
        n += 1;
        if r.is_err() {
            let dir = format!("artifacts/{target}");
            let _ = std::fs::create_dir_all(&dir);
            let path = format!("{dir}/crash-{seed:x}-{n}");
            let _ = std::fs::write(&path, &input);
            let _ = std::panic::take_hook();
            eprintln!("{target}: failing input after {n} runs, written to {path}");
            eprintln!("replay: cargo run --release --bin run -- replay {target} {path}");
            return false;
        }
    }
    println!("{target}: {n} inputs in {secs} s, no failure (seed {seed})");
    true
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map_or("all", String::as_str);
    match cmd {
        "seeds" => {
            let dir = args.get(1).map_or("corpus", String::as_str);
            for t in ["request", "parsers", "decode"] {
                let d = format!("{dir}/{t}");
                std::fs::create_dir_all(&d).expect("corpus dir");
                for (i, s) in seeds(t).iter().enumerate() {
                    std::fs::write(format!("{d}/seed-{i:03}"), s).expect("write seed");
                }
            }
        }
        "replay" => {
            let target = args.get(1).expect("target").clone();
            for f in &args[2..] {
                let data = std::fs::read(f).expect("read input");
                if target == "request" {
                    println!("{:?}", Req::parse(&data));
                }
                run_one(&target, &data);
                println!("{f}: ok");
            }
        }
        _ => {
            let secs: u64 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(60);
            let seed: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or_else(|| {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(1, |d| d.as_nanos() as u64)
            });
            let targets: Vec<&str> = if cmd == "all" {
                vec!["parsers", "decode", "request"]
            } else {
                vec![cmd]
            };
            let ok = targets.iter().all(|t| fuzz(t, secs, seed));
            std::process::exit(if ok { 0 } else { 1 });
        }
    }
}
