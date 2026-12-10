//! S3 error responses.

use fs_store::StoreError;

/// An S3 error: HTTP status, S3 error code and message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3Error {
    /// HTTP status.
    pub status: u16,
    /// S3 error code, e.g. `NoSuchKey`.
    pub code: &'static str,
    /// Human-readable message.
    pub message: String,
    /// Extra response headers (for example `x-amz-delete-marker`).
    pub headers: Vec<(&'static str, String)>,
}

impl std::fmt::Display for S3Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({}): {}", self.code, self.status, self.message)
    }
}

impl std::error::Error for S3Error {}

macro_rules! errors {
    ($($fn:ident => $status:expr, $code:literal, $msg:literal;)*) => {
        impl S3Error {
            $(
                #[doc = concat!("`", $code, "`")]
                pub fn $fn() -> Self {
                    Self { status: $status, code: $code, message: $msg.into(), headers: Vec::new() }
                }
            )*
        }
    };
}

errors! {
    access_denied => 403, "AccessDenied", "Access Denied.";
    signature_mismatch => 403, "SignatureDoesNotMatch", "The request signature we calculated does not match the signature you provided. Check your key and signing method.";
    invalid_access_key => 403, "InvalidAccessKeyId", "The Access Key Id you provided does not exist in our records.";
    time_skewed => 403, "RequestTimeTooSkewed", "The difference between the request time and the server's time is too large.";
    expired => 403, "AccessDenied", "Request has expired";
    no_such_bucket => 404, "NoSuchBucket", "The specified bucket does not exist";
    no_such_key => 404, "NoSuchKey", "The specified key does not exist.";
    bucket_exists => 409, "BucketAlreadyOwnedByYou", "Your previous request to create the named bucket succeeded and you already own it.";
    bucket_not_empty => 409, "BucketNotEmpty", "The bucket you tried to delete is not empty";
    invalid_bucket_name => 400, "InvalidBucketName", "The specified bucket is not valid.";
    key_too_long => 400, "KeyTooLongError", "Your key is too long";
    bad_digest => 400, "BadDigest", "The Content-MD5 you specified did not match what we received.";
    invalid_digest => 400, "InvalidDigest", "The Content-MD5 you specified is not valid.";
    sha256_mismatch => 400, "XAmzContentSHA256Mismatch", "The provided 'x-amz-content-sha256' header does not match what was computed.";
    incomplete_body => 400, "IncompleteBody", "You did not provide the number of bytes specified by the Content-Length HTTP header.";
    missing_content_length => 411, "MissingContentLength", "You must provide the Content-Length HTTP header.";
    entity_too_large => 400, "EntityTooLarge", "Your proposed upload exceeds the maximum allowed object size.";
    quota_exceeded => 400, "XMinioAdminBucketQuotaExceeded", "Bucket quota exceeded";
    malformed_xml => 400, "MalformedXML", "The XML you provided was not well-formed or did not validate against our published schema.";
    invalid_range => 416, "InvalidRange", "The requested range is not satisfiable";
    precondition_failed => 412, "PreconditionFailed", "At least one of the pre-conditions you specified did not hold";
    method_not_allowed => 405, "MethodNotAllowed", "The specified method is not allowed against this resource.";
    not_implemented => 501, "NotImplemented", "A header or query you provided implies functionality that is not implemented.";
    internal => 500, "InternalError", "We encountered an internal error. Please try again.";
    unavailable => 503, "ServiceUnavailable", "Metadata lost its write quorum after drive failures; the server must be restarted.";
    ai_budget_exceeded => 429, "AIBudgetExceeded", "The bucket's AI token budget for today is spent.";
    ai_unavailable => 503, "AIUnavailable", "No language model is configured on this server (FLASHSCRIBE_LLM_ENDPOINT).";
    slow_down => 503, "SlowDown", "Not enough drives are online to complete the request; please retry.";
    no_such_upload => 404, "NoSuchUpload", "The specified multipart upload does not exist. The upload ID may be invalid, or the upload may have been aborted or completed.";
    invalid_part => 400, "InvalidPart", "One or more of the specified parts could not be found. The part may not have been uploaded, or the specified entity tag may not match the part's entity tag.";
    invalid_part_order => 400, "InvalidPartOrder", "The list of parts was not in ascending order. The parts list must be specified in order by part number.";
    entity_too_small => 400, "EntityTooSmall", "Your proposed upload is smaller than the minimum allowed object size.";
    bucket_already_exists => 409, "BucketAlreadyExists", "The requested bucket name is not available. The bucket namespace is shared by all users of the system. Please select a different name and try again.";
    invalid_bucket_acl_with_ownership => 400, "InvalidBucketAclWithObjectOwnership", "Bucket cannot have ACLs set with ObjectOwnership's BucketOwnerEnforced setting";
    no_such_version => 404, "NoSuchVersion", "The specified version does not exist.";
    invalid_version_id => 400, "InvalidArgument", "Invalid version id specified";
    object_locked => 403, "AccessDenied", "Access Denied because object protected by object lock.";
    invalid_token_id => 403, "InvalidTokenId", "The security token included in the request is invalid";
}

impl S3Error {
    /// `InvalidToken` with a message.
    pub fn invalid_token(msg: impl Into<String>) -> Self {
        Self {
            status: 400,
            code: "InvalidToken",
            message: msg.into(),
            headers: Vec::new(),
        }
    }
    /// `InvalidArgument` with a message.
    pub fn invalid_argument(msg: impl Into<String>) -> Self {
        Self {
            status: 400,
            code: "InvalidArgument",
            message: msg.into(),
            headers: Vec::new(),
        }
    }
    /// `InvalidRequest` with a message.
    pub fn invalid_request(msg: impl Into<String>) -> Self {
        Self {
            status: 400,
            code: "InvalidRequest",
            message: msg.into(),
            headers: Vec::new(),
        }
    }
    /// `AuthorizationHeaderMalformed` / `AuthorizationQueryParametersError` with a message.
    pub fn auth_malformed(msg: impl Into<String>) -> Self {
        Self {
            status: 400,
            code: "AuthorizationHeaderMalformed",
            message: msg.into(),
            headers: Vec::new(),
        }
    }
    /// `NotImplemented` naming the feature.
    pub fn unsupported(what: &str) -> Self {
        Self {
            message: format!("{what} is not implemented yet."),
            ..Self::not_implemented()
        }
    }
    /// `BadDigest` for a flexible checksum.
    pub fn checksum_mismatch(algo: &str) -> Self {
        Self {
            message: format!("The {algo} you specified did not match the calculated checksum."),
            ..Self::bad_digest()
        }
    }
    /// `InvalidBucketState` with a message.
    pub fn invalid_bucket_state(msg: impl Into<String>) -> Self {
        Self {
            status: 409,
            code: "InvalidBucketState",
            message: msg.into(),
            headers: Vec::new(),
        }
    }
    /// Adds a response header.
    pub fn with_header(mut self, name: &'static str, value: impl Into<String>) -> Self {
        self.headers.push((name, value.into()));
        self
    }
    /// Replaces the message.
    pub fn with_message(mut self, msg: impl Into<String>) -> Self {
        self.message = msg.into();
        self
    }
}

impl From<StoreError> for S3Error {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::NoSuchBucket => Self::no_such_bucket(),
            StoreError::BucketExists => Self::bucket_exists(),
            StoreError::BucketNotEmpty => Self::bucket_not_empty(),
            StoreError::NoSuchKey => Self::no_such_key(),
            StoreError::InvalidBucketName => Self::invalid_bucket_name(),
            StoreError::KeyTooLong => Self::key_too_long(),
            StoreError::BadDigest => Self::bad_digest(),
            StoreError::PreconditionFailed => Self::precondition_failed(),
            StoreError::Poisoned => Self::unavailable(),
            StoreError::NoSuchUpload => Self::no_such_upload(),
            StoreError::InvalidPart(_) => Self::invalid_part(),
            StoreError::InvalidPartOrder => Self::invalid_part_order(),
            StoreError::EntityTooSmall(_) => Self::entity_too_small(),
            StoreError::NoSuchVersion => Self::no_such_version(),
            StoreError::DeleteMarker {
                version_id,
                explicit,
            } => if explicit {
                Self::method_not_allowed()
            } else {
                Self::no_such_key()
            }
            .with_header("x-amz-delete-marker", "true")
            .with_header("x-amz-version-id", version_id),
            StoreError::ObjectLocked => Self::object_locked(),
            StoreError::InvalidState(m) => Self::invalid_bucket_state(m),
            StoreError::InsufficientDrives { have, need } => Self::slow_down().with_message(
                format!("Only {have} drives are online; {need} are needed. Please retry."),
            ),
            StoreError::Body(io) => {
                // Body sources wrap S3 errors (signature/checksum failures) in io::Error.
                match io
                    .get_ref()
                    .and_then(|inner| inner.downcast_ref::<S3Error>())
                {
                    Some(s3) => s3.clone(),
                    None => Self::incomplete_body()
                        .with_message(format!("Error reading the request body: {io}")),
                }
            }
            StoreError::Corrupt(m) => {
                Self::internal().with_message(format!("Data integrity error: {m}"))
            }
            StoreError::Io(e) => Self::internal().with_message(format!("Drive I/O error: {e}")),
            StoreError::Meta(fs_store::MetaError::Poisoned) => Self::unavailable(),
            StoreError::Meta(e) => Self::internal().with_message(e.to_string()),
        }
    }
}
