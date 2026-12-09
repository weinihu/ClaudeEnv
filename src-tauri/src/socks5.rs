use percent_encoding::percent_decode_str;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use url::{Host, Url};
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, Eq, PartialEq)]
pub enum Socks5Host {
    Domain(String),
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
}

struct Socks5Credentials {
    username: Zeroizing<String>,
    password: Zeroizing<String>,
}

pub struct Socks5Endpoint {
    host: Socks5Host,
    port: u16,
    credentials: Option<Socks5Credentials>,
}

impl Socks5Endpoint {
    pub fn host(&self) -> &Socks5Host {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn username(&self) -> Option<&str> {
        self.credentials
            .as_ref()
            .map(|credentials| credentials.username.as_str())
    }

    pub fn password(&self) -> Option<&str> {
        self.credentials
            .as_ref()
            .map(|credentials| credentials.password.as_str())
    }

    pub fn has_authentication(&self) -> bool {
        self.credentials.is_some()
    }
}

impl fmt::Debug for Socks5Endpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Socks5Endpoint")
            .field("host", &self.host)
            .field("port", &self.port)
            .field(
                "credentials",
                &if self.has_authentication() {
                    "redacted"
                } else {
                    "none"
                },
            )
            .finish()
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum Socks5UrlError {
    EmptyInput,
    InvalidUrl,
    UnsupportedScheme,
    MissingHost,
    InvalidHost,
    MissingPort,
    InvalidPort,
    InvalidPath,
    QueryOrFragment,
    InvalidCredentials,
    InvalidPercentEncoding,
    InvalidCredentialEncoding,
    CredentialContainsControlCharacter,
    CredentialTooLong,
}

impl fmt::Display for Socks5UrlError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::EmptyInput => "请输入 SOCKS5 代理地址。",
            Self::InvalidUrl => "SOCKS5 地址格式无效。",
            Self::UnsupportedScheme => "代理地址必须使用 socks5:// 协议。",
            Self::MissingHost => "SOCKS5 地址缺少代理主机。",
            Self::InvalidHost => "SOCKS5 代理主机格式无效。",
            Self::MissingPort => "SOCKS5 地址必须明确指定端口。",
            Self::InvalidPort => "SOCKS5 端口必须在 1 到 65535 之间。",
            Self::InvalidPath => "SOCKS5 地址不能包含路径。",
            Self::QueryOrFragment => "SOCKS5 地址不能包含查询参数或片段。",
            Self::InvalidCredentials => "SOCKS5 用户名和密码必须同时提供。",
            Self::InvalidPercentEncoding => "SOCKS5 用户名或密码包含无效的百分号编码。",
            Self::InvalidCredentialEncoding => "SOCKS5 用户名或密码必须是有效的 UTF-8。",
            Self::CredentialContainsControlCharacter => "SOCKS5 地址和凭据不能包含控制字符。",
            Self::CredentialTooLong => "SOCKS5 用户名和密码各自最多支持 255 个 UTF-8 字节。",
        })
    }
}

impl std::error::Error for Socks5UrlError {}

pub fn parse_socks5_endpoint(input: &str) -> Result<Socks5Endpoint, Socks5UrlError> {
    let input = input.trim();
    if input.is_empty() {
        return Err(Socks5UrlError::EmptyInput);
    }
    if input.chars().any(char::is_control) {
        return Err(Socks5UrlError::CredentialContainsControlCharacter);
    }
    if input.chars().any(char::is_whitespace) {
        return Err(Socks5UrlError::InvalidUrl);
    }

    let (url_without_credentials, raw_user_info) = split_credentials(input)?;
    let url = Url::parse(&url_without_credentials).map_err(|_| Socks5UrlError::InvalidUrl)?;
    if url.scheme() != "socks5" {
        return Err(Socks5UrlError::UnsupportedScheme);
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(Socks5UrlError::QueryOrFragment);
    }
    if !url.path().is_empty() && url.path() != "/" {
        return Err(Socks5UrlError::InvalidPath);
    }

    let host = match url.host().ok_or(Socks5UrlError::MissingHost)? {
        Host::Domain(value) => match Host::parse(value).map_err(|_| Socks5UrlError::InvalidHost)? {
            Host::Domain(value) => Socks5Host::Domain(value),
            Host::Ipv4(value) => Socks5Host::Ipv4(value),
            Host::Ipv6(value) => Socks5Host::Ipv6(value),
        },
        Host::Ipv4(value) => Socks5Host::Ipv4(value),
        Host::Ipv6(value) => Socks5Host::Ipv6(value),
    };
    let port = url.port().ok_or(Socks5UrlError::MissingPort)?;
    if port == 0 {
        return Err(Socks5UrlError::InvalidPort);
    }

    let credentials = match raw_user_info {
        None => None,
        Some(raw_user_info) => {
            validate_percent_encoding(raw_user_info)?;
            let (raw_username, raw_password) = raw_user_info
                .split_once(':')
                .ok_or(Socks5UrlError::InvalidCredentials)?;
            let username = decode_credential(raw_username)?;
            let password = decode_credential(raw_password)?;
            if username.is_empty() || password.is_empty() {
                return Err(Socks5UrlError::InvalidCredentials);
            }
            if username.chars().any(char::is_control) || password.chars().any(char::is_control) {
                return Err(Socks5UrlError::CredentialContainsControlCharacter);
            }
            if username.len() > 255 || password.len() > 255 {
                return Err(Socks5UrlError::CredentialTooLong);
            }
            Some(Socks5Credentials { username, password })
        }
    };

    Ok(Socks5Endpoint {
        host,
        port,
        credentials,
    })
}

fn split_credentials(input: &str) -> Result<(String, Option<&str>), Socks5UrlError> {
    let (scheme, after_scheme) = input.split_once("://").ok_or(Socks5UrlError::InvalidUrl)?;
    let authority_end = after_scheme
        .find(|character| matches!(character, '/' | '?' | '#'))
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    let suffix = &after_scheme[authority_end..];

    match authority.rfind('@') {
        None => Ok((format!("{scheme}://{authority}{suffix}"), None)),
        Some(separator) => {
            let user_info = &authority[..separator];
            if user_info.contains('@') {
                return Err(Socks5UrlError::InvalidCredentials);
            }
            let host_and_port = &authority[separator + 1..];
            Ok((
                format!("{scheme}://{host_and_port}{suffix}"),
                Some(user_info),
            ))
        }
    }
}

fn validate_percent_encoding(value: &str) -> Result<(), Socks5UrlError> {
    let bytes = value.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len()
                || !bytes[index + 1].is_ascii_hexdigit()
                || !bytes[index + 2].is_ascii_hexdigit()
            {
                return Err(Socks5UrlError::InvalidPercentEncoding);
            }
            index += 3;
        } else {
            index += 1;
        }
    }
    Ok(())
}

fn decode_credential(value: &str) -> Result<Zeroizing<String>, Socks5UrlError> {
    match String::from_utf8(percent_decode_str(value).collect()) {
        Ok(value) => Ok(Zeroizing::new(value)),
        Err(error) => {
            let mut invalid_bytes = error.into_bytes();
            invalid_bytes.zeroize();
            Err(Socks5UrlError::InvalidCredentialEncoding)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Socks5UrlError, split_credentials};

    #[test]
    fn removes_raw_credentials_before_building_the_url_parser_input() {
        let (url, credentials) =
            split_credentials("socks5://user%40region:secret%3Apart@proxy.example:1080").unwrap();

        assert_eq!(url, "socks5://proxy.example:1080");
        assert_eq!(credentials, Some("user%40region:secret%3Apart"));
        assert!(!url.contains("secret"));
    }

    #[test]
    fn rejects_unescaped_at_signs_inside_credentials() {
        assert_eq!(
            split_credentials("socks5://user:pa@ss@proxy.example:1080"),
            Err(Socks5UrlError::InvalidCredentials)
        );
    }
}
