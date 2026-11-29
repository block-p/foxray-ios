#[cfg(not(any(target_os = "android", target_os = "ios")))]
use std::{
    io::Write,
    process::{Command, Stdio},
};

#[cfg(any(target_os = "android", target_os = "ios"))]
use std::net::SocketAddr;

pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
}

#[cfg(any(target_os = "android", target_os = "ios"))]
pub fn get_via_proxy(url: &str, proxy: SocketAddr) -> Result<Response, String> {
    request("GET", url, &[], None, Some(proxy))
}

#[cfg(any(target_os = "android", target_os = "ios"))]
pub fn get(url: &str, headers: &[(&str, &str)]) -> Result<Response, String> {
    request("GET", url, headers, None, None)
}

#[cfg(any(target_os = "android", target_os = "ios"))]
pub fn post_json(url: &str, headers: &[(&str, &str)], body: &[u8]) -> Result<Response, String> {
    request("POST", url, headers, Some(body), None)
}

#[cfg(any(target_os = "android", target_os = "ios"))]
fn request(
    method: &str,
    raw_url: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    proxy: Option<SocketAddr>,
) -> Result<Response, String> {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
        time::{Duration, timeout},
    };
    use tokio_rustls::{
        TlsConnector,
        rustls::{ClientConfig, RootCertStore, pki_types::ServerName},
    };

    let url = url::Url::parse(raw_url).map_err(|_| "Invalid HTTPS address.".to_owned())?;
    if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
        return Err("Only verified HTTPS requests are supported.".into());
    }
    let host = url.host_str().ok_or("HTTPS address has no host.")?;
    let port = url.port().unwrap_or(443);
    let path = match url.query() {
        Some(query) => format!("{}?{query}", url.path()),
        None => url.path().to_owned(),
    };
    if headers.iter().any(|(name, value)| {
        name.is_empty()
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || value.bytes().any(|b| matches!(b, b'\r' | b'\n'))
    }) {
        return Err("Invalid HTTPS request header.".into());
    }

    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tls = TlsConnector::from(std::sync::Arc::new(config));
    let server_name = ServerName::try_from(host.to_owned())
        .map_err(|_| "Invalid HTTPS server name.".to_owned())?;

    let result = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "Could not start the HTTPS request.".to_owned())?
        .block_on(async {
            timeout(Duration::from_secs(22), async {
                let stream = if let Some(proxy) = proxy {
                    let mut stream = TcpStream::connect(proxy).await?;
                    stream.write_all(&[5, 1, 0]).await?;
                    let mut greeting = [0; 2];
                    stream.read_exact(&mut greeting).await?;
                    if greeting != [5, 0] {
                        return Err(std::io::Error::other("Local VPN proxy refused the connection."));
                    }
                    let host_bytes = host.as_bytes();
                    if host_bytes.len() > u8::MAX as usize {
                        return Err(std::io::Error::other("HTTPS host name is too long."));
                    }
                    let mut connect = vec![5, 1, 0, 3, host_bytes.len() as u8];
                    connect.extend_from_slice(host_bytes);
                    connect.extend_from_slice(&port.to_be_bytes());
                    stream.write_all(&connect).await?;
                    let mut reply = [0; 4];
                    stream.read_exact(&mut reply).await?;
                    if reply[0] != 5 || reply[1] != 0 {
                        return Err(std::io::Error::other("VPN proxy could not reach the IP service."));
                    }
                    let address_len = match reply[3] {
                        1 => 4,
                        4 => 16,
                        3 => {
                            let mut len = [0; 1];
                            stream.read_exact(&mut len).await?;
                            usize::from(len[0])
                        }
                        _ => return Err(std::io::Error::other("VPN proxy returned an invalid address.")),
                    };
                    let mut tail = vec![0; address_len + 2];
                    stream.read_exact(&mut tail).await?;
                    stream
                } else {
                    let address = tokio::net::lookup_host((host, port))
                        .await?
                        .next()
                        .ok_or_else(|| std::io::Error::other("HTTPS host did not resolve."))?;
                    TcpStream::connect(address).await?
                };

                let mut stream = tls.connect(server_name, stream).await?;
                let mut request = format!(
                    "{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nAccept-Encoding: identity\r\n"
                );
                if let Some(body) = body {
                    request.push_str(&format!("Content-Length: {}\r\n", body.len()));
                }
                for (name, value) in headers {
                    request.push_str(name);
                    request.push_str(": ");
                    request.push_str(value);
                    request.push_str("\r\n");
                }
                request.push_str("\r\n");
                stream.write_all(request.as_bytes()).await?;
                if let Some(body) = body {
                    stream.write_all(body).await?;
                }
                let mut response = Vec::new();
                stream.take(4_000_001).read_to_end(&mut response).await?;
                if response.len() > 4_000_000 {
                    return Err(std::io::Error::other("HTTPS response exceeded the size limit."));
                }
                Ok::<_, std::io::Error>(response)
            })
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "HTTPS request timed out."))?
        })
        .map_err(|error| format!("Could not reach Mozilla securely: {error}"))?;

    let split = result
        .windows(4)
        .position(|part| part == b"\r\n\r\n")
        .ok_or("HTTPS server returned an invalid response.")?;
    let header = std::str::from_utf8(&result[..split])
        .map_err(|_| "HTTPS server returned an invalid response.")?;
    let status = header
        .lines()
        .next()
        .and_then(|line| line.split_ascii_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or("HTTPS server returned an invalid status.")?;
    let mut payload = result[split + 4..].to_vec();
    if header
        .lines()
        .any(|line| line.eq_ignore_ascii_case("transfer-encoding: chunked"))
    {
        let mut decoded = Vec::new();
        let mut offset = 0;
        loop {
            let Some(end) = payload[offset..].windows(2).position(|v| v == b"\r\n") else {
                return Err("HTTPS server returned an invalid chunked response.".into());
            };
            let length = std::str::from_utf8(&payload[offset..offset + end])
                .ok()
                .and_then(|line| usize::from_str_radix(line.split(';').next()?, 16).ok())
                .ok_or("HTTPS server returned an invalid chunked response.")?;
            offset += end + 2;
            if length == 0 {
                break;
            }
            let end = offset
                .checked_add(length)
                .filter(|end| *end + 2 <= payload.len())
                .ok_or("HTTPS server returned an incomplete response.")?;
            decoded.extend_from_slice(&payload[offset..end]);
            offset = end + 2;
            if decoded.len() > 4_000_000 {
                return Err("HTTPS response exceeded the size limit.".into());
            }
        }
        payload = decoded;
    }
    Ok(Response {
        status,
        body: payload,
    })
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn get(url: &str, headers: &[(&str, &str)]) -> Result<Response, String> {
    let mut config = format!(
        "url = {}\nconnect-timeout = 8\nmax-time = 15\nsilent\nshow-error\nwrite-out = \"\\n%{{http_code}}\"\n",
        quote(url)
    );
    for (name, value) in headers {
        config.push_str(&format!(
            "header = {}\n",
            quote(&format!("{name}: {value}"))
        ));
    }
    let mut child = Command::new("curl")
        .args(["--disable", "--config", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("Could not start curl: {error}"))?;
    child
        .stdin
        .take()
        .ok_or("Could not prepare the HTTPS request.")?
        .write_all(config.as_bytes())
        .map_err(|error| format!("Could not send the HTTPS request to curl: {error}"))?;
    let output = child
        .wait_with_output()
        .map_err(|error| format!("HTTPS request failed: {error}"))?;
    let response = output.stdout;
    let split = response
        .iter()
        .rposition(|byte| *byte == b'\n')
        .ok_or_else(|| {
            let detail = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            if detail.is_empty() {
                "HTTPS request returned no status.".to_owned()
            } else {
                format!("HTTPS request failed: {detail}")
            }
        })?;
    let status = std::str::from_utf8(&response[split + 1..])
        .ok()
        .and_then(|value| value.trim().parse().ok())
        .ok_or("HTTPS request returned an invalid status.")?;
    if !output.status.success() {
        return Err(format!(
            "HTTPS request failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(Response {
        status,
        body: response[..split].to_vec(),
    })
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn quote(value: &str) -> String {
    format!(
        "\"{}\"",
        value
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n")
            .replace('\r', "\\r")
    )
}
